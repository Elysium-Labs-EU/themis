package fix

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

// nginxFile is the rollback data for one config file the nginx fixes edit.
type nginxFile struct {
	Path    string         `json:"path"`
	Changes []nginx.Change `json:"changes,omitempty"`
	// Original, Applied and Edited are set in state written before edits were
	// recorded, which holds whole files. Edited records that the file changed
	// between two of those applies.
	Original []byte `json:"original,omitempty"`
	Applied  []byte `json:"applied,omitempty"`
	Edited   bool   `json:"edited,omitempty"`
}

// fileSwap is one write to a config file, with what to put back if nginx
// rejects the result.
type fileSwap struct {
	path          string
	before, after []byte
}

// rewriter computes the new content of one file and the changes made to it.
type rewriter func(path, content string) (string, []nginx.Change, error)

// rewriteNginxFiles rewrites each file, reloads nginx and returns the
// rollback data. It returns no data when there is nothing to rewrite.
func rewriteNginxFiles(paths []string, rewrite rewriter, run cmdRunner, record Recorder) ([]byte, error) {
	records := make([]nginxFile, 0, len(paths))
	pending := make([]nginxFile, 0, len(paths))
	swaps := make([]fileSwap, 0, len(paths))
	for _, path := range paths {
		original, existed, err := ReadFileOrEmpty(path)
		if err != nil {
			return nil, err
		}
		if !existed {
			return nil, fmt.Errorf("%s disappeared", path)
		}
		updated, changes, err := rewrite(path, string(original))
		if err != nil {
			return nil, err
		}
		records = append(records, nginxFile{Path: path, Changes: changes})
		pending = append(pending, nginxFile{Path: path, Changes: nginx.Stamp(changes, string(original))})
		swaps = append(swaps, fileSwap{path: path, before: original, after: []byte(updated)})
	}
	if len(records) == 0 {
		return nil, nil
	}
	data, err := encodeNginxFiles(records)
	if err != nil {
		return nil, err
	}
	pendingData, err := encodeNginxFiles(pending)
	if err != nil {
		return nil, err
	}
	if err := record(pendingData); err != nil {
		return nil, err
	}
	if err := swapNginxFiles(swaps, run); err != nil {
		if errors.Is(err, errNotRestored) {
			return pendingData, err
		}
		return nil, err // the previous files are back in place, so nothing to revert
	}
	if err := reloadNginx(run); err != nil {
		return data, err
	}
	return data, nil
}

// errNotRestored means a rejected write could not be taken back.
var errNotRestored = errors.New("previous files not restored")

// swapNginxFiles writes each file's new content and tests the config. If a
// write or `nginx -t` fails, the previous content is put back.
func swapNginxFiles(swaps []fileSwap, run cmdRunner) error {
	var err error
	written := 0
	for _, s := range swaps {
		written++ // a failed write may have truncated the file, so restore it too
		if err = writeFile(s.path, s.after, 0o644); err != nil {
			break
		}
	}
	if err == nil {
		err = run("nginx", "-t")
	}
	if err == nil {
		return nil
	}
	var restoreErr error
	for _, s := range swaps[:written] {
		restoreErr = errors.Join(restoreErr, writeFile(s.path, s.before, 0o644))
	}
	if restoreErr != nil {
		return fmt.Errorf("new nginx config rejected: %w: %w", errNotRestored, errors.Join(err, restoreErr))
	}
	return fmt.Errorf("new nginx config rejected, previous files restored: %w", err)
}

func encodeNginxFiles(files []nginxFile) ([]byte, error) {
	data, err := json.Marshal(files)
	if err != nil {
		return nil, fmt.Errorf("encoding rollback data: %w", err)
	}
	return data, nil
}

func decodeNginxFiles(data []byte) ([]nginxFile, error) {
	var files []nginxFile
	if err := json.Unmarshal(data, &files); err != nil {
		return nil, fmt.Errorf("decoding rollback data: %w", err)
	}
	return files, nil
}

// mergeNginxFiles adds the changes of a later apply to the recorded ones.
func mergeNginxFiles(recorded, latest []byte) ([]byte, error) {
	files, err := decodeNginxFiles(recorded)
	if err != nil {
		return nil, err
	}
	newer, err := decodeNginxFiles(latest)
	if err != nil {
		return nil, err
	}
	for _, n := range newer {
		i := slices.IndexFunc(files, func(f nginxFile) bool { return f.Path == n.Path })
		if i < 0 {
			files = append(files, n)
			continue
		}
		files[i].Changes = append(files[i].Changes, n.Changes...)
	}
	return encodeNginxFiles(files)
}

// fileRevert is what undoing one record does to its file.
type fileRevert struct {
	swap fileSwap
	// drifted is set when restoring a whole file would discard other edits.
	drifted bool
}

// planRevert computes the revert of one file. ok is false when there is
// nothing to do, because the file holding the edits is gone.
func planRevert(f *nginxFile) (revert fileRevert, ok bool, err error) {
	current, existed, err := ReadFileOrEmpty(f.Path)
	if err != nil {
		return fileRevert{}, false, err
	}
	if !existed {
		if f.Original == nil {
			return fileRevert{}, false, nil
		}
		return fileRevert{swap: fileSwap{path: f.Path, before: f.Original, after: f.Original}}, true, nil
	}
	content, err := nginx.Undo(string(current), f.Changes)
	if err != nil {
		return fileRevert{}, false, fmt.Errorf("%s: %w", f.Path, err)
	}
	revert = fileRevert{swap: fileSwap{path: f.Path, before: current, after: []byte(content)}}
	if f.Original != nil {
		revert.swap.after = f.Original
		revert.drifted = f.Edited || !bytes.Equal([]byte(content), f.Applied)
	}
	return revert, true, nil
}

func nginxRevertWarn(data []byte) (string, bool, error) {
	files, err := decodeNginxFiles(data)
	if err != nil {
		return "", false, err
	}
	for i := range files {
		revert, _, err := planRevert(&files[i])
		if errors.Is(err, nginx.ErrChangeNotFound) {
			return err.Error() + " — --force cannot undo them, edit the file by hand", true, nil
		}
		if err != nil {
			return "", false, err
		}
		if revert.drifted {
			return files[i].Path + " has changed since apply — reverting now would discard those changes; review them, then rerun rollback with --force to revert anyway", true, nil
		}
	}
	return "", false, nil
}

// nginxRevert writes nothing unless every file can be reverted.
func nginxRevert(data []byte, run cmdRunner) error {
	files, err := decodeNginxFiles(data)
	if err != nil {
		return err
	}
	swaps := make([]fileSwap, 0, len(files))
	for i := range files {
		revert, ok, err := planRevert(&files[i])
		if err != nil {
			return err
		}
		if ok {
			swaps = append(swaps, revert.swap)
		}
	}
	if err := swapNginxFiles(swaps, run); err != nil {
		return err
	}
	return reloadNginx(run)
}
