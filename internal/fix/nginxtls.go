package fix

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

// nginxFile is one config file Apply rewrote.
type nginxFile struct {
	Path     string `json:"path"`
	Original []byte `json:"original"`
	Applied  []byte `json:"applied"`
	// Edited records that the file changed between two applies, so restoring
	// Original would drop that change.
	Edited bool `json:"edited,omitempty"`
}

func nginxTLSFix() Fix {
	return nginxTLSFixWith(runCmdOutput, runCmd)
}

// nginxTLSFixWith builds the THEMIS-NGINX-TLS fix with its effect seams
// parameterized for tests.
func nginxTLSFixWith(outRun outputRunner, run cmdRunner) Fix {
	return Fix{
		TestID:      NginxTLSTestID,
		Description: "allow only TLS 1.2/1.3 with modern ciphers in nginx (very old clients will no longer connect)",
		Check: func() (bool, error) {
			report, err := assessNginxTLS(outRun)
			if err != nil {
				// An error here would abort the whole plan. Warn says why.
				return false, nil //nolint:nilerr // unreadable config means unsatisfied
			}
			return report.Compliant(), nil
		},
		Warn: func() (string, bool, error) {
			report, err := assessNginxTLS(outRun)
			if err != nil {
				return fmt.Sprintf("cannot read the nginx config: %v", err), true, nil
			}
			if len(report.Shared) > 0 {
				return sharedMessage(report.Shared), true, nil
			}
			return "", false, nil
		},
		Apply:      func() ([]byte, error) { return nginxTLSApply(outRun, run) },
		Merge:      mergeNginxFiles,
		RevertWarn: nginxTLSRevertWarn,
		Revert:     func(data []byte) error { return nginxTLSRevert(data, run) },
	}
}

// assessNginxTLS reads the effective config. A host without nginx has
// nothing to change.
func assessNginxTLS(outRun outputRunner) (nginx.TLSReport, error) {
	config, err := readNginxTree(outRun)
	if err != nil {
		return nginx.TLSReport{}, err
	}
	return nginx.AssessTLS(config), nil
}

// readNginxTree reads the effective config with `nginx -T`. It returns no
// config on a host without nginx.
func readNginxTree(outRun outputRunner) ([]nginx.Directive, error) {
	out, err := outRun("nginx", "-T")
	if errors.Is(err, binpath.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("nginx -T: %w: %s", err, strings.TrimSpace(out))
	}
	config, err := nginx.Parse(out)
	if err != nil {
		return nil, err
	}
	// sites-enabled entries and snippets are often symlinks. Resolving them
	// shows when two names are one file.
	nginx.RenameFiles(config, resolvedPath)
	return config, nil
}

// resolvedPath follows symlinks. A path that cannot be resolved is returned
// as is, so that reading it later reports the problem.
func resolvedPath(name string) string {
	path, err := filepath.EvalSymlinks(name)
	if err != nil {
		return name
	}
	return path
}

func sharedMessage(shared []nginx.Directive) string {
	return fmt.Sprintf("%s in %s is also used outside the http block — edit it by hand", shared[0].Name, shared[0].File)
}

func nginxTLSApply(outRun outputRunner, run cmdRunner) ([]byte, error) {
	report, err := assessNginxTLS(outRun)
	if err != nil {
		return nil, err
	}
	if len(report.Shared) > 0 {
		return nil, errors.New(sharedMessage(report.Shared))
	}
	files, err := planNginxFiles(report)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil
	}
	data, err := json.Marshal(files)
	if err != nil {
		return nil, fmt.Errorf("encoding rollback data: %w", err)
	}
	if err := swapNginxFiles(files, run); err != nil {
		return nil, err // the originals are back in place, so nothing to revert
	}
	if err := reloadNginx(run); err != nil {
		return data, err
	}
	return data, nil
}

// planNginxFiles computes the new content of every file the report touches.
// The report names each file by its resolved path.
func planNginxFiles(report nginx.TLSReport) ([]nginxFile, error) { //nolint:gocritic // report is read-only
	var paths []string
	for _, d := range report.Weak {
		paths = append(paths, d.File)
	}
	if len(report.Missing) > 0 {
		paths = append(paths, report.HTTP.File)
	}
	slices.Sort(paths)

	var files []nginxFile
	for _, path := range slices.Compact(paths) {
		original, existed, err := ReadFileOrEmpty(path)
		if err != nil {
			return nil, err
		}
		if !existed {
			return nil, fmt.Errorf("%s disappeared", path)
		}
		updated, err := report.Rewrite(path, string(original))
		if err != nil {
			return nil, err
		}
		files = append(files, nginxFile{Path: path, Original: original, Applied: []byte(updated)})
	}
	return files, nil
}

// swapNginxFiles writes each file's Applied content and tests the config.
// If a write or `nginx -t` fails, the Original content is put back.
func swapNginxFiles(files []nginxFile, run cmdRunner) error {
	var err error
	written := 0
	for _, f := range files {
		written++ // a failed write may have truncated the file, so restore it too
		if err = writeFile(f.Path, f.Applied, 0o644); err != nil {
			break
		}
	}
	if err == nil {
		err = run("nginx", "-t")
	}
	if err == nil {
		return nil
	}
	for _, f := range files[:written] {
		err = errors.Join(err, writeFile(f.Path, f.Original, 0o644))
	}
	return fmt.Errorf("new nginx config rejected, previous files restored: %w", err)
}

// reloadNginx reloads a running nginx and leaves a stopped one stopped.
func reloadNginx(run cmdRunner) error {
	return run("systemctl", "try-reload-or-restart", "nginx")
}

func decodeNginxFiles(data []byte) ([]nginxFile, error) {
	var files []nginxFile
	if err := json.Unmarshal(data, &files); err != nil {
		return nil, fmt.Errorf("decoding rollback data: %w", err)
	}
	return files, nil
}

// mergeNginxFiles keeps each file's first original and latest applied
// content across applies.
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
		files[i].Edited = files[i].Edited || !bytes.Equal(n.Original, files[i].Applied)
		files[i].Applied = n.Applied
	}
	data, err := json.Marshal(files)
	if err != nil {
		return nil, fmt.Errorf("encoding rollback data: %w", err)
	}
	return data, nil
}

func nginxTLSRevertWarn(data []byte) (string, bool, error) {
	files, err := decodeNginxFiles(data)
	if err != nil {
		return "", false, err
	}
	for _, f := range files {
		if f.Edited {
			return f.Path + " was edited between two applies — reverting would discard that edit; review it, then rerun rollback with --force to revert anyway", true, nil
		}
		msg, detected, err := driftWarning(f.Path, string(f.Applied))
		if err != nil || detected {
			return msg, detected, err
		}
	}
	return "", false, nil
}

func nginxTLSRevert(data []byte, run cmdRunner) error {
	files, err := decodeNginxFiles(data)
	if err != nil {
		return err
	}
	restore := make([]nginxFile, 0, len(files))
	for _, f := range files {
		current, existed, err := ReadFileOrEmpty(f.Path)
		if err != nil {
			return err
		}
		if !existed {
			current = f.Original
		}
		restore = append(restore, nginxFile{Path: f.Path, Original: current, Applied: f.Original})
	}
	if err := swapNginxFiles(restore, run); err != nil {
		return err
	}
	return reloadNginx(run)
}
