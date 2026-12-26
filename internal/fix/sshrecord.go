package fix

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

// sshdRecord is the rollback data of one SSH fix.
type sshdRecord struct {
	// Original is set only for state written before edits were recorded,
	// which holds the whole file. nil means rollback reverses Changes alone.
	Original *[]byte        `json:"original,omitempty"`
	Changes  []nginx.Change `json:"changes,omitempty"`
}

// disableDirective sets key to value in the global scope the way setDirective
// does, and returns the changes it made. Every line it writes carries a mark,
// so each change can be found again. Pure — no I/O.
func disableDirective(content, key, value string) (string, []nginx.Change) {
	lines := strings.SplitAfter(content, "\n")
	globalEnd := len(lines)
	if idx := firstMatchLineIndex(lines); idx >= 0 {
		globalEnd = idx
	}

	used := content
	nextMark := func() string {
		m := nginx.NextMark(used)
		used += m
		return m
	}

	var changes []nginx.Change
	found := false
	for i, line := range lines[:globalEnd] {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], key) {
			continue
		}
		if fields[1] == value {
			found = true
			continue
		}
		body := strings.TrimRight(line, "\r\n")
		commented := "#" + body + " " + nextMark()
		changes = append(changes, nginx.Change{Old: body, New: commented})
		lines[i] = commented + line[len(body):]
	}

	head := strings.Join(lines[:globalEnd], "")
	tail := strings.Join(lines[globalEnd:], "")
	if found {
		return head + tail, changes
	}
	block := "# Added by themis " + nextMark() + "\n" + key + " " + value
	// Keep the file's trailing newline, or lack of one, so that removing one
	// block never joins the lines around another.
	if head == "" || strings.HasSuffix(head, "\n") {
		block += "\n"
	} else {
		block = "\n" + block
	}
	return head + block + tail, append(changes, nginx.Change{New: block})
}

func encodeSSHDRecord(r sshdRecord) ([]byte, error) {
	data, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("encoding rollback data: %w", err)
	}
	return data, nil
}

// decodeSSHDRecord reads rollback data. Data that is not a record is the whole
// original sshd_config, which is never valid JSON.
func decodeSSHDRecord(data []byte) sshdRecord {
	var r sshdRecord
	if err := json.Unmarshal(data, &r); err != nil {
		return sshdRecord{Changes: nil, Original: &data}
	}
	return r
}

// mergeSSHDRecords adds the changes of a later apply to the recorded ones.
func mergeSSHDRecords(recorded, latest []byte) ([]byte, error) {
	first := decodeSSHDRecord(recorded)
	first.Changes = append(first.Changes, decodeSSHDRecord(latest).Changes...)
	return encodeSSHDRecord(first)
}

// sshdRevert is what undoing one record does to sshd_config.
type sshdRevert struct {
	before, after []byte
	// drifted is set when restoring a whole file would discard other edits.
	drifted bool
}

// planSSHDRevert computes the revert of record. ok is false when there is
// nothing to do, because the file holding the edits is gone.
func planSSHDRevert(path string, record sshdRecord, key, value string) (revert sshdRevert, ok bool, err error) {
	current, existed, err := ReadFileOrEmpty(path)
	if err != nil {
		return sshdRevert{}, false, err
	}
	if !existed {
		if record.Original == nil {
			return sshdRevert{}, false, nil
		}
		return sshdRevert{before: *record.Original, after: *record.Original, drifted: false}, true, nil
	}
	content, err := nginx.Undo(string(current), record.Changes)
	if err != nil {
		return sshdRevert{}, false, fmt.Errorf("%s: %w", path, err)
	}
	if record.Original == nil {
		return sshdRevert{before: current, after: []byte(content), drifted: false}, true, nil
	}
	return sshdRevert{
		before:  current,
		after:   *record.Original,
		drifted: content != setDirective(string(*record.Original), key, value),
	}, true, nil
}

func sshdRevertWarn(path string, data []byte, key, value string) (message string, detected bool, err error) {
	revert, _, err := planSSHDRevert(path, decodeSSHDRecord(data), key, value)
	if errors.Is(err, nginx.ErrChangeNotFound) {
		return err.Error() + " — --force cannot undo them, edit the file by hand", true, nil
	}
	if err != nil {
		return "", false, err
	}
	if revert.drifted {
		return path + " has changed since apply — reverting now would discard those changes; review them, then rerun rollback with --force to revert anyway", true, nil
	}
	return "", false, nil
}

// revertSSHD puts the previous content back if reload fails, so that a retry
// still finds the recorded edits.
func revertSSHD(path string, data []byte, key, value string, reload func() error) error {
	revert, ok, err := planSSHDRevert(path, decodeSSHDRecord(data), key, value)
	if err != nil || !ok {
		return err
	}
	if err := writeFile(path, revert.after, 0o600); err != nil {
		return err
	}
	if err := reload(); err != nil {
		return errors.Join(err, writeFile(path, revert.before, 0o600))
	}
	return nil
}
