package cmd

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/fix"
	"github.com/Elysium-Labs-EU/themis/internal/state"
	"github.com/spf13/cobra"
)

// TestKilledApplyKeepsRollbackRecord kills a real process while a fix is
// writing (issue #201). The test runs itself as the process to kill.
func TestKilledApplyKeepsRollbackRecord(t *testing.T) {
	if dir := os.Getenv("THEMIS_KILL_DIR"); dir != "" {
		apply := func(record fix.Recorder) ([]byte, error) {
			if err := record([]byte("original")); err != nil {
				return nil, err
			}
			if err := os.WriteFile(filepath.Join(dir, "config"), []byte("changed"), 0o600); err != nil {
				return nil, err
			}
			return []byte("original"), syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
		var snap state.Snapshot
		_, _ = applyAndSave(&cobra.Command{}, filepath.Join(dir, "state.json"), apply, &PlannedFix{TestID: "KRNL-6000"}, &snap)
		select {} // wait for the signal
	}

	dir := t.TempDir()
	child := exec.Command(os.Args[0], "-test.run=^TestKilledApplyKeepsRollbackRecord$")
	child.Env = append(os.Environ(), "THEMIS_KILL_DIR="+dir)
	if err := child.Run(); err == nil {
		t.Fatal("child was not killed")
	}
	if got, err := os.ReadFile(filepath.Join(dir, "config")); err != nil || string(got) != "changed" {
		t.Fatalf("config = %q, %v; want the fix's write", got, err)
	}
	snap, err := state.LoadOrEmpty(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Entries) != 1 {
		t.Fatalf("rollback entries = %d, want 1: the host changed with no record", len(snap.Entries))
	}
}

func TestFailedApplyDropsWhatItRecorded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	apply := func(record fix.Recorder) ([]byte, error) {
		if err := record([]byte(`{}`)); err != nil {
			return nil, err
		}
		return nil, errors.New("rejected, previous files restored")
	}

	var snap state.Snapshot
	outcome, err := applyAndSave(&cobra.Command{}, path, apply, &PlannedFix{TestID: "KRNL-6000"}, &snap)
	if err != nil || outcome != outcomeFailed {
		t.Fatalf("applyAndSave = %v, %v", outcome, err)
	}
	if _, statErr := os.Stat(path); !errors.Is(statErr, os.ErrNotExist) || len(snap.Entries) != 0 {
		t.Errorf("state file stat = %v, entries = %d; want neither", statErr, len(snap.Entries))
	}

	// What an earlier run recorded stays.
	snap.Entries = []state.Entry{{TestID: "KRNL-6000", RevertData: []byte(`{}`)}}
	if _, rerunErr := applyAndSave(&cobra.Command{}, path, apply, &PlannedFix{TestID: "KRNL-6000"}, &snap); rerunErr != nil {
		t.Fatal(rerunErr)
	}
	saved, err := state.Load(path)
	if err != nil || len(saved.Entries) != 1 || string(saved.Entries[0].RevertData) != `{}` {
		t.Errorf("saved = %+v, %v; want the earlier record", saved.Entries, err)
	}
}

func TestApplyStopsWhenItCannotRecord(t *testing.T) {
	dir := t.TempDir()
	seed := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(seed, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	apply := func(record fix.Recorder) ([]byte, error) {
		if err := record([]byte("original")); err != nil {
			return nil, err
		}
		t.Error("the fix went on to change the host")
		return []byte("original"), nil
	}

	var snap state.Snapshot
	if _, err := applyAndSave(&cobra.Command{}, filepath.Join(seed, "state.json"), apply, &PlannedFix{TestID: "KRNL-6000"}, &snap); err == nil {
		t.Error("applyAndSave = nil error, want the run to stop")
	}
}

// The final data is merged with what earlier runs recorded, not with what this
// run recorded before the change.
func TestApplyMergesWithEarlierRunsOnly(t *testing.T) {
	const testID = "THEMIS-TEST-KILL"
	fix.Registry[testID] = fix.Fix{Merge: func(recorded, latest []byte) ([]byte, error) {
		return append(append([]byte{}, recorded...), latest...), nil
	}}
	t.Cleanup(func() { delete(fix.Registry, testID) })
	apply := func(record fix.Recorder) ([]byte, error) {
		if err := record([]byte("p")); err != nil {
			return nil, err
		}
		return []byte("f"), nil
	}

	snap := state.Snapshot{Entries: []state.Entry{{TestID: testID, RevertData: []byte("x")}}}
	path := filepath.Join(t.TempDir(), "state.json")
	if _, err := applyAndSave(&cobra.Command{}, path, apply, &PlannedFix{TestID: testID}, &snap); err != nil {
		t.Fatal(err)
	}
	if got := string(snap.Entries[0].RevertData); got != "xf" {
		t.Errorf("revert data = %q, want xf", got)
	}
}
