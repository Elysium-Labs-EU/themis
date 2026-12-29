package fix

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

func sshPair(path string) (passwd, root Fix) {
	reload := func() error { return nil }
	passwd = sshDisableDirectiveFixAt("SSH-7408-PASSWDAUTH", "t", path, fakeSSHD(path), reload, "PasswordAuthentication")
	root = sshDisableDirectiveFixAt("SSH-7408-ROOTLOGIN", "t", path, fakeSSHD(path), reload, "PermitRootLogin")
	return passwd, root
}

func TestSSHFixesRollBackInBothOrders(t *testing.T) {
	const original = "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\n"
	for _, tc := range []struct {
		name        string
		passwdFirst bool
	}{{"first applied first", true}, {"last applied first", false}} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sshd_config")
			seedFile(t, path, original)
			passwd, root := sshPair(path)
			passwdData := mustApply(t, passwd, nil)
			rootData := mustApply(t, root, nil)

			first, firstData, second, secondData := passwd, passwdData, root, rootData
			stillSet, restored := "PermitRootLogin", "PasswordAuthentication"
			if !tc.passwdFirst {
				first, firstData, second, secondData = root, rootData, passwd, passwdData
				stillSet, restored = restored, stillSet
			}

			assertRevertWarn(t, first, firstData, false)
			if err := first.Revert(firstData); err != nil {
				t.Fatalf("first Revert: %v", err)
			}
			got := readString(t, path)
			if DirectiveValue(got, stillSet) != "no" || DirectiveValue(got, restored) != "yes" {
				t.Fatalf("after first rollback:\n%s", got)
			}
			assertRevertWarn(t, second, secondData, false)
			if err := second.Revert(secondData); err != nil {
				t.Fatalf("second Revert: %v", err)
			}
			assertContent(t, path, original)
		})
	}
}

func TestSSHRollbackKeepsHandEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, path, "PermitRootLogin yes\n")
	_, root := sshPair(path)
	data := mustApply(t, root, nil)
	seedFile(t, path, "Port 2222\n"+readString(t, path)+"X11Forwarding no\n")

	assertRevertWarn(t, root, data, false)
	if err := root.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	got := readString(t, path)
	if !strings.Contains(got, "Port 2222\n") || !strings.Contains(got, "X11Forwarding no\n") {
		t.Errorf("hand edits lost:\n%s", got)
	}
	assertContent(t, path, "Port 2222\nPermitRootLogin yes\nX11Forwarding no\n")
}

// State written before edits were recorded holds the whole original file.
func TestSSHRollbackFromWholeFileState(t *testing.T) {
	const original = "PermitRootLogin yes\n"
	const applied = "PermitRootLogin no"
	legacyApplied := "#PermitRootLogin yes\n" + applied
	for _, tc := range []struct {
		name, current string
		drifted       bool
	}{
		{"untouched since apply", legacyApplied, false},
		{"edited since apply", legacyApplied + "\nPort 2222", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sshd_config")
			seedFile(t, path, tc.current)
			_, root := sshPair(path)
			assertRevertWarn(t, root, []byte(original), tc.drifted)
			if err := root.Revert([]byte(original)); err != nil {
				t.Fatalf("Revert: %v", err)
			}
			assertContent(t, path, original)
		})
	}
}

func TestSSHRerunOverWholeFileState(t *testing.T) {
	const original = "PermitRootLogin yes\n"
	path := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, path, "#PermitRootLogin yes\nPermitRootLogin no")
	_, root := sshPair(path)

	data := mustApply(t, root, []byte(original))
	assertRevertWarn(t, root, data, false)
	if err := root.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, path, original)
}

// Records written before the line moved to the top hold a block at the end.
func TestSSHRollbackOfABlockAtTheEnd(t *testing.T) {
	const original = "PermitRootLogin yes\nPort 22"
	const commented = "#PermitRootLogin yes (themis#1)"
	const block = "\n# Added by themis (themis#2)\nPermitRootLogin no"
	path := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, path, commented+"\nPort 22"+block)
	recorded, err := encodeSSHDRecord(sshdRecord{
		Changes:  []nginx.Change{{Old: "PermitRootLogin yes", New: commented}, {New: block}},
		Original: nil, // only the edits are recorded
	})
	if err != nil {
		t.Fatal(err)
	}
	passwd, root := sshPair(path)
	passwdData := mustApply(t, passwd, nil)

	assertRevertWarn(t, root, recorded, false)
	if err := root.Revert(recorded); err != nil {
		t.Fatalf("Revert of the old record: %v", err)
	}
	if err := passwd.Revert(passwdData); err != nil {
		t.Fatalf("Revert of the new record: %v", err)
	}
	assertContent(t, path, original)
}

func TestSSHRollbackKeepsLayout(t *testing.T) {
	for name, original := range map[string]string{
		"no trailing newline": "Port 22",
		"crlf":                "PermitRootLogin yes\r\nPasswordAuthentication yes\r\n",
		"match block":         "Port 22\nMatch User deploy\n    PasswordAuthentication yes\n",
		"empty":               "",
	} {
		for _, passwdFirst := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "sshd_config")
				seedFile(t, path, original)
				passwd, root := sshPair(path)
				fixes := []Fix{passwd, root}
				data := [][]byte{mustApply(t, passwd, nil), mustApply(t, root, nil)}
				order := []int{0, 1}
				if !passwdFirst {
					order = []int{1, 0}
				}
				for _, i := range order {
					if err := fixes[i].Revert(data[i]); err != nil {
						t.Fatalf("Revert %s: %v", fixes[i].TestID, err)
					}
				}
				assertContent(t, path, original)
			})
		}
	}
}

func TestSSHRevertReloadFailureCanBeRetried(t *testing.T) {
	const original = "PermitRootLogin yes\n"
	path := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, path, original)
	var reloadErr error
	f := sshDisableDirectiveFixAt("T", "t", path, fakeSSHD(path), func() error { return reloadErr }, "PermitRootLogin")
	data := mustApply(t, f, nil)
	applied := readString(t, path)

	reloadErr = errors.New("reload failed")
	if err := f.Revert(data); !errors.Is(err, reloadErr) {
		t.Fatalf("Revert error = %v, want the reload error", err)
	}
	assertContent(t, path, applied)

	reloadErr = nil
	if err := f.Revert(data); err != nil {
		t.Fatalf("retried Revert: %v", err)
	}
	assertContent(t, path, original)
}

func readString(t *testing.T, path string) string {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(got)
}
