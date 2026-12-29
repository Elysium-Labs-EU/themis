package fix

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

// Regression tests for issue #202: after a second apply, rollback must still
// restore what the host looked like before the first one.

// applyRecorded runs f.Apply and records its revert data the way cmd's
// `apply` does, including when Apply fails partway.
func applyRecorded(t *testing.T, f Fix, recorded []byte) ([]byte, error) { //nolint:gocritic // test helper
	t.Helper()
	data, applyErr := f.Apply(noRecord)
	if data == nil {
		return recorded, applyErr
	}
	if recorded == nil || f.Merge == nil {
		return data, applyErr
	}
	merged, err := f.Merge(recorded, data)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	return merged, applyErr
}

func mustApply(t *testing.T, f Fix, recorded []byte) []byte { //nolint:gocritic // test helper
	t.Helper()
	data, err := applyRecorded(t, f, recorded)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return data
}

func seedFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("seed %s: %v", path, err)
	}
}

func assertContent(t *testing.T, path, want string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(got) != want {
		t.Errorf("%s = %q, want %q", path, got, want)
	}
}

func assertRevertWarn(t *testing.T, f Fix, data []byte, want bool) { //nolint:gocritic // test helper
	t.Helper()
	msg, detected, err := f.RevertWarn(data)
	if err != nil {
		t.Fatalf("RevertWarn: %v", err)
	}
	if detected != want {
		t.Errorf("RevertWarn detected = %v (%q), want %v", detected, msg, want)
	}
}

// fakeUfw models the ufw state the firewall fix reads and writes.
type fakeUfw struct {
	incoming  string
	ports     []string
	installed bool
	active    bool
}

func (u *fakeUfw) run(name string, args ...string) error {
	cmd := name + " " + strings.Join(args, " ")
	switch {
	case cmd == "apt-get install -y ufw":
		u.installed, u.incoming = true, "deny"
	case cmd == "apt-get remove -y ufw":
		*u = fakeUfw{}
	case cmd == "ufw --force enable":
		u.active = true
	case cmd == "ufw --force disable":
		u.active = false
	case strings.HasPrefix(cmd, "ufw default "):
		u.incoming, _, _ = strings.Cut(strings.TrimPrefix(cmd, "ufw default "), " ")
	case strings.HasPrefix(cmd, "ufw allow "):
		u.ports = append(u.ports, strings.TrimPrefix(cmd, "ufw allow "))
	case strings.HasPrefix(cmd, "ufw delete allow "):
		port := strings.TrimPrefix(cmd, "ufw delete allow ")
		u.ports = slices.DeleteFunc(u.ports, func(p string) bool { return p == port })
	default:
		return errors.New("unexpected command: " + cmd)
	}
	return nil
}

func (u *fakeUfw) status(string, ...string) (string, error) {
	if !u.active {
		return "Status: inactive\n", nil
	}
	out := "Status: active\nDefault: " + u.incoming + " (incoming), allow (outgoing)\n"
	for _, p := range u.ports {
		out += p + "                     ALLOW IN    Anywhere\n"
	}
	return out, nil
}

func (u *fakeUfw) fix(sshdPath string) Fix {
	return firewallDefaultDenyFixWith(fakePorts(sshdPath), u.run, u.status, func(string) bool { return u.installed })
}

func TestFirewallRerunKeepsOriginal(t *testing.T) {
	sshd := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, sshd, "Port 22\n")
	u := &fakeUfw{installed: true, incoming: "allow"}
	f := u.fix(sshd)

	data := mustApply(t, f, nil)
	// sshd moves to a second port, so the next apply has a rule to add.
	seedFile(t, sshd, "Port 22\nPort 2222\n")
	data = mustApply(t, f, data)

	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if u.active || len(u.ports) != 0 {
		t.Errorf("after rollback active = %v, ports = %v; want inactive with no rules", u.active, u.ports)
	}
}

func TestFirewallRerunStillRemovesInstalledUfw(t *testing.T) {
	sshd := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, sshd, "Port 22\n")
	u := &fakeUfw{}
	f := u.fix(sshd)

	data := mustApply(t, f, nil)
	u.active = false
	data = mustApply(t, f, data)

	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if u.installed {
		t.Error("ufw is still installed after rollback")
	}
}

func TestSSHRerunKeepsOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	original := "PermitRootLogin yes\n"
	seedFile(t, path, original)
	f := sshDisableDirectiveFixAt("T", "t", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")

	data := mustApply(t, f, nil)
	seedFile(t, path, "PermitRootLogin yes\n"+readString(t, path))
	data = mustApply(t, f, data)

	// Both applies' edits are undone and the line added between them stays.
	assertRevertWarn(t, f, data, false)
	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, path, "PermitRootLogin yes\n"+original)
}

func TestSSHRerunAfterReplacedFileLeavesItUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, path, "PermitRootLogin yes\n")
	f := sshDisableDirectiveFixAt("T", "t", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")

	data := mustApply(t, f, nil)
	seedFile(t, path, "PermitRootLogin yes\n")
	data = mustApply(t, f, data)
	applied := readString(t, path)

	// The first apply's edits are gone, so rollback cannot undo them.
	assertRevertWarn(t, f, data, true)
	if err := f.Revert(data); !errors.Is(err, nginx.ErrChangeNotFound) {
		t.Errorf("Revert error = %v, want ErrChangeNotFound", err)
	}
	assertContent(t, path, applied)
}

func TestAutoUpdatesRerunKeepsOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "20auto-upgrades")
	installed := false
	var removed bool
	f := autoUpdatesFixWith(path, func(_ string, args ...string) error {
		installed = args[0] == "install"
		removed = args[0] == "remove"
		return nil
	}, func(string) bool { return installed })

	data := mustApply(t, f, nil)
	seedFile(t, path, "APT::Periodic::Unattended-Upgrade \"0\";\n")
	data = mustApply(t, f, data)

	assertRevertWarn(t, f, data, true)
	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("config still exists after rollback: %v", err)
	}
	if !removed {
		t.Error("unattended-upgrades was not removed")
	}
}

func TestSysctlRerunKeepsOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "60-themis.conf")
	live := map[string]string{}
	for _, key := range sysctlKeys() {
		live[key] = "9"
	}
	f := sysctlFixAt(path,
		func(_ string, args ...string) (string, error) { return live[args[1]], nil },
		func(_ string, args ...string) error {
			key, value, _ := strings.Cut(args[1], "=")
			live[key] = value
			return nil
		},
		func() error { return nil },
	)

	data := mustApply(t, f, nil)
	for _, kv := range sysctlDesiredKV() {
		live[kv.Key] = kv.Value
	}
	data = mustApply(t, f, data)

	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("drop-in still exists after rollback: %v", err)
	}
	for key, value := range live {
		if value != "9" {
			t.Errorf("%s = %s after rollback, want 9", key, value)
		}
	}
}

// A first apply that fails to enable the service leaves the package
// installed. The retry must not record that as the original state.
func TestFail2banRetryKeepsOriginal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jail.local")
	installed, failEnable := false, true
	r := &fakeRunner{}
	run := func(name string, args ...string) error {
		cmd := name + " " + strings.Join(args, " ")
		if failEnable && strings.Contains(cmd, "enable --now") {
			return errors.New("enable failed")
		}
		if strings.Contains(cmd, "is-enabled") && !r.active {
			return errors.New("disabled")
		}
		if strings.Contains(cmd, "apt-get install") {
			installed = true
		}
		return r.isActive(name, args...)
	}
	f := fail2banFixWith(path, run, func(string) bool { return installed })

	data, err := applyRecorded(t, f, nil)
	if err == nil {
		t.Fatal("expected the first Apply to fail")
	}
	failEnable = false
	data = mustApply(t, f, data)

	if err := f.Revert(data); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	if !slices.Contains(r.calls, "apt-get remove -y fail2ban") {
		t.Errorf("fail2ban was not removed: %v", r.calls)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("jail.local still exists after rollback: %v", err)
	}
}

// Each apply may exempt a different network. That alone is not drift.
func TestFail2banRerunWithOtherTrustIsNotDrift(t *testing.T) {
	for name, cidrs := range map[string][2]string{
		"second network": {"203.0.113.5/32", "198.51.100.7/32"},
		"no exemption":   {"203.0.113.5/32", ""},
		"added later":    {"", "203.0.113.5/32"},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "jail.local")
			original := "[sshd]\nenabled = false\n"
			seedFile(t, path, original)
			r := &fakeRunner{}
			f := fail2banFixWith(path, r.isActive, func(string) bool { return true })

			f.SetTrust(cidrs[0])
			data := mustApply(t, f, nil)
			f.SetTrust(cidrs[1])
			data = mustApply(t, f, data)

			assertRevertWarn(t, f, data, false)
			if err := f.Revert(data); err != nil {
				t.Fatalf("Revert: %v", err)
			}
			assertContent(t, path, original)
		})
	}
}

func TestFail2banRerunWarnsAboutEditBetweenApplies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "jail.local")
	seedFile(t, path, "[sshd]\nenabled = false\n")
	r := &fakeRunner{}
	f := fail2banFixWith(path, r.isActive, func(string) bool { return true })

	data := mustApply(t, f, nil)
	seedFile(t, path, "[sshd]\nenabled = false\nmaxretry = 3\n")
	data = mustApply(t, f, data)

	assertRevertWarn(t, f, data, true)
}

func TestSysctlMergeAddsNewKeys(t *testing.T) {
	got := mergeSysctlState(
		sysctlState{PrevValues: []sysctlKV{{Key: "a", Value: "1"}}},
		sysctlState{PrevValues: []sysctlKV{{Key: "a", Value: "2"}, {Key: "b", Value: "3"}}},
	)
	want := []sysctlKV{{Key: "a", Value: "1"}, {Key: "b", Value: "3"}}
	if !slices.Equal(got.PrevValues, want) {
		t.Errorf("PrevValues = %v, want %v", got.PrevValues, want)
	}
}

func TestMergeStateRejectsBadData(t *testing.T) {
	merge := func(recorded, _ int) int { return recorded }
	for name, pair := range map[string][2]string{"recorded": {"x", "1"}, "latest": {"1", "x"}} {
		if _, err := mergeState([]byte(pair[0]), []byte(pair[1]), merge); err == nil {
			t.Errorf("bad %s data: expected an error", name)
		}
	}
}
