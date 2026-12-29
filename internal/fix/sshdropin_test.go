package fix

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
)

func noReload() error { return nil }

func assertCheck(t *testing.T, f Fix, want bool) { //nolint:gocritic // test helper
	t.Helper()
	got, err := f.Check()
	if err != nil || got != want {
		t.Fatalf("%s Check = %v, %v; want %v", f.TestID, got, err, want)
	}
}

// A drop-in that turns a hardened value back on is found, beaten without being
// edited, and restored by rollback.
func TestSSHFixBeatsADropIn(t *testing.T) {
	path, dropIn := seedDropIn(t, "PasswordAuthentication no\nPermitRootLogin no\n", "PasswordAuthentication yes\nPermitRootLogin yes\n")
	original, originalDropIn := readString(t, path), readString(t, dropIn)

	for _, key := range []string{"PermitRootLogin", "PasswordAuthentication"} {
		f := sshDisableDirectiveFixAt("T", "t", path, fakeSSHD(path), noReload, key)
		assertCheck(t, f, false)
		data := mustApply(t, f, nil)
		assertCheck(t, f, true)
		assertContent(t, dropIn, originalDropIn)
		if err := f.Revert(data); err != nil {
			t.Fatalf("Revert: %v", err)
		}
		assertContent(t, path, original)
		assertCheck(t, f, false)
	}
}

func TestSSHCheckAcceptsAValueSetOnlyInADropIn(t *testing.T) {
	path, _ := seedDropIn(t, "PermitRootLogin yes\n", "PermitRootLogin no\n")
	assertCheck(t, sshDisableDirectiveFixAt("T", "t", path, fakeSSHD(path), noReload, "PermitRootLogin"), true)
}

func TestSSHCheckDoesNotGuess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, path, "PermitRootLogin no\n")
	boom := errors.New("boom")
	for name, effective := range map[string]sshdReader{
		"sshd fails":         func() (string, error) { return "", boom },
		"keyword not listed": func() (string, error) { return "port 22\n", nil },
	} {
		f := sshDisableDirectiveFixAt("T", "t", path, effective, noReload, "PermitRootLogin")
		if ok, err := f.Check(); err == nil || ok {
			t.Errorf("%s: Check = %v, %v; want an error", name, ok, err)
		}
	}
}

// When sshd does not pick the edit up, the file is put back and sshd is not
// reloaded.
func TestSSHApplyUndoesAnEditSSHDDoesNotUse(t *testing.T) {
	const original = "Port 22\nPermitRootLogin yes\n"
	for name, effective := range map[string]sshdReader{
		"value unchanged": func() (string, error) { return "permitrootlogin yes\n", nil },
		"config rejected": func() (string, error) { return "", errors.New("bad configuration option") },
	} {
		path := filepath.Join(t.TempDir(), "sshd_config")
		seedFile(t, path, original)
		f := sshDisableDirectiveFixAt("T", "t", path, effective, func() error {
			t.Errorf("%s: sshd was reloaded", name)
			return nil
		}, "PermitRootLogin")

		data, err := f.Apply(noRecord)
		if err == nil || data != nil {
			t.Errorf("%s: Apply = %q, %v; want an error and nothing to undo", name, data, err)
		}
		assertContent(t, path, original)
	}
}

// Root login turned off in a drop-in leaves root's own key useless, so the
// lockout guard has to see it.
func TestSSHLockoutGuardSeesADropIn(t *testing.T) {
	rootOnly := func() ([]account, error) { return []account{rootAccount}, nil }
	path, _ := seedDropIn(t, "", "PermitRootLogin no\n")
	original := readString(t, path)
	if _, err := sshPasswordAuthFixWith(path, fakeSSHD(path), fakeSSHDFor(path), noReload, rootOnly).Apply(noRecord); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("Apply error = %v, want a refusal", err)
	}
	assertContent(t, path, original)

	failing := func() (string, error) { return "", errors.New("boom") }
	if _, err := sshPermitRootLoginFixWith(path, failing, fakeSSHDFor(path), noReload, rootOnly).Apply(noRecord); err == nil {
		t.Error("Apply went ahead without knowing the other setting")
	}
	assertContent(t, path, original)
}

// The host running the tests may have no key for root, so this looks at the
// accounts that count and not at the refusal.
func TestFallbackAccountsDropsRootWhenADropInDisablesTheOtherSetting(t *testing.T) {
	accounts := []account{rootAccount, user("/home/a")}
	for dropIn, want := range map[string][]account{
		"PermitRootLogin no\n":  {user("/home/a")},
		"PermitRootLogin yes\n": accounts,
	} {
		path, _ := seedDropIn(t, "", dropIn)
		config, err := fakeSSHD(path)()
		if err != nil {
			t.Fatal(err)
		}
		if got, err := fallbackAccounts(config, accounts, "PermitRootLogin"); err != nil || !slices.Equal(got, want) {
			t.Errorf("%q: accounts = %v, %v; want %v", dropIn, got, err, want)
		}
	}
	if _, err := fallbackAccounts("port 22\n", accounts, "PermitRootLogin"); err == nil {
		t.Error("an unknown setting was taken as an answer")
	}
}

func TestFirewallAllowsAPortSetInADropIn(t *testing.T) {
	path, _ := seedDropIn(t, "", "Port 2222\n")
	u := &fakeUfw{installed: true, active: true, incoming: "deny", ports: []string{"22/tcp"}}
	f := u.fix(path)

	assertCheck(t, f, false)
	mustApply(t, f, nil)
	assertCheck(t, f, true)
	if !slices.Contains(u.ports, "2222/tcp") {
		t.Errorf("allowed ports = %v, want 2222/tcp among them", u.ports)
	}
}

// Without the ports, the firewall fix neither passes nor changes anything,
// whether ufw is there or not.
func TestFirewallDoesNotGuessThePort(t *testing.T) {
	boom := errors.New("boom")
	for _, installed := range []bool{true, false} {
		u := &fakeUfw{installed: installed}
		before := *u
		f := firewallDefaultDenyFixWith(func() ([]string, error) { return nil, boom }, u.run, u.status, func(string) bool { return u.installed })
		if ok, err := f.Check(); ok || !errors.Is(err, boom) {
			t.Errorf("Check = %v, %v; want the error", ok, err)
		}
		if data, err := f.Apply(noRecord); data != nil || !errors.Is(err, boom) {
			t.Errorf("Apply = %q, %v; want the error and nothing to undo", data, err)
		}
		if u.installed != before.installed || u.active || len(u.ports) != 0 {
			t.Errorf("ufw changed to %+v", *u)
		}
	}
}

func TestSSHListenPortsFrom(t *testing.T) {
	missing := fmt.Errorf("running sshd -T: %w", binpath.ErrNotFound)
	present := filepath.Join(t.TempDir(), "sshd_config")
	seedFile(t, present, "Port 2222\n")
	absent := filepath.Join(t.TempDir(), "sshd_config")
	for _, tc := range []struct {
		err       error
		name      string
		path      string
		effective string
		want      []string
		wantErr   bool
	}{
		{name: "listed", path: present, effective: "listenaddress 0.0.0.0:2222\n", want: []string{"2222"}},
		{name: "sshd not installed", path: absent, err: missing, want: []string{"22"}},
		{name: "sshd not found but configured", path: present, err: missing, wantErr: true},
		{name: "sshd fails", path: absent, err: os.ErrPermission, wantErr: true},
		{name: "nothing listed", path: present, effective: "port 22\n", wantErr: true},
	} {
		got, err := sshListenPortsFrom(tc.path, func() (string, error) { return tc.effective, tc.err })
		if (err != nil) != tc.wantErr || !slices.Equal(got, tc.want) {
			t.Errorf("%s: ports = %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
}
