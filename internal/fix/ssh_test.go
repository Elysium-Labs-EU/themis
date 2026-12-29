package fix

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSSHDisableDirectiveFixAtLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("Port 22\nPermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	noopReload := func() error { return nil }
	f := sshDisableDirectiveFixAt("TEST-ID", "test fix", path, fakeSSHD(path), noopReload, "PermitRootLogin")

	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if satisfied {
		t.Fatal("expected Check to report unsatisfied before Apply")
	}

	revertData, err := f.Apply(noRecord)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	satisfied, err = f.Check()
	if err != nil {
		t.Fatalf("Check after Apply: %v", err)
	}
	if !satisfied {
		t.Fatal("expected Check to report satisfied after Apply")
	}

	if revertErr := f.Revert(revertData); revertErr != nil {
		t.Fatalf("Revert: %v", revertErr)
	}
	satisfied, err = f.Check()
	if err != nil {
		t.Fatalf("Check after Revert: %v", err)
	}
	if satisfied {
		t.Fatal("expected Check to report unsatisfied after Revert restored original")
	}
}

// TestSSHDisableDirectiveFixAtRevertKeepsPostApplyEdits covers issue #16's
// SSH-7408-ROOTLOGIN repro: a Match block appended after apply must survive
// rollback.
func TestSSHDisableDirectiveFixAtRevertKeepsPostApplyEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	f := sshDisableDirectiveFixAt("TEST-ID", "test fix", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")

	revertData, err := f.Apply(noRecord)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if f.RevertWarn == nil {
		t.Fatal("expected RevertWarn to be set")
	}
	if _, detected, warnErr := f.RevertWarn(revertData); warnErr != nil || detected {
		t.Fatalf("RevertWarn immediately after Apply = (detected=%v, err=%v), want (false, nil)", detected, warnErr)
	}

	current, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading applied file: %v", err)
	}
	drifted := string(current) + "\nMatch User deploy\n    PermitRootLogin yes\n"
	if err = os.WriteFile(path, []byte(drifted), 0o600); err != nil {
		t.Fatalf("simulating drift: %v", err)
	}

	assertRevertWarn(t, f, revertData, false)
	if err := f.Revert(revertData); err != nil {
		t.Fatalf("Revert: %v", err)
	}
	assertContent(t, path, "PermitRootLogin yes\n\nMatch User deploy\n    PermitRootLogin yes\n")
}

// TestSSHDisableDirectiveFixAtIgnoresNarrowerMatchException reproduces
// issue #15 scenario A: a genuinely wide-open global PermitRootLogin yes
// with a Match block that only tightens it for one subnet. Check must
// report unsatisfied (not mask the global exposure), and Apply must fix
// the global line while leaving the Match block's already-correct line
// alone.
func TestSSHDisableDirectiveFixAtIgnoresNarrowerMatchException(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	content := "PasswordAuthentication no\nPermitRootLogin yes\nMatch Address 10.0.0.0/8\n    PermitRootLogin no\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	f := sshDisableDirectiveFixAt("TEST-ID", "test fix", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")

	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if satisfied {
		t.Fatal("expected Check to report unsatisfied — the global default is still wide open")
	}

	if _, applyErr := f.Apply(noRecord); applyErr != nil {
		t.Fatalf("Apply: %v", applyErr)
	}

	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading updated config: %v", err)
	}
	if !strings.Contains(string(updated), "Match Address 10.0.0.0/8\n    PermitRootLogin no") {
		t.Fatalf("expected Match block to survive untouched, got:\n%s", updated)
	}
	satisfied, err = f.Check()
	if err != nil {
		t.Fatalf("Check after Apply: %v", err)
	}
	if !satisfied {
		t.Fatal("expected Check to report satisfied after Apply fixed the global default")
	}
}

// TestSSHDisableDirectiveFixAtDoesNotDestroyMatchException reproduces
// issue #15 scenario B: global already hardened, with a deliberate
// Match-scoped break-glass exception. Check must report satisfied (no
// false-positive "needs fixing"), so Apply is never invoked and the
// operator's override is never at risk of being silently commented out.
func TestSSHDisableDirectiveFixAtDoesNotDestroyMatchException(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	content := "PasswordAuthentication no\nPermitRootLogin no\nMatch User admin\n    PermitRootLogin yes\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	f := sshDisableDirectiveFixAt("TEST-ID", "test fix", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")

	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !satisfied {
		t.Fatal("expected Check to report satisfied — the global default is already hardened")
	}

	// Belt-and-suspenders: even if Apply were invoked, it must not touch
	// the admin override.
	if _, applyErr := f.Apply(noRecord); applyErr != nil {
		t.Fatalf("Apply: %v", applyErr)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading config: %v", err)
	}
	if !strings.Contains(string(updated), "Match User admin\n    PermitRootLogin yes") {
		t.Fatalf("expected admin's Match-scoped override to survive, got:\n%s", updated)
	}
}

func TestSSHDisableDirectiveFixAtWarnsWhenMatchBlockRedefinesKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	content := "PermitRootLogin yes\nMatch Address 10.0.0.0/8\n    PermitRootLogin no\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	f := sshDisableDirectiveFixAt("TEST-ID", "test fix", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")

	if f.Warn == nil {
		t.Fatal("expected Warn to be set")
	}
	msg, detected, err := f.Warn()
	if err != nil {
		t.Fatalf("Warn: %v", err)
	}
	if !detected {
		t.Fatal("expected Warn to detect the Match-scoped redefinition")
	}
	if msg == "" {
		t.Fatal("expected a non-empty warning message")
	}
}

func TestSSHDisableDirectiveFixAtNoWarnWithoutMatchBlock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	f := sshDisableDirectiveFixAt("TEST-ID", "test fix", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")

	_, detected, err := f.Warn()
	if err != nil {
		t.Fatalf("Warn: %v", err)
	}
	if detected {
		t.Fatal("expected Warn not to fire when there is no Match block")
	}
}

func TestSSHDisableDirectiveFixAtMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "does-not-exist")
	f := sshDisableDirectiveFixAt("TEST-ID", "test fix", path, fakeSSHD(path), func() error { return nil }, "PermitRootLogin")

	if ok, err := f.Check(); err == nil || ok {
		t.Fatalf("Check on missing file = %v, %v; want an error", ok, err)
	}
	if _, err := f.Apply(noRecord); err == nil {
		t.Fatal("expected Apply to refuse a config that does not exist")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected Apply to create nothing: %v", err)
	}
}

func TestUsableKeyExists(t *testing.T) {
	t.Run("no homes have a .ssh dir", testUsableKeyExistsNoSSHDir)
	t.Run("authorized_keys file exists but is empty", testUsableKeyExistsEmptyFile)
	t.Run("one of several homes has a populated authorized_keys", testUsableKeyExistsOneHomePopulated)
	// F-016: a comment-only file has non-empty TrimSpace'd content but no
	// actual key — the old len(TrimSpace(...))>0 check would have wrongly
	// reported this as usable.
	t.Run("authorized_keys file has only comments", testUsableKeyExistsCommentsOnly)
	// F-016: a forced-command-restricted key can't give a locked-out
	// operator an interactive shell, so it must not count as usable.
	t.Run("only key present is restricted with a forced command", testUsableKeyExistsOnlyRestrictedKey)
	// F-016: a restricted key alongside a genuinely usable one must still
	// report true — only the usable key matters.
	t.Run("restricted key alongside a usable key", testUsableKeyExistsRestrictedAndUsableKeys)
}

func testUsableKeyExistsNoSSHDir(t *testing.T) {
	homes := []account{user(t.TempDir()), user(t.TempDir())}
	ok, err := usableKeyExists(keysOn, homes)
	if err != nil {
		t.Fatalf("usableKeyExists: %v", err)
	}
	if ok {
		t.Fatal("expected false when no home has authorized_keys")
	}
}

func testUsableKeyExistsEmptyFile(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte("   \n"), 0o600); err != nil {
		t.Fatalf("writing empty authorized_keys: %v", err)
	}
	ok, err := usableKeyExists(keysOn, []account{user(home)})
	if err != nil {
		t.Fatalf("usableKeyExists: %v", err)
	}
	if ok {
		t.Fatal("expected false when authorized_keys is blank")
	}
}

func testUsableKeyExistsOneHomePopulated(t *testing.T) {
	emptyHome := t.TempDir()
	keyedHome := t.TempDir()
	sshDir := filepath.Join(keyedHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte("ssh-ed25519 AAAA... user@host\n"), 0o600); err != nil {
		t.Fatalf("writing authorized_keys: %v", err)
	}
	ok, err := usableKeyExists(keysOn, []account{user(emptyHome), user(keyedHome)})
	if err != nil {
		t.Fatalf("usableKeyExists: %v", err)
	}
	if !ok {
		t.Fatal("expected true when a home has a non-empty authorized_keys")
	}
}

func testUsableKeyExistsCommentsOnly(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	content := "# managed by ansible\n# do not edit by hand\n"
	if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte(content), 0o600); err != nil {
		t.Fatalf("writing comment-only authorized_keys: %v", err)
	}
	ok, err := usableKeyExists(keysOn, []account{user(home)})
	if err != nil {
		t.Fatalf("usableKeyExists: %v", err)
	}
	if ok {
		t.Fatal("expected false for a comment-only authorized_keys file")
	}
}

func testUsableKeyExistsOnlyRestrictedKey(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	content := `no-port-forwarding,no-agent-forwarding,no-pty,command="/usr/bin/rrsync /backup" ssh-ed25519 AAAA... backup@host` + "\n"
	if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte(content), 0o600); err != nil {
		t.Fatalf("writing restricted authorized_keys: %v", err)
	}
	ok, err := usableKeyExists(keysOn, []account{user(home)})
	if err != nil {
		t.Fatalf("usableKeyExists: %v", err)
	}
	if ok {
		t.Fatal("expected false when the only key is command-restricted")
	}
}

func testUsableKeyExistsRestrictedAndUsableKeys(t *testing.T) {
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	content := `command="/usr/bin/rrsync /backup" ssh-ed25519 AAAA... backup@host` + "\n" +
		"ssh-ed25519 BBBB... admin@host\n"
	if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte(content), 0o600); err != nil {
		t.Fatalf("writing mixed authorized_keys: %v", err)
	}
	ok, err := usableKeyExists(keysOn, []account{user(home)})
	if err != nil {
		t.Fatalf("usableKeyExists: %v", err)
	}
	if !ok {
		t.Fatal("expected true when an unrestricted key is present alongside a restricted one")
	}
}

func TestHasUsableAuthorizedKey(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    bool
	}{
		{"empty", "", false},
		{"blank lines only", "   \n\n", false},
		{"comments only", "# comment\n#ssh-ed25519 AAAA...\n", false},
		{"unrestricted rsa key", "ssh-rsa AAAA... user@host\n", true},
		{"unrestricted ed25519 key", "ssh-ed25519 AAAA... user@host\n", true},
		{"forced command restriction", `command="/bin/true" ssh-ed25519 AAAA... user@host` + "\n", false},
		{"no-pty restriction", `no-pty,no-port-forwarding ssh-rsa AAAA... user@host` + "\n", false},
		{"restricted then unrestricted", "restrict,command=\"/bin/true\" ssh-rsa AAAA... a@host\nssh-rsa BBBB... b@host\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasUsableAuthorizedKey(tc.content); got != tc.want {
				t.Errorf("hasUsableAuthorizedKey(%q) = %v, want %v", tc.content, got, tc.want)
			}
		})
	}
}

func TestAccountsFrom(t *testing.T) {
	passwd := filepath.Join(t.TempDir(), "passwd")
	content := "root:x:0:0:root:/root:/bin/bash\n" +
		"zeus:x:1000:1000:zeus:/home/zeus:/bin/bash\n" +
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" +
		"malformed-line-without-enough-fields\n" +
		"nohome:x:2000:2000:nohome::/bin/bash\n" +
		"toor:x:0:0:second root:/home/toor:/bin/bash\n" +
		"backup:x:34:34:backup:/root:/bin/sh\n"
	if err := os.WriteFile(passwd, []byte(content), 0o644); err != nil {
		t.Fatalf("writing fake passwd: %v", err)
	}

	got, err := accountsFrom(passwd)
	if err != nil {
		t.Fatalf("accountsFrom: %v", err)
	}
	want := []account{
		rootAccount,
		rootAccount,
		{name: "zeus", home: "/home/zeus", root: false},
		{name: "daemon", home: "/usr/sbin", root: false},
		{name: "toor", home: "/home/toor", root: true},
		{name: "backup", home: "/root", root: true}, // the keys there are root's
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestAccountsFromMissingFile(t *testing.T) {
	_, err := accountsFrom(filepath.Join(t.TempDir(), "does-not-exist"))
	if err == nil {
		t.Fatal("expected error when passwd file is missing")
	}
}

func TestSSHPasswordAuthFixWithRefusesWithoutAuthorizedKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("Port 22\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	noHomes := func() ([]account, error) { return []account{user(t.TempDir())}, nil }
	f := sshPasswordAuthFixWith(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return nil }, noHomes)

	if _, err := f.Apply(noRecord); err == nil {
		t.Fatal("expected Apply to refuse when no authorized_keys exist")
	}

	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if satisfied {
		t.Fatal("expected sshd_config to be untouched after refused Apply")
	}
}

func TestSSHPasswordAuthFixWithAppliesWhenAuthorizedKeysPresent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("Port 22\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte("ssh-ed25519 AAAA... user@host\n"), 0o600); err != nil {
		t.Fatalf("writing authorized_keys: %v", err)
	}
	withHome := func() ([]account, error) { return []account{user(home)}, nil }
	f := sshPasswordAuthFixWith(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return nil }, withHome)

	if _, err := f.Apply(noRecord); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !satisfied {
		t.Fatal("expected sshd_config to be updated after Apply")
	}
}

func TestSSHPasswordAuthFixWithPropagatesAccountsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("Port 22\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	boom := errors.New("boom")
	failingHomes := func() ([]account, error) { return nil, boom }
	f := sshPasswordAuthFixWith(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return nil }, failingHomes)

	if _, err := f.Apply(noRecord); !errors.Is(err, boom) {
		t.Fatalf("expected Apply to propagate the accounts error, got %v", err)
	}
}

// F-011: sshPermitRootLoginFix gets the same kind of anti-lockout guard
// sshPasswordAuthFix already had. These mirror the PASSWDAUTH tests above
// for the single-fix (PasswordAuthentication still permissive) case.

func TestSSHPermitRootLoginFixWithRefusesWithoutAnyAuthorizedKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("Port 22\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	noHomes := func() ([]account, error) { return []account{user(t.TempDir())}, nil }
	f := sshPermitRootLoginFixWith(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return nil }, noHomes)

	if _, err := f.Apply(noRecord); err == nil {
		t.Fatal("expected Apply to refuse when no authorized_keys exist anywhere")
	}

	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if satisfied {
		t.Fatal("expected sshd_config to be untouched after refused Apply")
	}
}

func TestSSHPermitRootLoginFixWithAppliesWhenAuthorizedKeysPresent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("Port 22\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	home := t.TempDir()
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte("ssh-ed25519 AAAA... user@host\n"), 0o600); err != nil {
		t.Fatalf("writing authorized_keys: %v", err)
	}
	withHome := func() ([]account, error) { return []account{user(home)}, nil }
	f := sshPermitRootLoginFixWith(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return nil }, withHome)

	if _, err := f.Apply(noRecord); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !satisfied {
		t.Fatal("expected sshd_config to be updated after Apply")
	}
}

func TestSSHPermitRootLoginFixWithPropagatesAccountsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("Port 22\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	boom := errors.New("boom")
	failingHomes := func() ([]account, error) { return nil, boom }
	f := sshPermitRootLoginFixWith(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return nil }, failingHomes)

	if _, err := f.Apply(noRecord); !errors.Is(err, boom) {
		t.Fatalf("expected Apply to propagate the accounts error, got %v", err)
	}
}

// F-015: ROOTLOGIN and PASSWDAUTH combined-lockout scenarios. A
// "root-only-key" host — root has a usable key, no non-root account
// does — must not end up with BOTH directives disabled, regardless of
// which fix runs (or was already applied) first.

func TestSSHPermitRootLoginFixWithRefusesRootOnlyKeyWhenPasswordAuthAlreadyDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	// PasswordAuthentication is already off — as it would be after
	// PASSWDAUTH ran first in the same apply pass, or in an earlier run.
	if err := os.WriteFile(path, []byte("PasswordAuthentication no\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	// rootOnly mimics systemAccounts: root is always
	// present. Its home is never stat'd here since fallbackAccounts
	// filters it out before any I/O, so this stays hermetic even though
	// "/root" isn't a real, writable directory in the test environment.
	rootOnly := func() ([]account, error) { return []account{rootAccount}, nil }
	f := sshPermitRootLoginFixWith(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return nil }, rootOnly)

	if _, err := f.Apply(noRecord); err == nil {
		t.Fatal("expected Apply to refuse: disabling root login too would leave no way in")
	}
	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if satisfied {
		t.Fatal("expected sshd_config to be untouched after refused Apply")
	}
}

func TestSSHPasswordAuthFixWithRefusesRootOnlyKeyWhenRootLoginAlreadyDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	// PermitRootLogin is already off — as it would be after ROOTLOGIN ran
	// first in the same apply pass, or in an earlier run.
	if err := os.WriteFile(path, []byte("PermitRootLogin no\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	rootOnly := func() ([]account, error) { return []account{rootAccount}, nil }
	f := sshPasswordAuthFixWith(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return nil }, rootOnly)

	if _, err := f.Apply(noRecord); err == nil {
		t.Fatal("expected Apply to refuse: disabling password auth too would leave no way in")
	}
	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if satisfied {
		t.Fatal("expected sshd_config to be untouched after refused Apply")
	}
}

func TestSSHPermitRootLoginFixWithAppliesWhenNonRootKeyPresentAndPasswordAuthAlreadyDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sshd_config")
	if err := os.WriteFile(path, []byte("PasswordAuthentication no\n"), 0o600); err != nil {
		t.Fatalf("seeding sshd_config: %v", err)
	}
	nonRootHome := t.TempDir()
	sshDir := filepath.Join(nonRootHome, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatalf("mkdir .ssh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte("ssh-ed25519 AAAA... admin@host\n"), 0o600); err != nil {
		t.Fatalf("writing authorized_keys: %v", err)
	}
	homes := func() ([]account, error) { return []account{rootAccount, user(nonRootHome)}, nil }
	f := sshPermitRootLoginFixWith(path, fakeSSHD(path), fakeSSHDFor(path), func() error { return nil }, homes)

	if _, err := f.Apply(noRecord); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	satisfied, err := f.Check()
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !satisfied {
		t.Fatal("expected sshd_config to be updated after Apply: a non-root account still has a usable key")
	}
}

func TestSSHAuthorizedKeysGuard(t *testing.T) {
	t.Run("other directive permissive: root's own key is enough", func(t *testing.T) {
		home := t.TempDir()
		sshDir := filepath.Join(home, ".ssh")
		if err := os.MkdirAll(sshDir, 0o700); err != nil {
			t.Fatalf("mkdir .ssh: %v", err)
		}
		if err := os.WriteFile(filepath.Join(sshDir, "authorized_keys"), []byte("ssh-ed25519 AAAA... root@host\n"), 0o600); err != nil {
			t.Fatalf("writing authorized_keys: %v", err)
		}
		ok, err := sshAuthorizedKeysGuard("PasswordAuthentication yes\n", keysOn, []account{{name: "root", home: home, root: true}}, "PasswordAuthentication")
		if err != nil {
			t.Fatalf("sshAuthorizedKeysGuard: %v", err)
		}
		if !ok {
			t.Fatal("expected true: the other directive is still permissive, so any home's key is an adequate fallback")
		}
	})

	t.Run("other directive already no: requires a non-root key", func(t *testing.T) {
		ok, err := sshAuthorizedKeysGuard("PasswordAuthentication no\n", keysOn, []account{rootAccount}, "PasswordAuthentication")
		if err != nil {
			t.Fatalf("sshAuthorizedKeysGuard: %v", err)
		}
		if ok {
			t.Fatal("expected false: only root's home is present and it's excluded once the other directive is no")
		}
	})
}

// TestSSHUnitNameFedora reproduces issue #12: on Fedora/RHEL/CentOS,
// `systemctl list-unit-files --type=service` lists "sshd.service" and has
// no "ssh.service" entry at all, so the resolved unit must be "sshd".
func TestSSHUnitNameFedora(t *testing.T) {
	out := "UNIT FILE                 STATE\nsshd.service              enabled\n\n1 unit files listed.\n"
	if got := sshUnitName(out); got != "sshd" {
		t.Fatalf("expected %q, got %q", "sshd", got)
	}
}

// TestSSHUnitNameDebian covers the Debian/Ubuntu case: only "ssh.service"
// is listed, no "sshd.service" alias exists, so the resolved unit must
// fall back to "ssh".
func TestSSHUnitNameDebian(t *testing.T) {
	out := "UNIT FILE                 STATE\nssh.service               enabled\n\n1 unit files listed.\n"
	if got := sshUnitName(out); got != "ssh" {
		t.Fatalf("expected %q, got %q", "ssh", got)
	}
}

// TestSSHUnitNameEmptyFallsBackToSSH covers the outRun-failed/empty-output
// case (e.g. systemctl itself errored) — reloadSSHDWith ignores that error
// and sshUnitName must still return a usable default rather than panic or
// an empty string.
func TestSSHUnitNameEmptyFallsBackToSSH(t *testing.T) {
	if got := sshUnitName(""); got != "ssh" {
		t.Fatalf("expected %q, got %q", "ssh", got)
	}
}

// TestReloadSSHDWithUsesResolvedUnitName reproduces issue #12's repro end
// to end at the reload seam: given Fedora-shaped `list-unit-files` output,
// reloadSSHDWith must invoke `systemctl reload sshd`, not the hardcoded
// `systemctl reload ssh` that fails with "Unit ssh.service not found" on
// every RHEL-family system.
func TestReloadSSHDWithUsesResolvedUnitName(t *testing.T) {
	fakeOutRun := func(name string, args ...string) (string, error) {
		if name != "systemctl" || len(args) == 0 || args[0] != "list-unit-files" {
			t.Fatalf("unexpected outRun call: %s %v", name, args)
		}
		return "UNIT FILE                 STATE\nsshd.service              enabled\n", nil
	}
	var reloadedArgs []string
	fakeRun := func(name string, args ...string) error {
		if name != "systemctl" {
			t.Fatalf("unexpected run command: %s", name)
		}
		reloadedArgs = args
		return nil
	}

	if err := reloadSSHDWith(fakeOutRun, fakeRun); err != nil {
		t.Fatalf("reloadSSHDWith: %v", err)
	}
	want := []string{"reload", "sshd"}
	if len(reloadedArgs) != len(want) || reloadedArgs[0] != want[0] || reloadedArgs[1] != want[1] {
		t.Fatalf("expected systemctl %v, got systemctl %v", want, reloadedArgs)
	}
}
