package fix

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const usableKey = "ssh-ed25519 AAAA... alice@host\n"

// guardCase is a host with the accounts root and alice. keyFile holds the only
// key. DIR in config and keyFile is a directory that exists, and HOME is
// alice's home.
type guardCase struct {
	name, config, keyFile string
	// refusal is part of the reason Apply must give, after "refusing to ...".
	// Empty means it applies.
	refusal string
}

var guardCases = []guardCase{
	{"defaults", "", "HOME/.ssh/authorized_keys", ""},
	{"second default file", "", "HOME/.ssh/authorized_keys2", ""},
	{"a key is enough", "AuthenticationMethods publickey\n", "HOME/.ssh/authorized_keys", ""},
	{"keys by user name", "AuthorizedKeysFile DIR/%u\n", "DIR/alice", ""},
	{"keys by home directory", "AuthorizedKeysFile %h/keys\n", "HOME/keys", ""},

	{"keys off", "PubkeyAuthentication no\n", "HOME/.ssh/authorized_keys", "PubkeyAuthentication"},
	{"a key is not enough", "AuthenticationMethods publickey,password\n", "HOME/.ssh/authorized_keys", "AuthenticationMethods"},
	{"key in a file sshd does not read", "AuthorizedKeysFile DIR/%u\n", "HOME/.ssh/authorized_keys", "authorized_keys"},
	{"key of a user without an account", "AuthorizedKeysFile DIR/%u\n", "DIR/bob", "authorized_keys"},
	{"no key files", "AuthorizedKeysFile none\n", "HOME/.ssh/authorized_keys", "AuthorizedKeysFile"},
	{"token the guard cannot fill in", "AuthorizedKeysFile .ssh/authorized_keys .ssh/%U\n", "HOME/.ssh/authorized_keys", "%U"},
	{"one file for every account", "AuthorizedKeysFile DIR/all\n", "DIR/all", "AuthorizedKeysFile"},
	{"one file for every account beside alice's own", "AuthorizedKeysFile .ssh/authorized_keys DIR/all\n", "HOME/.ssh/authorized_keys", "AuthorizedKeysFile"},
	{"key file that cannot be read", "", "HOME/.ssh/authorized_keys/file", "is a directory"},

	{"keys off for alice", "Match User alice\nPubkeyAuthentication no\n", "HOME/.ssh/authorized_keys", "alice: sshd accepts no keys, PubkeyAuthentication"},
	{"a key is not enough for alice", "Match User alice\nAuthenticationMethods publickey,password\n", "HOME/.ssh/authorized_keys", "AuthenticationMethods"},
	{"other key file for alice, key in the global one", "Match User alice\nAuthorizedKeysFile DIR/%u\n", "HOME/.ssh/authorized_keys", "authorized_keys"},
	{"other key file for alice, key in it", "Match User alice\nAuthorizedKeysFile DIR/%u\n", "DIR/alice", ""},
	{"keys on for alice only", "PubkeyAuthentication no\nMatch User alice\nPubkeyAuthentication yes\n", "HOME/.ssh/authorized_keys", ""},
	{"keys off for bob", "Match User bob\nPubkeyAuthentication no\n", "HOME/.ssh/authorized_keys", ""},
}

// runGuardCase applies both SSH fixes to the host of tc, each on its own, with
// the login that the other one manages still on and already off.
func runGuardCase(t *testing.T, tc guardCase, header string, effective func(path string) sshdReader, forUser func(path string) userSSHDReader) {
	t.Helper()
	for _, run := range []struct {
		name  string
		build func(string, sshdReader, userSSHDReader, func() error, accountsReader) Fix
		other string
	}{
		{"root login, passwords on", sshPermitRootLoginFixWith, "PasswordAuthentication yes\n"},
		{"root login, passwords off", sshPermitRootLoginFixWith, "PasswordAuthentication no\n"},
		{"passwords, root login on", sshPasswordAuthFixWith, "PermitRootLogin yes\n"},
		{"passwords, root login off", sshPasswordAuthFixWith, "PermitRootLogin no\n"},
	} {
		t.Run(tc.name+"/"+run.name, func(t *testing.T) {
			dir, home := t.TempDir(), t.TempDir()
			inHost := strings.NewReplacer("DIR", dir, "HOME", home).Replace
			keyFile := inHost(tc.keyFile)
			if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
				t.Fatal(err)
			}
			seedFile(t, keyFile, usableKey)
			path := filepath.Join(t.TempDir(), "sshd_config")
			original := header + run.other + inHost(tc.config)
			seedFile(t, path, original)
			// Root has no key: its home is empty.
			accounts := func() ([]account, error) {
				return []account{{name: "root", home: t.TempDir(), root: true}, user(home)}, nil
			}

			f := run.build(path, effective(path), forUser(path), noReload, accounts)
			data, err := f.Apply(noRecord)
			if tc.refusal == "" {
				if err != nil {
					t.Fatalf("Apply = %v, want it to apply", err)
				}
				assertCheck(t, f, true)
				return
			}
			if err == nil || !strings.Contains(err.Error(), "refusing") || !strings.Contains(err.Error(), tc.refusal) || data != nil {
				t.Errorf("Apply = %q, %v; want a refusal naming %s", data, err, tc.refusal)
			}
			assertContent(t, path, original)
		})
	}
}

func TestSSHLockoutGuardFollowsSSHDsKeySettings(t *testing.T) {
	for _, tc := range guardCases {
		runGuardCase(t, tc, "", fakeSSHD, fakeSSHDFor)
	}
}

// The key of a root account is not a way in once the other login is off, or
// when a Match block shuts that account out. toor is a second account with
// user id 0, which PermitRootLogin blocks as well.
func TestSSHLockoutGuardIgnoresTheKeyOfABlockedRootAccount(t *testing.T) {
	for _, name := range []string{"root", "toor"} {
		t.Run(name, func(t *testing.T) { testGuardIgnoresKeyOf(t, name) })
	}
}

func testGuardIgnoresKeyOf(t *testing.T, name string) {
	t.Helper()
	const bothOn = "PermitRootLogin yes\nPasswordAuthentication yes\n"
	blocked := name + ": PermitRootLogin"
	for _, tc := range []struct {
		name, config string
		build        func(string, sshdReader, userSSHDReader, func() error, accountsReader) Fix
		refusal      string
	}{
		{"passwords, root login on", bothOn, sshPasswordAuthFixWith, ""},
		{"passwords, root login off", "PermitRootLogin no\n", sshPasswordAuthFixWith, "no non-root account"},
		{"passwords, account shut out", bothOn + "Match User " + name + "\nPermitRootLogin no\n", sshPasswordAuthFixWith, blocked},
		{"passwords, account let in", bothOn + "Match User " + name + "\nPermitRootLogin prohibit-password\n", sshPasswordAuthFixWith, ""},
		{"root login, passwords on", bothOn, sshPermitRootLoginFixWith, ""},
		{"root login, passwords off", "PasswordAuthentication no\n", sshPermitRootLoginFixWith, "no non-root account"},
		{"root login, account shut out", bothOn + "Match User " + name + "\nPermitRootLogin no\n", sshPermitRootLoginFixWith, blocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			seedFile(t, filepath.Join(dir, name), usableKey)
			path := filepath.Join(t.TempDir(), "sshd_config")
			original := "AuthorizedKeysFile " + dir + "/%u\n" + tc.config
			seedFile(t, path, original)
			accounts := func() ([]account, error) {
				return []account{rootAccount, {name: "toor", home: "/home/toor", root: true}, user(t.TempDir())}, nil
			}

			_, err := tc.build(path, fakeSSHD(path), fakeSSHDFor(path), noReload, accounts).Apply(noRecord)
			if tc.refusal == "" {
				if err != nil {
					t.Errorf("%s can log in with its key, but Apply = %v", name, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "refusing") || !strings.Contains(err.Error(), tc.refusal) {
				t.Errorf("Apply = %v, want a refusal naming %q", err, tc.refusal)
			}
			assertContent(t, path, original)
		})
	}
}

// One account that cannot use its key does not hide another that can.
func TestSSHLockoutGuardLooksAtEveryAccount(t *testing.T) {
	boom := errors.New("boom")
	const keysOff = "pubkeyauthentication no\n"
	for _, tc := range []struct {
		name         string
		alice, carol string // their config, or "" when sshd cannot answer
		refusal      string
	}{
		{"the first is blocked", keysOff, defaultKeyLogin, ""},
		{"the second is blocked", defaultKeyLogin, keysOff, ""},
		{"sshd cannot answer for the first", "", defaultKeyLogin, ""},
		{"both are blocked", keysOff, keysOff, "PubkeyAuthentication"},
		{"sshd cannot answer for either", "", "", "boom"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accounts := []account{accountWithKey(t, "alice", false), accountWithKey(t, "carol", false)}
			path := filepath.Join(t.TempDir(), "sshd_config")
			seedFile(t, path, "Port 22\n")
			forUser := func(user string) (string, error) {
				config := map[string]string{"alice": tc.alice, "carol": tc.carol}[user]
				if config == "" {
					return "", boom
				}
				return config, nil
			}

			_, err := sshPasswordAuthFixWith(path, fakeSSHD(path), forUser, noReload, func() ([]account, error) { return accounts, nil }).Apply(noRecord)
			assertRefusal(t, err, tc.refusal)
		})
	}
}

// A root account counts only when its answer says that root may log in.
func TestSSHLockoutGuardDoesNotGuessPermitRootLogin(t *testing.T) {
	root := []account{accountWithKey(t, "root", true)}
	if ok, err := usableKeyExists(keysOn, root); !ok || err != nil {
		t.Errorf("usableKeyExists = %v, %v; want the key to count", ok, err)
	}
	unlisted := func(string) (string, error) { return defaultKeyLogin, nil }
	if ok, err := usableKeyExists(unlisted, root); ok || err == nil || !strings.Contains(err.Error(), "PermitRootLogin") {
		t.Errorf("usableKeyExists = %v, %v; want an error naming PermitRootLogin", ok, err)
	}
}

// accountWithKey returns an account with a usable key in its home directory.
func accountWithKey(t *testing.T, name string, root bool) account {
	t.Helper()
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	seedFile(t, filepath.Join(home, ".ssh", "authorized_keys"), usableKey)
	return account{name: name, home: home, root: root}
}

// assertRefusal checks that err is a refusal that gives reason, or that there
// is no error when reason is empty.
func assertRefusal(t *testing.T, err error, reason string) {
	t.Helper()
	if reason == "" {
		if err != nil {
			t.Errorf("Apply = %v, want it to apply", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), "refusing") || !strings.Contains(err.Error(), reason) {
		t.Errorf("Apply = %v, want a refusal naming %q", err, reason)
	}
}
