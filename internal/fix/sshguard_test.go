package fix

import (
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
}

// runGuardCase applies both SSH fixes to the host of tc, each on its own, with
// the login that the other one manages still on and already off.
func runGuardCase(t *testing.T, tc guardCase, header string, effective func(path string) sshdReader) {
	t.Helper()
	for _, run := range []struct {
		name  string
		build func(string, sshdReader, func() error, accountsReader) Fix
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

			f := run.build(path, effective(path), noReload, accounts)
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
		runGuardCase(t, tc, "", fakeSSHD)
	}
}

// The key of a root account is not a way in once root login is off. toor is a
// second account with user id 0, which PermitRootLogin blocks as well.
func TestSSHLockoutGuardIgnoresTheKeyOfARootAccount(t *testing.T) {
	for _, name := range []string{"root", "toor"} {
		t.Run(name, func(t *testing.T) { testGuardIgnoresKeyOf(t, name) })
	}
}

func testGuardIgnoresKeyOf(t *testing.T, name string) {
	t.Helper()
	dir := t.TempDir()
	seedFile(t, filepath.Join(dir, name), usableKey)
	path := filepath.Join(t.TempDir(), "sshd_config")
	accounts := []account{rootAccount, {name: "toor", home: "/home/toor", root: true}, user(t.TempDir())}
	apply := func(config string) error {
		seedFile(t, path, "AuthorizedKeysFile "+dir+"/%u\n"+config)
		_, err := sshPasswordAuthFixWith(path, fakeSSHD(path), noReload, func() ([]account, error) { return accounts, nil }).Apply(noRecord)
		return err
	}

	if err := apply("PermitRootLogin yes\n"); err != nil {
		t.Errorf("%s can log in with its key, but Apply = %v", name, err)
	}
	if err := apply("PermitRootLogin no\n"); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("Apply = %v, want a refusal", err)
	}
}
