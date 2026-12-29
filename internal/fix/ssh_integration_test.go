//go:build integration

package fix

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
	"github.com/Elysium-Labs-EU/themis/internal/sshd"
)

// TestIntegrationSSHFixBeatsADropIn runs the SSH fixes against a temporary
// config that a real sshd reads. It changes nothing outside its own directory.
func TestIntegrationSSHFixBeatsADropIn(t *testing.T) {
	key := newHostKey(t)

	const main = "PasswordAuthentication no\nPermitRootLogin no\nMatch User deploy\n    PasswordAuthentication yes\n"
	path, dropIn := seedDropIn(t, "HostKey "+key+"\n"+main, "PasswordAuthentication yes\nPermitRootLogin yes\nPort 2222\nListenAddress 127.0.0.1:2200\nListenAddress 127.0.0.1\n")
	original, originalDropIn := readString(t, path), readString(t, dropIn)
	effective := realSSHD(path)

	for _, key := range []string{"PermitRootLogin", "PasswordAuthentication"} {
		f := sshDisableDirectiveFixAt("T", "t", path, effective, noReload, key)
		assertCheck(t, f, false)
		data := mustApply(t, f, nil)
		assertCheck(t, f, true)
		if err := f.Revert(data); err != nil {
			t.Fatalf("Revert: %v", err)
		}
		assertContent(t, path, original)
	}
	assertContent(t, dropIn, originalDropIn)

	ports, err := sshListenPortsFrom(path, effective)
	slices.Sort(ports)
	if want := []string{"2200", "2222"}; err != nil || !slices.Equal(ports, want) {
		t.Errorf("ports = %v, %v; want %v", ports, err, want)
	}
}

// TestIntegrationSSHFixUndoesAnEditThatMatchAllBeats shows that the fix does
// not claim success when a Match all block overrides the global value.
func TestIntegrationSSHFixUndoesAnEditThatMatchAllBeats(t *testing.T) {
	key := newHostKey(t)
	path, _ := seedDropIn(t, "HostKey "+key+"\nPasswordAuthentication no\n", "Match all\n    PasswordAuthentication yes\n")
	original := readString(t, path)
	f := sshDisableDirectiveFixAt("T", "t", path, realSSHD(path), noReload, "PasswordAuthentication")

	assertCheck(t, f, false)
	data, err := f.Apply(func([]byte) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "Match all") || data != nil {
		t.Errorf("Apply = %q, %v; want no rollback data and an error naming Match all", data, err)
	}
	assertContent(t, path, original)
}

// TestIntegrationSSHFixLockoutGuard shows that a real sshd prints the key login
// settings the way the lockout guard reads them.
func TestIntegrationSSHFixLockoutGuard(t *testing.T) {
	key := newHostKey(t)
	// The fake sshd knows Match User only.
	otherMatches := []guardCase{
		{"Match all, keys off", "Match all\nPubkeyAuthentication no\n", "HOME/.ssh/authorized_keys", "PubkeyAuthentication"},
		{"Match all, a key is not enough", "Match all\nAuthenticationMethods publickey,password\n", "HOME/.ssh/authorized_keys", "AuthenticationMethods"},
		{"Match all, other key files", "Match all\nAuthorizedKeysFile DIR/%u\n", "HOME/.ssh/authorized_keys", "authorized_keys"},
		{"keys on for the host itself only", "PubkeyAuthentication no\nMatch Address 127.0.0.1,::1\nPubkeyAuthentication yes\n", "HOME/.ssh/authorized_keys", "PubkeyAuthentication"},
	}
	for _, tc := range slices.Concat(guardCases, otherMatches) {
		runGuardCase(t, tc, "HostKey "+key+"\n", realSSHD, realSSHDFor)
	}
}

// TestIntegrationSSHFixLockoutGuardSeesAGroup uses an account that exists,
// because sshd looks up the groups itself.
func TestIntegrationSSHFixLockoutGuardSeesAGroup(t *testing.T) {
	key := newHostKey(t)
	dir := t.TempDir()
	seedFile(t, filepath.Join(dir, "nobody"), usableKey)
	path := filepath.Join(dir, "sshd_config")
	accounts := func() ([]account, error) { return []account{{name: "nobody", home: dir, root: false}}, nil }
	own, err := runCmdOutput("id", "-gn", "nobody")
	if err != nil {
		t.Fatal(err)
	}
	for group, refused := range map[string]bool{strings.TrimSpace(own): true, "root": false} {
		seedFile(t, path, "HostKey "+key+"\nAuthorizedKeysFile "+dir+"/%u\nMatch Group "+group+"\nPubkeyAuthentication no\n")
		_, err := sshPasswordAuthFixWith(path, realSSHD(path), realSSHDFor(path), noReload, accounts).Apply(noRecord)
		if got := err != nil && strings.Contains(err.Error(), "PubkeyAuthentication"); got != refused || !refused && err != nil {
			t.Errorf("Match Group %s: Apply = %v, want refused = %v", group, err, refused)
		}
	}
}

// TestIntegrationSSHFixReadsTheHostConfigForAUser runs the reader the program
// uses. It only reads.
func TestIntegrationSSHFixReadsTheHostConfigForAUser(t *testing.T) {
	newHostKey(t)
	config, err := readSSHDFor("root")
	if err != nil {
		t.Fatalf("readSSHDFor: %v", err)
	}
	if _, found := sshd.Value(config, "AuthorizedKeysFile"); !found {
		t.Errorf("no AuthorizedKeysFile in:\n%s", config)
	}
}

func realSSHD(path string) sshdReader {
	return func() (string, error) {
		out, err := binpath.Output(context.Background(), "sshd", "-T", "-f", path)
		return string(out), err
	}
}

func realSSHDFor(path string) userSSHDReader {
	return func(user string) (string, error) {
		return sshd.EffectiveConfigFor(context.Background(), path, user)
	}
}

// newHostKey returns the path of a new host key. It skips the test without
// root and sshd.
func newHostKey(t *testing.T) string {
	t.Helper()
	if _, err := binpath.Resolve("sshd"); err != nil || os.Geteuid() != 0 {
		if os.Getenv("THEMIS_INTEGRATION_REQUIRE") != "" { // CI sets this
			t.Fatal("requires root and sshd")
		}
		t.Skip("requires root and sshd")
	}
	key := filepath.Join(t.TempDir(), "host_key")
	mustRun(t, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
	return key
}
