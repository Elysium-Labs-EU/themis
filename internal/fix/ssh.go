package fix

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Elysium-Labs-EU/themis/internal/nginx"
	"github.com/Elysium-Labs-EU/themis/internal/sshd"
)

const sshdConfigPath = "/etc/ssh/sshd_config"

// sshdReader returns sshd's effective config, as sshd.EffectiveConfig does.
// Tests inject a fake.
type sshdReader func() (string, error)

// userSSHDReader returns the config sshd uses for one account, as
// sshd.EffectiveConfigFor does. Tests inject a fake.
type userSSHDReader func(user string) (string, error)

func readSSHDFor(user string) (string, error) {
	return sshd.EffectiveConfigFor(context.Background(), "", user)
}

func readSSHD() (string, error) {
	effective, err := sshd.EffectiveConfig(context.Background())
	if err != nil {
		return "", fmt.Errorf("%w; run `sshd -T` as root to check", err)
	}
	return effective, nil
}

// sshdDisabled reports whether key is "no" in effective, the output of
// `sshd -T`. A key that is not listed is an error, never a verdict. Pure.
func sshdDisabled(effective, key string) (bool, error) {
	value, found := sshd.Value(effective, key)
	if !found {
		return false, fmt.Errorf("`sshd -T` does not list %s", key)
	}
	return strings.EqualFold(value, "no"), nil
}

func sshPermitRootLoginFix() Fix {
	return sshPermitRootLoginFixWith(sshdConfigPath, readSSHD, readSSHDFor, reloadSSHD, systemAccounts)
}

// sshPermitRootLoginFixWith builds the SSH-7408-ROOTLOGIN fix with path,
// reload, and accounts parameterized for testability (mirrors
// sshPasswordAuthFixWith's rationale below). Its Apply is guarded by
// sshLockoutGuardOK the same way sshPasswordAuthFixWith's is: disabling
// root login with no usable key left anywhere would lock out a
// root-key-only host, since PermitRootLogin no blocks root SSH access
// entirely, key or password.
func sshPermitRootLoginFixWith(path string, effective sshdReader, forUser userSSHDReader, reload func() error, accounts accountsReader) Fix {
	f := sshDisableDirectiveFixAt("SSH-7408-ROOTLOGIN", "disable SSH root login (PermitRootLogin no)", path, effective, reload, "PermitRootLogin")
	f.LynisID = "SSH-7408"
	applyDirective := f.Apply
	f.Apply = func(record Recorder) ([]byte, error) {
		ok, err := sshLockoutGuardOK(effective, forUser, accounts, "PasswordAuthentication")
		if err != nil {
			return nil, fmt.Errorf("refusing to disable SSH root login: %w", err)
		}
		if !ok {
			return nil, errors.New("refusing to disable SSH root login: no non-root account has a usable authorized_keys entry, and password authentication is (or will be) disabled — this would lock you out")
		}
		return applyDirective(record)
	}
	return f
}

func sshPasswordAuthFix() Fix {
	return sshPasswordAuthFixWith(sshdConfigPath, readSSHD, readSSHDFor, reloadSSHD, systemAccounts)
}

// sshPasswordAuthFixWith builds the SSH-7408-PASSWDAUTH fix with path,
// reload, and accounts parameterized for testability (mirrors
// sshDisableDirectiveFixAt's rationale below).
func sshPasswordAuthFixWith(path string, effective sshdReader, forUser userSSHDReader, reload func() error, accounts accountsReader) Fix {
	f := sshDisableDirectiveFixAt("SSH-7408-PASSWDAUTH", "disable SSH password authentication (PasswordAuthentication no)", path, effective, reload, "PasswordAuthentication")
	f.LynisID = "SSH-7408"
	applyDirective := f.Apply
	f.Apply = func(record Recorder) ([]byte, error) {
		ok, err := sshLockoutGuardOK(effective, forUser, accounts, "PermitRootLogin")
		if err != nil {
			return nil, fmt.Errorf("refusing to disable SSH password authentication: %w", err)
		}
		if !ok {
			return nil, errors.New("refusing to disable SSH password authentication: no non-root account has a usable authorized_keys entry, and root login is (or will be) disabled — this would lock you out")
		}
		return applyDirective(record)
	}
	return f
}

// sshLockoutGuardOK asks sshd for its effective config and lists the accounts,
// then applies sshAuthorizedKeysGuard against otherDirective — the
// SSH-7408 directive the calling fix does not itself manage. Both
// sshPermitRootLoginFixWith and sshPasswordAuthFixWith call this from
// their Apply, so each accounts for the other fix having already run (or
// being about to, later in the very same apply pass): a themis run
// applies every unsatisfied fix in one sequential pass, writing each
// change to disk immediately, so whichever of the two runs second always
// observes the first one's already-persisted directive (see F-015).
func sshLockoutGuardOK(effective sshdReader, forUser userSSHDReader, accounts accountsReader, otherDirective string) (bool, error) {
	config, err := effective()
	if err != nil {
		return false, err
	}
	all, err := accounts()
	if err != nil {
		return false, fmt.Errorf("listing accounts: %w", err)
	}
	return sshAuthorizedKeysGuard(config, forUser, all, otherDirective)
}

// sshAuthorizedKeysGuard reports whether it is safe to disable the SSH-
// 7408 directive being guarded, given sshd's effective config and
// the system's accounts. If otherDirective (the sibling SSH-7408
// directive this fix does not manage) is already "no", root's own key
// stops being a usable fallback — PermitRootLogin no blocks root SSH
// entirely, and PasswordAuthentication no removes the password fallback —
// so only a non-root account's key (for pubkey login plus sudo/su to
// root) keeps the host reachable, and the guard requires one. Otherwise
// the sibling directive is still permissive, so any account's key
// (including root's) is an adequate fallback, mirroring the simpler
// single-fix guard. sshd is then asked about each of those accounts, because a
// Match block can change the settings for one of them.
func sshAuthorizedKeysGuard(effective string, forUser userSSHDReader, accounts []account, otherDirective string) (bool, error) {
	usable, err := fallbackAccounts(effective, accounts, otherDirective)
	if err != nil {
		return false, err
	}
	return usableKeyExists(forUser, usable)
}

// fallbackAccounts returns the accounts whose keys still give a way in: all of
// them, or the ones other than root once otherDirective is "no" too.
// Pure — no I/O.
func fallbackAccounts(effective string, accounts []account, otherDirective string) ([]account, error) {
	otherDisabled, err := sshdDisabled(effective, otherDirective)
	if err != nil {
		return nil, err
	}
	if !otherDisabled {
		return accounts, nil
	}
	nonRoot := make([]account, 0, len(accounts))
	for _, a := range accounts {
		if !a.root {
			nonRoot = append(nonRoot, a)
		}
	}
	return nonRoot, nil
}

// authorizedKeyTypes lists the SSH public-key type identifiers OpenSSH
// recognizes as the first field of an authorized_keys line. A line whose
// first field isn't one of these is a comment, is blank, or has an
// options prefix (e.g. command="...", no-pty, restrict) ahead of the key
// type — either way it is not a plain, unrestricted key a locked-out
// operator could use to get an interactive shell.
var authorizedKeyTypes = map[string]bool{
	"ssh-rsa":                                     true,
	"ssh-dss":                                     true,
	"ssh-ed25519":                                 true,
	"ecdsa-sha2-nistp256":                         true,
	"ecdsa-sha2-nistp384":                         true,
	"ecdsa-sha2-nistp521":                         true,
	"sk-ecdsa-sha2-nistp256@openssh.com":          true,
	"sk-ssh-ed25519@openssh.com":                  true,
	"ssh-rsa-cert-v01@openssh.com":                true,
	"ssh-dss-cert-v01@openssh.com":                true,
	"ssh-ed25519-cert-v01@openssh.com":            true,
	"ecdsa-sha2-nistp256-cert-v01@openssh.com":    true,
	"ecdsa-sha2-nistp384-cert-v01@openssh.com":    true,
	"ecdsa-sha2-nistp521-cert-v01@openssh.com":    true,
	"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": true,
	"sk-ssh-ed25519-cert-v01@openssh.com":         true,
}

// hasUsableAuthorizedKey reports whether content (an authorized_keys
// file's contents) has at least one real, unrestricted public-key line.
// Blank lines and comments don't count, and neither does a line carrying
// an options prefix (e.g. a forced "command=" or "no-pty") ahead of the
// key type, since that key can't be relied on as an interactive login
// fallback. Pure — no I/O.
func hasUsableAuthorizedKey(content string) bool {
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && authorizedKeyTypes[fields[0]] {
			return true
		}
	}
	return false
}

// usableKeyExists reports whether any of accounts can log in with a key alone.
// An account whose settings rule that out, or leave it unclear, does not count.
// If none is left, the error says why the first of those did not.
// Guards sshPasswordAuthFix and sshPermitRootLoginFix: disabling either
// without this would risk permanently locking out accounts that have no
// usable fallback, since there is no recovery short of console access.
func usableKeyExists(forUser userSSHDReader, accounts []account) (bool, error) {
	var blocked error
	for _, a := range accounts {
		ok, err := hasKeyLogin(forUser, a)
		if ok {
			return true, nil
		}
		if err != nil && blocked == nil {
			blocked = fmt.Errorf("%s: %w", a.name, err)
		}
	}
	return false, blocked
}

// hasKeyLogin reports whether a has a usable key in a file sshd reads for it —
// i.e. at least one real, unrestricted key, not just a comment-only file or a
// restricted ("command=..."-style) key. It returns an error if sshd would not
// let a in with such a key, or if that is unclear.
func hasKeyLogin(forUser userSSHDReader, a account) (bool, error) {
	config, err := forUser(a.name)
	if err != nil {
		return false, err
	}
	if a.root {
		off, offErr := sshdDisabled(config, "PermitRootLogin")
		if offErr != nil {
			return false, offErr
		}
		if off {
			return false, errors.New("PermitRootLogin is no")
		}
	}
	if keyErr := sshd.KeyLogin(config); keyErr != nil {
		return false, keyErr
	}
	paths, err := sshd.AuthorizedKeysPaths(config, a.name, a.home)
	if err != nil {
		return false, err
	}
	for _, path := range paths {
		content, existed, err := ReadFileOrEmpty(path)
		if err != nil {
			return false, err
		}
		if existed && hasUsableAuthorizedKey(string(content)) {
			return true, nil
		}
	}
	return false, nil
}

// account is one login account of the host.
type account struct {
	name, home string
	root       bool // PermitRootLogin applies to it
}

// accountsReader lists the accounts of the host. Tests inject a fake.
type accountsReader func() ([]account, error)

func systemAccounts() ([]account, error) { return accountsFrom("/etc/passwd") }

// accountsFrom returns every account with a home directory in passwdPath,
// plus root explicitly (some minimal images omit a root passwd entry).
func accountsFrom(passwdPath string) ([]account, error) {
	f, err := os.Open(passwdPath) //nolint:gosec // passwdPath is a fixed constant at the real call site; parameterized for tests
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", passwdPath, err)
	}
	defer func() { _ = f.Close() }()

	accounts := []account{{name: "root", home: "/root", root: true}}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) >= 6 && fields[5] != "" {
			accounts = append(accounts, account{name: fields[0], home: fields[5], root: fields[2] == "0" || fields[5] == "/root"})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading %s: %w", passwdPath, err)
	}
	return accounts, nil
}

func reloadSSHD() error {
	return reloadSSHDWith(runCmdOutput, runCmd)
}

// reloadSSHDWith reloads the SSH daemon, resolving the systemd unit name
// per-distro rather than hardcoding one: Fedora/RHEL/CentOS ship the unit
// as "sshd.service" only, while Debian/Ubuntu ship it as "ssh.service"
// (with no "sshd.service" alias). Hardcoding "ssh" made both SSH fixes
// unconditionally fail their reload step on every RHEL-family system
// (issue #12). outRun and run are parameterized so this is unit-testable
// against a fake systemctl instead of the real one.
func reloadSSHDWith(outRun outputRunner, run cmdRunner) error {
	out, _ := outRun("systemctl", "list-unit-files", "--type=service")
	return run("systemctl", "reload", sshUnitName(out))
}

// sshUnitName picks the systemd unit name for the SSH daemon from
// `systemctl list-unit-files --type=service` output: "sshd" if a
// "sshd.service" entry is listed (Fedora/RHEL/CentOS), otherwise "ssh"
// (Debian/Ubuntu, where sshd.service doesn't exist). Pure — no I/O.
func sshUnitName(listUnitFilesOutput string) string {
	for line := range strings.SplitSeq(listUnitFilesOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "sshd.service" {
			return "sshd"
		}
	}
	return "ssh"
}

// sshDisableDirectiveFixAt builds a Fix that sets key to "no" in the sshd
// config at path, calling reload after every mutation. path, effective and
// reload are parameterized so the Check/Apply/Revert logic is unit-testable
// against a temp file with a fake sshd.
//
// Check asks sshd, so a file that sshd_config includes counts. Apply edits
// path alone: its line goes above every Include, where it wins from them.
//
// Only the global scope is managed: Apply does not edit Match blocks (see
// directive.go). Warn surfaces an override in path, so an operator relying on
// it is told a fix touching the same directive's global default is about to
// run. `sshd -T` applies `Match all`, which beats the global value: such an
// override is not satisfied, and Apply undoes its edit and fails.
func sshDisableDirectiveFixAt(testID, description, path string, effective sshdReader, reload func() error, key string) Fix {
	const value = "no"
	return Fix{
		TestID:      testID,
		Description: description,
		Warn:        func() (string, bool, error) { return sshdMatchWarn(path, key) },
		Check:       func() (bool, error) { return sshdNowDisables(key, effective) },
		Apply: func(record Recorder) ([]byte, error) {
			return applySSHD(path, key, value, effective, reload, record)
		},
		Merge: mergeSSHDRecords,
		RevertWarn: func(data []byte) (string, bool, error) {
			return sshdRevertWarn(path, data, key, value)
		},
		Revert: func(data []byte) error {
			return revertSSHD(path, data, key, value, reload)
		},
	}
}

// sshdMatchWarn reports whether the config at path sets key in a Match block.
func sshdMatchWarn(path, key string) (message string, detected bool, err error) {
	content, _, err := ReadFileOrEmpty(path)
	if err != nil {
		return "", false, err
	}
	if !directiveInMatchBlock(string(content), key) {
		return "", false, nil
	}
	return fmt.Sprintf(
		"%s is also set inside a Match block in %s — themis only manages the global default and will not touch the Match-scoped override, but review it before proceeding to confirm it's still what you intend",
		key, path,
	), true, nil
}

// applySSHD writes key's value to the config at path, checks that sshd picks
// it up, and reloads sshd.
func applySSHD(path, key, value string, effective sshdReader, reload func() error, record Recorder) ([]byte, error) {
	original, existed, err := ReadFileOrEmpty(path)
	if err != nil {
		return nil, err
	}
	if !existed {
		return nil, fmt.Errorf("%s does not exist", path)
	}
	updated, changes := disableDirective(string(original), key, value)
	data, err := encodeSSHDRecord(sshdRecord{
		Changes:  changes,
		Original: nil, // only the edits are recorded
	})
	if err != nil {
		return nil, err
	}
	pending, err := encodeSSHDRecord(sshdRecord{Changes: nginx.Stamp(changes, string(original)), Original: nil})
	if err != nil {
		return nil, err
	}
	if err := record(pending); err != nil {
		return nil, err
	}
	if err := writeFile(path, []byte(updated), 0o600); err != nil {
		return nil, err
	}
	if err := sshdPicksUp(key, effective); err != nil {
		if undoErr := writeFile(path, original, 0o600); undoErr != nil {
			return data, errors.Join(err, undoErr)
		}
		return nil, fmt.Errorf("%w; the edit to %s was undone", err, path)
	}
	if err := reload(); err != nil {
		return data, err
	}
	return data, nil
}

// sshdPicksUp returns an error unless sshd now has key disabled.
func sshdPicksUp(key string, effective sshdReader) error {
	disabled, err := sshdNowDisables(key, effective)
	if err == nil && !disabled {
		err = fmt.Errorf("sshd does not use the new value of %s, a `Match all` block may override it", key)
	}
	return err
}

// sshdNowDisables asks sshd whether key is "no".
func sshdNowDisables(key string, effective sshdReader) (bool, error) {
	config, err := effective()
	if err != nil {
		return false, err
	}
	return sshdDisabled(config, key)
}
