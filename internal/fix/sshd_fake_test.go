package fix

import (
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// fakeSSHD answers like `sshd -T` for the config at path: the first global
// value of a keyword wins, across every included file. It ignores every Match
// block, but a real sshd applies `Match all`. The TestIntegrationSSHFix tests
// run both cases on a real sshd.
func fakeSSHD(path string) sshdReader {
	return func() (string, error) { return fakeSSHDConfig(path, "") }
}

// fakeSSHDFor answers like `sshd -T -C user=...`: the first value in a Match
// User block with that name beats the global one. It knows no other criteria.
func fakeSSHDFor(path string) userSSHDReader {
	return func(user string) (string, error) { return fakeSSHDConfig(path, user) }
}

func fakeSSHDConfig(path, user string) (string, error) {
	values := fakeSSHDValues{global: map[string]string{}, matched: map[string]string{}, ports: nil}
	if err := fakeSSHDParse(path, user, &values); err != nil {
		return "", err
	}
	if len(values.ports) == 0 {
		values.ports = []string{"22"}
	}
	var out strings.Builder
	for _, p := range values.ports {
		out.WriteString("listenaddress 0.0.0.0:" + p + "\n")
	}
	for key, fallback := range map[string]string{
		"permitrootlogin": "without-password", "passwordauthentication": "yes",
		"pubkeyauthentication": "yes", "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2", "authenticationmethods": "any",
	} {
		out.WriteString(key + " " + cmp.Or(values.matched[key], values.global[key], fallback) + "\n")
	}
	return out.String(), nil
}

type fakeSSHDValues struct {
	global, matched map[string]string
	ports           []string
}

func fakeSSHDParse(path, user string, values *fakeSSHDValues) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	into := values.global // nil inside a Match block for others
	for line := range strings.Lines(string(content)) {
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		key := strings.ToLower(fields[0])
		switch key {
		case "match":
			into = nil
			if isMatchUser(fields, user) {
				into = values.matched
			}
		case "include":
			if err := fakeSSHDInclude(fields[1], user, values); err != nil {
				return err
			}
		case "port":
			values.ports = append(values.ports, fields[1])
		default:
			if _, set := into[key]; !set && into != nil {
				into[key] = strings.Join(fields[1:], " ")
			}
		}
	}
	return nil
}

// isMatchUser reports whether fields are a Match User line that names user.
func isMatchUser(fields []string, user string) bool {
	return user != "" && len(fields) == 3 && fields[1] == "User" && slices.Contains(strings.Split(fields[2], ","), user)
}

func fakeSSHDInclude(pattern, user string, values *fakeSSHDValues) error {
	files, err := filepath.Glob(pattern)
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := fakeSSHDParse(f, user, values); err != nil {
			return err
		}
	}
	return nil
}

// defaultKeyLogin is what `sshd -T` prints for the key login settings on a
// host that does not set them.
const defaultKeyLogin = "pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\nauthenticationmethods any\n"

// keysOn answers for every account of a host that does not set the key login
// settings.
func keysOn(string) (string, error) { return "permitrootlogin yes\n" + defaultKeyLogin, nil }

var rootAccount = account{name: "root", home: "/root", root: true}

func user(home string) account { return account{name: "alice", home: home, root: false} }

func fakePorts(path string) portsReader {
	return func() ([]string, error) { return sshListenPortsFrom(path, fakeSSHD(path)) }
}

func port22() ([]string, error) { return []string{"22"}, nil }

// seedDropIn writes an sshd_config with main below its Include, as Debian
// ships it, and a drop-in. It returns both paths.
func seedDropIn(t *testing.T, main, dropIn string) (path, dropInPath string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "sshd_config.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "sshd_config")
	dropInPath = filepath.Join(dir, "sshd_config.d", "50-cloud-init.conf")
	seedFile(t, path, "Include "+filepath.Join(dir, "sshd_config.d", "*.conf")+"\n"+main)
	seedFile(t, dropInPath, dropIn)
	return path, dropInPath
}
