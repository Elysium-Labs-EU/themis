package fix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSSHD answers like `sshd -T` for the config at path: the first global
// value of a keyword wins, across every included file. It ignores every Match
// block, but a real sshd applies `Match all`. The TestIntegrationSSHFix tests
// run both cases on a real sshd.
func fakeSSHD(path string) sshdReader {
	return func() (string, error) {
		values := map[string]string{}
		var ports []string
		if err := fakeSSHDParse(path, values, &ports); err != nil {
			return "", err
		}
		if len(ports) == 0 {
			ports = []string{"22"}
		}
		var out strings.Builder
		for _, p := range ports {
			out.WriteString("listenaddress 0.0.0.0:" + p + "\n")
		}
		for key, fallback := range map[string]string{
			"permitrootlogin": "without-password", "passwordauthentication": "yes",
			"pubkeyauthentication": "yes", "authorizedkeysfile": ".ssh/authorized_keys .ssh/authorized_keys2", "authenticationmethods": "any",
		} {
			value, ok := values[key]
			if !ok {
				value = fallback
			}
			out.WriteString(key + " " + value + "\n")
		}
		return out.String(), nil
	}
}

func fakeSSHDParse(path string, values map[string]string, ports *[]string) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for line := range strings.Lines(string(content)) {
		fields := strings.Fields(line)
		if len(fields) < 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		key := strings.ToLower(fields[0])
		switch key {
		case "match":
			return nil
		case "include":
			files, err := filepath.Glob(fields[1])
			if err != nil {
				return err
			}
			for _, f := range files {
				if err := fakeSSHDParse(f, values, ports); err != nil {
					return err
				}
			}
		case "port":
			*ports = append(*ports, fields[1])
		default:
			if _, set := values[key]; !set {
				values[key] = strings.Join(fields[1:], " ")
			}
		}
	}
	return nil
}

// defaultKeyLogin is what `sshd -T` prints for the key login settings on a
// host that does not set them.
const defaultKeyLogin = "pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\nauthenticationmethods any\n"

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
