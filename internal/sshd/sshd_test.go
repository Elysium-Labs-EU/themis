package sshd

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestValueReadsTheKeywordOnly(t *testing.T) {
	effective := "port 22\npermitrootlogin without-password\npasswordauthentication no\n"

	if v, found := Value(effective, "PermitRootLogin"); !found || v != "without-password" {
		t.Errorf("permitrootlogin = %q, %v", v, found)
	}
	if v, found := Value(effective, "passwordauthentication"); !found || v != "no" {
		t.Errorf("passwordauthentication = %q, %v", v, found)
	}
	if v, found := Value(effective, "permit"); found {
		t.Errorf("a keyword prefix matched %q", v)
	}
}

func TestListenPorts(t *testing.T) {
	for _, tc := range []struct {
		name, effective string
		want            []string
	}{
		{"both address families", "port 22\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\n", []string{"22"}},
		{"several ports", "port 22\nport 2222\nlistenaddress 0.0.0.0:22\nlistenaddress 0.0.0.0:2222\n", []string{"22", "2222"}},
		{"address with its own port", "port 22\nlistenaddress 0.0.0.0:2200\n", []string{"2200"}},
		{"routing domain", "listenaddress 0.0.0.0:2200 rdomain vrf1\n", []string{"2200"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ListenPorts(tc.effective)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Errorf("ListenPorts = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
	for _, effective := range []string{"", "port 22\n", "listenaddress nonsense\n"} {
		if got, err := ListenPorts(effective); err == nil {
			t.Errorf("ListenPorts(%q) = %v, want an error and no guess", effective, got)
		}
	}
}

func TestKeyLogin(t *testing.T) {
	const pubkey, methods = "PubkeyAuthentication", "AuthenticationMethods"
	for _, tc := range []struct{ name, effective, blockedBy string }{
		{"defaults", "pubkeyauthentication yes\nauthenticationmethods any\n", ""},
		{"a key alone", "pubkeyauthentication yes\nauthenticationmethods publickey\n", ""},
		{"a key alone as the second choice", "pubkeyauthentication yes\nauthenticationmethods publickey,password publickey\n", ""},
		{"keys off", "pubkeyauthentication no\nauthenticationmethods any\n", pubkey},
		{"a key and a password", "pubkeyauthentication yes\nauthenticationmethods publickey,password\n", methods},
		{"two keys", "pubkeyauthentication yes\nauthenticationmethods publickey,publickey\n", methods},
		{"no key at all", "pubkeyauthentication yes\nauthenticationmethods password keyboard-interactive:pam\n", methods},
		{"PubkeyAuthentication not listed", "authenticationmethods any\n", pubkey},
		{"AuthenticationMethods not listed", "pubkeyauthentication yes\n", methods},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := KeyLogin(tc.effective)
			if tc.blockedBy == "" {
				if err != nil {
					t.Errorf("KeyLogin = %v, want no error", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.blockedBy) {
				t.Errorf("KeyLogin = %v, want an error naming %s", err, tc.blockedBy)
			}
		})
	}
}

func TestAuthorizedKeysPaths(t *testing.T) {
	for _, tc := range []struct {
		name, value, user string
		want              []string
	}{
		{"defaults", ".ssh/authorized_keys .ssh/authorized_keys2", "alice", []string{"/home/a/.ssh/authorized_keys", "/home/a/.ssh/authorized_keys2"}},
		{"by user name", "/etc/ssh/keys/%u", "alice", []string{"/etc/ssh/keys/alice"}},
		{"by home directory", "%h/keys", "alice", []string{"/home/a/keys"}},
		{"percent sign", ".ssh/100%%", "alice", []string{"/home/a/.ssh/100%"}},
		{"escaped token", ".ssh/%%u", "alice", []string{"/home/a/.ssh/%u"}},
		{"token in the user name", "/etc/ssh/keys/%u", "a%hb", []string{"/etc/ssh/keys/a%hb"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AuthorizedKeysPaths("authorizedkeysfile "+tc.value+"\n", tc.user, "/home/a")
			if err != nil || !slices.Equal(got, tc.want) {
				t.Errorf("AuthorizedKeysPaths = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
	for name, effective := range map[string]string{
		"not listed":                 "port 22\n",
		"none":                       "authorizedkeysfile none\n",
		"user id":                    "authorizedkeysfile .ssh/%U\n",
		"unknown token":              "authorizedkeysfile .ssh/%z\n",
		"unknown token beside %u":    "authorizedkeysfile /etc/ssh/keys/%u.%z\n",
		"unknown token after a file": "authorizedkeysfile .ssh/authorized_keys .ssh/%z\n",
		"percent sign at the end":    "authorizedkeysfile .ssh/keys%\n",
		"one file for every account": "authorizedkeysfile /etc/ssh/authorized_keys\n",
		"shared file after a file":   "authorizedkeysfile .ssh/authorized_keys /etc/ssh/authorized_keys\n",
		"shared file before a file":  "authorizedkeysfile /etc/ssh/authorized_keys .ssh/authorized_keys\n",
		"escaped token, one file":    "authorizedkeysfile /etc/ssh/keys/%%u\n",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := AuthorizedKeysPaths(effective, "alice", "/home/a")
			if err == nil || !strings.Contains(err.Error(), "AuthorizedKeysFile") {
				t.Errorf("AuthorizedKeysPaths = %v, %v; want an error naming AuthorizedKeysFile", got, err)
			}
		})
	}
}

func TestUserArgs(t *testing.T) {
	// 192.0.2.0/24 is reserved for documentation: no operator connects from it,
	// and no exception for the host itself applies.
	const spec = "user=alice,host=192.0.2.1,addr=192.0.2.1"
	if got, want := userArgs("", "alice"), []string{"-T", "-C", spec}; !slices.Equal(got, want) {
		t.Errorf("userArgs = %q, want %q", got, want)
	}
	if got, want := userArgs("/tmp/c", "alice"), []string{"-T", "-C", spec, "-f", "/tmp/c"}; !slices.Equal(got, want) {
		t.Errorf("userArgs with a config = %q, want %q", got, want)
	}
}

// It fails the same way with and without sshd on the host.
func TestEffectiveConfigForNamesTheUserItFailedFor(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	config, err := EffectiveConfigFor(t.Context(), missing, "alice")
	if err == nil || config != "" || !strings.Contains(err.Error(), "alice") {
		t.Errorf("EffectiveConfigFor = %q, %v; want an error naming alice", config, err)
	}
}
