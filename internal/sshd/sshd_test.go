package sshd

import (
	"slices"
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
