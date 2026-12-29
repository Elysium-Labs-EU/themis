package fix

import "testing"

func TestParseDefaultIncoming(t *testing.T) {
	cases := []struct {
		name   string
		output string
		want   string
	}{
		{"deny", "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n", "deny"},
		{"allow", "Default: allow (incoming), deny (outgoing)\n", "allow"},
		{"reject", "Default: reject (incoming), deny (outgoing)\n", "reject"},
		{"none found", "Status: inactive\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseDefaultIncoming(tc.output); got != tc.want {
				t.Errorf("parseDefaultIncoming(%q) = %q, want %q", tc.output, got, tc.want)
			}
		})
	}
}

func TestUfwAllowsPort(t *testing.T) {
	cases := []struct {
		name   string
		status string
		port   string
		want   bool
	}{
		{"no rules at all", "Status: active\nDefault: deny (incoming), allow (outgoing)\n", "22", false},
		{
			"explicit port allow",
			"Status: active\nDefault: deny (incoming), allow (outgoing)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n",
			"22", true,
		},
		{
			"OpenSSH app profile counts for port 22",
			"Status: active\nDefault: deny (incoming), allow (outgoing)\n\nTo                         Action      From\n--                         ------      ----\nOpenSSH                    ALLOW IN    Anywhere\n",
			"22", true,
		},
		{
			"OpenSSH profile does not count for a non-standard port",
			"OpenSSH                    ALLOW IN    Anywhere\n",
			"2222", false,
		},
		{
			"DENY rule for the port doesn't count as allowed",
			"22/tcp                     DENY IN     Anywhere\n",
			"22", false,
		},
		{
			"allow rule for a different port doesn't match",
			"2222/tcp                   ALLOW IN    Anywhere\n",
			"22", false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ufwAllowsPort(tc.status, tc.port); got != tc.want {
				t.Errorf("ufwAllowsPort(%q, %q) = %v, want %v", tc.status, tc.port, got, tc.want)
			}
		})
	}
}
