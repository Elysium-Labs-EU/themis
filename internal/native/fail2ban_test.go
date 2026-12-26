package native

import (
	"context"
	"errors"
	"testing"
)

func TestFail2banDecision(t *testing.T) {
	cases := []struct {
		name            string
		active          bool
		jailEnabled     bool
		banactionScoped bool
		wantFinding     bool
	}{
		{"inactive", false, false, false, true},
		{"active but no jail", true, false, false, true},
		{"active with jail but unscoped banaction", true, true, false, true},
		{"active with jail and scoped banaction", true, true, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := fail2banDecision(tc.active, tc.jailEnabled, tc.banactionScoped)
			if (f != nil) != tc.wantFinding {
				t.Fatalf("fail2banDecision(%v, %v, %v) = %v, want finding=%v", tc.active, tc.jailEnabled, tc.banactionScoped, f, tc.wantFinding)
			}
			if f != nil && f.TestID != "THEMIS-FAIL2BAN" {
				t.Errorf("TestID = %q, want THEMIS-FAIL2BAN", f.TestID)
			}
			if f != nil && f.Source != "themis" {
				t.Errorf("Source = %q, want themis", f.Source)
			}
		})
	}
}

func TestFail2banFinding(t *testing.T) {
	active := stubResult{}
	cases := []struct {
		files           map[string]string
		name            string
		systemctl       stubResult
		wantDescription string // empty means no finding
	}{
		{name: "inactive", systemctl: stubResult{err: errors.New("inactive")}, wantDescription: "fail2ban is not installed or not active"},
		{name: "active without jail.local", systemctl: active, wantDescription: "fail2ban is active but has no enabled sshd jail"},
		{
			name: "active with configured jail", systemctl: active,
			files: map[string]string{fail2banJailLocalPath: "[sshd]\nenabled = true\nbanaction = iptables-multiport\n"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := stubRunner(t, map[string]stubResult{"systemctl": tc.systemctl})

			f, err := fail2banFinding(context.Background(), runner, stubFiles(tc.files))
			if err != nil {
				t.Fatalf("fail2banFinding: %v", err)
			}
			if tc.wantDescription == "" {
				if f != nil {
					t.Fatalf("finding = %+v, want none", f)
				}
				return
			}
			if f == nil {
				t.Fatal("expected a finding")
			}
			if f.TestID != "THEMIS-FAIL2BAN" {
				t.Errorf("TestID = %q, want THEMIS-FAIL2BAN", f.TestID)
			}
			if f.Description != tc.wantDescription {
				t.Errorf("Description = %q, want %q", f.Description, tc.wantDescription)
			}
		})
	}
}

func TestFail2banFindingReadError(t *testing.T) {
	boom := errors.New("boom")
	runner := stubRunner(t, map[string]stubResult{"systemctl": {}})
	readFile := func(string) ([]byte, bool, error) { return nil, false, boom }

	if _, err := fail2banFinding(context.Background(), runner, readFile); !errors.Is(err, boom) {
		t.Errorf("err = %v, want %v", err, boom)
	}
}
