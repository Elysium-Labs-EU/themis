package native

import (
	"context"
	"errors"
	"testing"
)

func TestNeedrestartDecision(t *testing.T) {
	cases := []struct {
		name                 string
		autoUpdates          bool
		needrestartInstalled bool
		wantFinding          bool
	}{
		{"auto updates, needrestart missing", true, false, true},
		{"auto updates, needrestart installed", true, true, false},
		{"no auto updates, needrestart missing: advice would be noise", false, false, false},
		{"no auto updates, needrestart installed", false, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := needrestartDecision(tc.autoUpdates, tc.needrestartInstalled)
			if (f != nil) != tc.wantFinding {
				t.Fatalf("needrestartDecision = %v, want finding=%v", f, tc.wantFinding)
			}
			if f == nil {
				return
			}
			if f.TestID != needrestartTestID || f.Kind != "suggestion" || f.Source != "themis" {
				t.Errorf("TestID=%q Kind=%q Source=%q", f.TestID, f.Kind, f.Source)
			}
			// A suggestion with no real solution is hidden by checkreport,
			// which is exactly the problem this check exists to fix.
			if f.Solution == "" || f.Solution == "-" {
				t.Errorf("Solution = %q, want a real hint", f.Solution)
			}
		})
	}
}

// packageRunner answers dpkg-query per package name, so a test can say
// "unattended-upgrades installed, needrestart not".
func packageRunner(installed map[string]bool) commandRunner {
	return func(_ context.Context, name string, args ...string) (string, error) {
		if name != "dpkg-query" || len(args) == 0 {
			return "", errors.New("unexpected command: " + name)
		}
		if installed[args[len(args)-1]] {
			return "install ok installed", nil
		}
		return "", errors.New("no such package")
	}
}

func TestNeedrestartFinding(t *testing.T) {
	cases := []struct {
		installed map[string]bool
		name      string
		want      bool
	}{
		{map[string]bool{"unattended-upgrades": true}, "unattended-upgrades only", true},
		{map[string]bool{"unattended-upgrades": true, "needrestart": true}, "both installed", false},
		{map[string]bool{}, "neither installed", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := needrestartFinding(context.Background(), packageRunner(tc.installed))
			if (f != nil) != tc.want {
				t.Fatalf("finding = %v, want finding=%v", f, tc.want)
			}
		})
	}
}
