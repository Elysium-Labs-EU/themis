package osquery

import (
	"strings"
	"testing"
)

func TestSSHDValueReadsTheKeywordOnly(t *testing.T) {
	effective := "port 22\npermitrootlogin without-password\npasswordauthentication no\n"

	if v, found := sshdValue(effective, "permitrootlogin"); !found || v != "without-password" {
		t.Errorf("permitrootlogin = %q, %v", v, found)
	}
	if v, found := sshdValue(effective, "passwordauthentication"); !found || v != "no" {
		t.Errorf("passwordauthentication = %q, %v", v, found)
	}
	if v, found := sshdValue(effective, "permit"); found {
		t.Errorf("a keyword prefix matched %q", v)
	}
}

func TestSysctlsHoldWhenAllDesiredValuesMatch(t *testing.T) {
	rows := make([]Row, 0, len(sysctlDesired))
	for name, value := range sysctlDesired {
		rows = append(rows, Row{"name": name, "current_value": value})
	}
	if !sysctlsHold(rows) {
		t.Error("expected all sysctls at their desired value to satisfy the check")
	}
}

func TestSysctlsDriftedWhenOneValueReverts(t *testing.T) {
	rows := make([]Row, 0, len(sysctlDesired))
	first := true
	for name, value := range sysctlDesired {
		if first {
			value = "9" // simulate a reverted value
			first = false
		}
		rows = append(rows, Row{"name": name, "current_value": value})
	}
	if sysctlsHold(rows) {
		t.Error("expected one reverted sysctl to be reported as drifted")
	}
}

func TestSysctlsDriftedWhenKeyMissingEntirely(t *testing.T) {
	if sysctlsHold(nil) {
		t.Error("expected no rows at all to be reported as drifted")
	}
}

func TestFail2banActiveWhenSystemdReportsActive(t *testing.T) {
	if !fail2banActive([]Row{{"active_state": "active"}}) {
		t.Error("expected active_state=active to satisfy the check")
	}
}

func TestFail2banDriftedWhenSystemdReportsInactiveOrMissing(t *testing.T) {
	if fail2banActive([]Row{{"active_state": "inactive"}}) {
		t.Error("expected active_state=inactive to be reported as drifted")
	}
	if fail2banActive(nil) {
		t.Error("expected no systemd_units row at all to be reported as drifted")
	}
}

func TestSysctlQueryIncludesEveryDesiredKey(t *testing.T) {
	q := sysctlQuery()
	for name := range sysctlDesired {
		if !strings.Contains(q, name) {
			t.Errorf("query %q missing sysctl key %q", q, name)
		}
	}
}
