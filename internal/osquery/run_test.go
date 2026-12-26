package osquery

import (
	"os/exec"
	"testing"
)

func TestQueryFailsAndInstalledIsFalseWhenOsqueryiMissing(t *testing.T) {
	if _, err := exec.LookPath("osqueryi"); err == nil {
		t.Skip("osqueryi is installed on this host; skipping the missing-binary path")
	}

	if Installed() {
		t.Error("Installed() = true without osqueryi")
	}
	rows, err := Query(t.Context(), "select 1")
	if err == nil || rows != nil {
		t.Fatalf("Query = %v, %v, want no rows and an error", rows, err)
	}
}

func TestOneLineJoinsStderrLines(t *testing.T) {
	if got := oneLine("line 4: bad\r\nterminating\n"); got != "line 4: bad; terminating" {
		t.Errorf("oneLine = %q", got)
	}
}
