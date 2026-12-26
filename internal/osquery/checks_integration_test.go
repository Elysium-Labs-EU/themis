//go:build integration

package osquery

import (
	"os"
	"runtime"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
)

// Integration tests here run the real osqueryi binary, because hand-written
// rows cannot show that a table or column does not exist. They skip when
// it is missing: install it with `task orb:osquery-install`. CI
// installs it, so they always run there.

func requireRootAnd(t *testing.T, name string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := binpath.Resolve(name); err != nil {
		t.Skipf("%s not installed in a trusted dir", name)
	}
}

func TestEveryQueryRunsOnRealOsquery(t *testing.T) {
	requireRootAnd(t, "osqueryi")

	for _, c := range Checks {
		t.Run(c.TestID, func(t *testing.T) {
			if _, err := Query(t.Context(), c.Query); err != nil {
				t.Errorf("query %q: %v", c.Query, err)
			}
		})
	}
}

// TestSysctlRowsFromRealOsqueryAreReadable proves that real rows carry the
// columns sysctlsHold reads, whatever values this host has.
func TestSysctlRowsFromRealOsqueryAreReadable(t *testing.T) {
	requireRootAnd(t, "osqueryi")

	rows, err := Query(t.Context(), sysctlQuery())
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	got := map[string]bool{}
	for _, r := range rows {
		got[r["name"]] = r["current_value"] != ""
	}
	for name := range sysctlDesired {
		if !got[name] {
			t.Errorf("no current value for %s in %v", name, rows)
		}
	}
}

// TestSSHChecksReadRealSSHD proves the keywords in SSHChecks are the ones a
// real sshd prints.
func TestSSHChecksReadRealSSHD(t *testing.T) {
	requireRootAnd(t, "sshd")

	effective, err := SSHDEffectiveConfig(t.Context())
	if err != nil {
		t.Fatalf("sshd is installed but cannot report its config: %v", err)
	}
	for _, c := range SSHChecks {
		if _, found := sshdValue(effective, c.Keyword); !found {
			t.Errorf("sshd -T does not list %s", c.Keyword)
		}
	}
}
