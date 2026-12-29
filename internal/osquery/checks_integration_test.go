//go:build integration

package osquery

import (
	"os"
	"runtime"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
	"github.com/Elysium-Labs-EU/themis/internal/sshd"
)

// Integration tests here run the real osqueryi binary, because hand-written
// rows cannot show that a table or column does not exist. They skip without
// root or when a binary is missing (`task orb:osquery-install` installs
// osquery), unless THEMIS_INTEGRATION_REQUIRE is set, as CI does: then they
// fail.

func requireRootAnd(t *testing.T, name string) {
	t.Helper()
	skip := t.Skipf
	if os.Getenv("THEMIS_INTEGRATION_REQUIRE") != "" {
		skip = t.Fatalf
	}
	if runtime.GOOS != "linux" {
		skip("requires Linux")
	}
	if os.Geteuid() != 0 {
		skip("requires root")
	}
	if _, err := binpath.Resolve(name); err != nil {
		skip("%s not installed in a trusted dir", name)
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

	effective, err := sshd.EffectiveConfig(t.Context())
	if err != nil {
		t.Fatalf("sshd is installed but cannot report its config: %v", err)
	}
	for _, c := range SSHChecks {
		if _, found := sshd.Value(effective, c.Keyword); !found {
			t.Errorf("sshd -T does not list %s", c.Keyword)
		}
	}
}
