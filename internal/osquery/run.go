// Package osquery detects hardening drift: themis fixes that a prior
// `themis apply` run confirmed satisfied but that no longer hold. It
// re-verifies each one independently, via osquery's built-in system
// tables or sshd's own effective config, rather than re-running the same Fix.Check logic that already
// passed once, so a config drifting back out from under themis (or a
// service stopping) is caught by a different code path than the one that
// applied it.
package osquery

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
)

// Row is one result row from an osqueryi query, keyed by column name —
// osquery's --json output always encodes values as strings regardless of
// the column's declared type.
type Row map[string]string

// Query runs sql against osqueryi in --json mode and returns its result
// rows. sql is always one of the fixed queries in checks.go, never user
// input.
func Query(ctx context.Context, sql string) ([]Row, error) {
	out, err := binpath.Output(ctx, "osqueryi", "--json", sql)
	if err != nil {
		return nil, fmt.Errorf("running osqueryi: %w", err)
	}

	var rows []Row
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, fmt.Errorf("parsing osqueryi output: %w", err)
	}
	return rows, nil
}

// Installed reports whether osqueryi is present in a trusted dir. Without
// it, drift detection isn't configured on this host.
func Installed() bool {
	_, err := binpath.Resolve("osqueryi")
	return err == nil
}
