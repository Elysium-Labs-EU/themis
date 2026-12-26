// Package osquery detects hardening drift: themis fixes that a prior
// `themis apply` run confirmed satisfied but that no longer hold. It
// re-verifies each one independently, via osquery's built-in system
// tables or sshd's own effective config, rather than re-running the same Fix.Check logic that already
// passed once, so a config drifting back out from under themis (or a
// service stopping) is caught by a different code path than the one that
// applied it.
package osquery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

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
	bin, err := binpath.Resolve("osqueryi")
	if err != nil {
		return nil, fmt.Errorf("resolving osqueryi: %w", err)
	}

	cmd := exec.CommandContext(ctx, bin, "--json", sql) //nolint:gosec // bin resolved from binpath's trusted-dir allowlist; sql is a fixed query defined in checks.go, not user input
	cmd.Env = binpath.Environ(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("running osqueryi: %w: %s", err, oneLine(stderr.String()))
	}

	var rows []Row
	if err := json.Unmarshal(stdout.Bytes(), &rows); err != nil {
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

// oneLine joins the lines of a command's stderr, so the text stays readable
// in a finding's details. Pure — no I/O.
func oneLine(s string) string {
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' }), "; ")
}

// SSHDEffectiveConfig returns the output of `sshd -T`: the config sshd uses
// after it has resolved every Include, with one lowercase "keyword value"
// per line. Match blocks are not applied. Needs root.
func SSHDEffectiveConfig(ctx context.Context) (string, error) {
	bin, err := binpath.Resolve("sshd")
	if err != nil {
		return "", fmt.Errorf("resolving sshd: %w", err)
	}

	cmd := exec.CommandContext(ctx, bin, "-T") //nolint:gosec // bin resolved from binpath's trusted-dir allowlist; no user input
	cmd.Env = binpath.Environ(os.Environ())
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("running sshd -T: %w: %s", err, oneLine(stderr.String()))
	}
	return stdout.String(), nil
}
