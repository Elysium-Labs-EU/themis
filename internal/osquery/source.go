package osquery

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/state"
)

// queryFunc runs an osquery SQL query and returns its rows. A field
// (rather than always calling Query directly) so tests can drive Source
// without a real osqueryi binary.
type queryFunc func(ctx context.Context, sql string) ([]Row, error)

// sshdFunc returns sshd's effective config, as SSHDEffectiveConfig does.
type sshdFunc func(ctx context.Context) (string, error)

// Source detects drift: themis fixes that a prior `themis apply` run
// confirmed satisfied (per the persisted state.Snapshot) but that no
// longer hold, re-verified independently via osquery and sshd. It plugs into
// audit.Run alongside lynis and themis-native, but — unlike them — only
// ever reports on fixes this host has actually applied before; a fix
// that was never applied has nothing to drift from.
//
// Both a missing apply-state file and a missing osqueryi binary are
// treated as "nothing to report" rather than an error: osquery is an
// optional dependency only needed for drift detection, and most hosts
// won't have run `themis apply` (or installed osquery) yet.
//
// A check that cannot be answered becomes an "unverified" finding for that
// one fix. It never counts as satisfied and never fails the source.
type Source struct {
	installed func() bool
	query     queryFunc
	sshd      sshdFunc
	statePath string
}

// NewSource returns an osquery drift-detection audit.Source. statePath
// overrides state.DefaultPath — pass "" in production to use the
// default.
func NewSource(statePath string) Source {
	return Source{statePath: statePath, installed: Installed, query: Query, sshd: SSHDEffectiveConfig}
}

// init registers osquery in the audit source registry so the command
// layer builds it by name via audit.Enabled. order 30 keeps it after
// lynis and themis-native, matching the historical order. cfg.OsqueryEnabled
// gates whether it runs at all — an operator config file's
// sources.osquery.enabled: false leaves it out of the enabled set
// entirely; when enabled it still no-ops on a host with no prior apply
// state or no osqueryi.
func init() {
	audit.Register("osquery", 30, func(cfg audit.SourceConfig) (audit.Source, error) {
		if !cfg.OsqueryEnabled {
			return nil, audit.ErrSourceNotEnabled
		}
		return NewSource(cfg.OsqueryStatePath), nil
	})
}

// Name identifies this source as "osquery".
func (Source) Name() string { return "osquery" }

// Run loads the last apply snapshot, re-verifies every applied fix this
// package has a check for, and returns a drift-kind Finding for each that
// no longer holds and an unverified-kind Finding for each it could not
// check.
func (s Source) Run(ctx context.Context) ([]audit.Finding, error) {
	path := s.statePath
	if path == "" {
		path = state.DefaultPath
	}

	snap, err := loadSnapshot(path)
	if err != nil {
		return nil, err
	}
	if len(snap.Entries) == 0 {
		return nil, nil // apply has never run — nothing to have drifted from
	}

	if !s.installed() {
		return nil, nil // drift detection is opt-in
	}

	applied := make(map[string]time.Time, len(snap.Entries))
	for _, e := range snap.Entries {
		applied[e.TestID] = snap.AppliedAt
	}

	findings := s.sshFindings(ctx, applied)
	for _, c := range Checks {
		appliedAt, wasApplied := applied[c.TestID]
		if !wasApplied {
			continue
		}
		rows, err := s.query(ctx, c.Query)
		if err != nil {
			findings = append(findings, unverifiedFinding(c.TestID, appliedAt, err.Error()))
			continue
		}
		if c.Satisfied(rows) {
			continue
		}
		findings = append(findings, driftFinding(c.TestID, c.Description, appliedAt, "no longer satisfied"))
	}
	return findings, nil
}

// sshFindings re-verifies the applied SSH fixes against one read of sshd's
// effective config. It does not run sshd when no SSH fix was applied.
func (s Source) sshFindings(ctx context.Context, applied map[string]time.Time) []audit.Finding {
	var checks []SSHDriftCheck
	for _, c := range SSHChecks {
		if _, ok := applied[c.TestID]; ok {
			checks = append(checks, c)
		}
	}
	if len(checks) == 0 {
		return nil
	}

	effective, err := s.sshd(ctx)
	var findings []audit.Finding
	for _, c := range checks {
		if err != nil {
			findings = append(findings, unverifiedFinding(c.TestID, applied[c.TestID], err.Error()+"; run `sshd -T` as root and check "+c.Keyword))
			continue
		}
		if f := sshFinding(c, applied[c.TestID], effective); f != nil {
			findings = append(findings, *f)
		}
	}
	return findings
}

// sshFinding decides whether c still holds in effective, the output of
// `sshd -T`. It returns nil when it does. Pure — no I/O.
func sshFinding(c SSHDriftCheck, appliedAt time.Time, effective string) *audit.Finding {
	value, found := sshdValue(effective, c.Keyword)
	var f audit.Finding
	switch {
	case !found:
		f = unverifiedFinding(c.TestID, appliedAt, "`sshd -T` does not list "+c.Keyword)
	case strings.EqualFold(value, "no"):
		return nil
	default:
		f = driftFinding(c.TestID, c.Description, appliedAt, fmt.Sprintf(
			"sshd now uses %q; if `themis apply` does not change this, look for %s in a file that sshd_config includes",
			c.Keyword+" "+value, c.Keyword))
	}
	return &f
}

// loadSnapshot returns the state.Snapshot at path, or a zero Snapshot
// (no error) if apply has never run.
func loadSnapshot(path string) (state.Snapshot, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return state.Snapshot{}, nil
	}
	snap, err := state.Load(path)
	if err != nil {
		return state.Snapshot{}, fmt.Errorf("loading apply state: %w", err)
	}
	return snap, nil
}

// unverifiedFinding builds the audit.Finding reported when the applied fix
// testID could not be checked. Pure — no I/O.
func unverifiedFinding(testID string, appliedAt time.Time, reason string) audit.Finding {
	return audit.Finding{
		TestID:      testID,
		Description: "could not verify that this fix still holds",
		Details:     fmt.Sprintf("applied %s, %s", appliedAt.Format(time.RFC3339), reason),
		Solution:    "-",
		Kind:        "unverified",
		Source:      "osquery",
	}
}

// driftFinding builds the audit.Finding reported when the applied fix
// testID no longer holds. Pure — no I/O.
func driftFinding(testID, description string, appliedAt time.Time, reason string) audit.Finding {
	return audit.Finding{
		TestID:      testID,
		Description: description,
		Details:     fmt.Sprintf("applied %s, %s", appliedAt.Format(time.RFC3339), reason),
		Solution:    "-",
		Kind:        "drift",
		Source:      "osquery",
	}
}
