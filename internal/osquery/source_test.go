package osquery

import (
	"context"
	"errors"
	"maps"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Elysium-Labs-EU/themis/internal/state"
)

func TestSourceNameIsOsquery(t *testing.T) {
	if got := NewSource("").Name(); got != "osquery" {
		t.Errorf("Name() = %q, want %q", got, "osquery")
	}
}

func TestRunReturnsNoFindingsWhenApplyHasNeverRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	s := testSource(path, func(context.Context, string) ([]Row, error) {
		t.Fatal("query should never run when there is no apply state")
		return nil, nil
	})

	findings, err := s.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestRunReturnsNoFindingsWhenAppliedFixesStillHold(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	seedSnapshot(t, path)

	s := testSource(path, func(_ context.Context, sql string) ([]Row, error) {
		return []Row{{"active_state": "active"}}, nil
	})

	findings, err := s.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected no findings, got %+v", findings)
	}
}

func TestRunReportsDriftForAnAppliedFixThatNoLongerHolds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	seedSnapshot(t, path)

	s := testSource(path, func(_ context.Context, sql string) ([]Row, error) {
		return []Row{{"active_state": "inactive"}}, nil
	})

	findings, err := s.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected 1 drift finding, got %+v", findings)
	}
	f := findings[0]
	if f.TestID != "THEMIS-FAIL2BAN" || f.Kind != "drift" || f.Source != "osquery" {
		t.Errorf("finding = %+v, want TestID=THEMIS-FAIL2BAN Kind=drift Source=osquery", f)
	}
}

func TestRunSkipsChecksForFixesNeverApplied(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	seedSnapshot(t, path) // KRNL-6000, SSH-* etc. were never applied

	queried := 0
	s := testSource(path, func(_ context.Context, sql string) ([]Row, error) {
		queried++
		return []Row{{"active_state": "active"}}, nil
	})

	if _, err := s.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if queried != 1 {
		t.Fatalf("expected exactly 1 query (for the one applied fix), got %d", queried)
	}
}

// A query that fails must not hide the other results or read as satisfied.
func TestRunReportsAFailedQueryAsUnverifiedAndContinues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	seedSnapshot(t, path, "KRNL-6000", "THEMIS-FAIL2BAN")

	s := testSource(path, func(_ context.Context, sql string) ([]Row, error) {
		if strings.Contains(sql, "system_controls") {
			return nil, errBoom
		}
		return []Row{{"active_state": "inactive"}}, nil
	})

	findings, err := s.Run(t.Context())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %+v", findings)
	}
	if f := findings[0]; f.TestID != "KRNL-6000" || f.Kind != "unverified" || !strings.Contains(f.Details, "boom") {
		t.Errorf("finding = %+v, want KRNL-6000 unverified with the reason", f)
	}
	if f := findings[1]; f.TestID != "THEMIS-FAIL2BAN" || f.Kind != "drift" {
		t.Errorf("finding = %+v, want THEMIS-FAIL2BAN drift", f)
	}
}

func TestRunReportsNothingAndRunsNothingWhenOsqueryNotInstalled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	seedSnapshot(t, path, "THEMIS-FAIL2BAN", "SSH-7408-ROOTLOGIN")

	s := testSource(path, func(context.Context, string) ([]Row, error) {
		t.Error("query ran without osqueryi")
		return nil, nil
	})
	s.installed = func() bool { return false }

	findings, err := s.Run(t.Context())
	if err != nil || len(findings) != 0 {
		t.Fatalf("Run = %+v, %v, want nothing", findings, err)
	}
}

func TestRunVerifiesAppliedSSHFixesAgainstSSHD(t *testing.T) {
	tests := []struct {
		err       error
		wantKinds map[string]string
		name      string
		effective string
		detail    string
	}{
		{
			name:      "both still denied",
			effective: "permitrootlogin no\npasswordauthentication no\n",
			wantKinds: map[string]string{},
		},
		{
			name:      "root login turned back on",
			effective: "permitrootlogin yes\npasswordauthentication no\n",
			wantKinds: map[string]string{"SSH-7408-ROOTLOGIN": "drift"},
			detail:    "permitrootlogin yes",
		},
		{
			name:      "root login by key only is not denied",
			effective: "permitrootlogin without-password\npasswordauthentication no\n",
			wantKinds: map[string]string{"SSH-7408-ROOTLOGIN": "drift"},
			detail:    "without-password",
		},
		{
			name:      "password authentication turned back on",
			effective: "permitrootlogin no\npasswordauthentication yes\n",
			wantKinds: map[string]string{"SSH-7408-PASSWDAUTH": "drift"},
		},
		{
			name:      "keyword missing from the output",
			effective: "permitrootlogin no\n",
			wantKinds: map[string]string{"SSH-7408-PASSWDAUTH": "unverified"},
		},
		{
			name:      "sshd fails",
			err:       errBoom,
			wantKinds: map[string]string{"SSH-7408-ROOTLOGIN": "unverified", "SSH-7408-PASSWDAUTH": "unverified"},
			detail:    "boom",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.json")
			seedSnapshot(t, path, "SSH-7408-ROOTLOGIN", "SSH-7408-PASSWDAUTH")
			s := testSource(path, nil) // no applied fix needs a query
			runs := 0
			s.sshd = func(context.Context) (string, error) { runs++; return tt.effective, tt.err }

			findings, err := s.Run(t.Context())
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			got := map[string]string{}
			for _, f := range findings {
				got[f.TestID] = f.Kind
				if !strings.Contains(f.Details, tt.detail) {
					t.Errorf("details %q do not contain %q", f.Details, tt.detail)
				}
			}
			if !maps.Equal(got, tt.wantKinds) {
				t.Errorf("findings = %v, want %v", got, tt.wantKinds)
			}
			if runs != 1 {
				t.Errorf("sshd ran %d times, want 1", runs)
			}
		})
	}
}

var errBoom = errors.New("boom")

// testSource builds a Source with osquery installed and an injected query
// func. sshd fails the run unless a test replaces it.
func testSource(statePath string, query queryFunc) Source {
	return Source{
		statePath: statePath,
		installed: func() bool { return true },
		query:     query,
		sshd:      func(context.Context) (string, error) { return "", errors.New("unexpected sshd call") },
	}
}

// seedSnapshot writes a state.Snapshot to path recording testIDs as
// applied (THEMIS-FAIL2BAN when none is given), for tests that need a
// prior `themis apply` run to have happened.
func seedSnapshot(t *testing.T, path string, testIDs ...string) {
	t.Helper()
	if len(testIDs) == 0 {
		testIDs = []string{"THEMIS-FAIL2BAN"}
	}
	entries := make([]state.Entry, len(testIDs))
	for i, id := range testIDs {
		entries[i] = state.Entry{TestID: id}
	}
	snap := state.Snapshot{
		AppliedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Entries:   entries,
	}
	if err := state.Save(path, snap); err != nil {
		t.Fatalf("seeding state: %v", err)
	}
}
