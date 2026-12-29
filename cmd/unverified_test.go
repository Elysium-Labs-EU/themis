package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/checkreport"
	"github.com/Elysium-Labs-EU/themis/internal/fix"
)

// withUncheckableFix registers A-FIX, whose Check fails, and B-FIX, which is
// not satisfied. applied counts the applies of B-FIX.
func withUncheckableFix(t *testing.T) (applied *int) {
	t.Helper()
	applied = new(int)
	a := unsatisfiedFix("A-FIX", "cannot be checked", func() ([]byte, error) {
		t.Error("a fix that could not be checked was applied")
		return nil, nil
	})
	a.Check = func() (bool, error) { return false, errors.New("sshd said \x1b[31mno") }
	a.Warn = func() (string, bool, error) {
		t.Error("Warn ran for a fix that could not be checked")
		return "", false, nil
	}
	withRegistry(t, map[string]fix.Fix{
		"A-FIX": a,
		"B-FIX": unsatisfiedFix("B-FIX", "second fix", func() ([]byte, error) {
			*applied++
			return []byte("b"), nil
		}),
	})
	return applied
}

func TestPlanShowsAFixItCouldNotCheckAndContinues(t *testing.T) {
	withUncheckableFix(t)
	buf := &bytes.Buffer{}
	planCmd.SetOut(buf)
	defer planCmd.SetOut(nil)
	if err := planCmd.RunE(planCmd, nil); err != nil {
		t.Fatalf("plan: %v", err)
	}
	out := buf.String()
	for _, want := range []string{"[unverified]", "A-FIX — could not be checked: sshd said [31mno", "[+apply]", "B-FIX", "1 fix(es) would be applied, 0 already satisfied", "1 fix(es) could not be checked and would not be applied"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan output misses %q:\n%s", want, out)
		}
	}
}

func TestApplyLeavesAFixItCouldNotCheckAndFails(t *testing.T) {
	applied := withUncheckableFix(t)
	cmd := applyCmd
	buf := &bytes.Buffer{}
	cmd.SetOut(buf)
	defer cmd.SetOut(nil)
	err := runApply(cmd, filepath.Join(t.TempDir(), "state.json"))
	if err == nil || !strings.Contains(err.Error(), "A-FIX") || strings.Contains(err.Error(), "B-FIX") {
		t.Errorf("error = %v, want it to name A-FIX only", err)
	}
	if *applied != 1 {
		t.Errorf("B-FIX applied %d times, want 1", *applied)
	}
	if !strings.Contains(buf.String(), "could not be checked: sshd said") {
		t.Errorf("no reason in the output:\n%s", buf)
	}
}

func TestCheckReportShowsAFixItCouldNotCheck(t *testing.T) {
	withUncheckableFix(t)
	fixes, err := resolveCheckFixes()
	if err != nil {
		t.Fatalf("resolveCheckFixes: %v", err)
	}
	for name, report := range map[string]checkreport.Report{
		"unmatched": {Unmatched: fixes[:1]},
		"tracked":   {Findings: []checkreport.Finding{{TestID: "X-1000", Actionable: true, Sources: []string{"lynis"}, Fixes: fixes[:1]}}},
	} {
		buf := &bytes.Buffer{}
		printCheckReport(buf, &report, false)
		out := buf.String()
		if !strings.Contains(out, "? not verified") || !strings.Contains(out, "could not be checked: sshd said") {
			t.Errorf("%s: reason missing:\n%s", name, out)
		}
		if strings.Contains(out, "themis apply") || strings.Contains(out, "○ apply") {
			t.Errorf("%s: suggests apply for a fix apply leaves alone:\n%s", name, out)
		}
	}

	data, err := json.Marshal(newAPIFix(&fixes[0]))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); !strings.Contains(got, `"unverified_reason":"sshd said`) || !strings.Contains(got, `"satisfied":false`) {
		t.Errorf("JSON = %s", got)
	}
}
