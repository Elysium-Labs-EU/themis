package cmd

import (
	"bytes"
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Elysium-Labs-EU/themis/internal/checkreport"
	"github.com/Elysium-Labs-EU/themis/internal/config"
)

func TestPartitionFindings(t *testing.T) {
	findings := []checkreport.Finding{
		{TestID: "A", Actionable: true},
		{TestID: "B", Actionable: false},
	}

	shown, deemph := partitionFindings(findings, false)
	if len(shown) != 1 || shown[0].TestID != "A" {
		t.Fatalf("shown = %+v, want just A", shown)
	}
	if len(deemph) != 1 || deemph[0].TestID != "B" {
		t.Fatalf("deemphasized = %+v, want just B", deemph)
	}

	shownAll, deemphAll := partitionFindings(findings, true)
	if len(shownAll) != 2 || len(deemphAll) != 0 {
		t.Fatalf("with showAll: shown=%d deemph=%d, want 2 and 0", len(shownAll), len(deemphAll))
	}
}

func TestPrintCheckReport(t *testing.T) {
	report := checkreport.Report{
		Findings: []checkreport.Finding{
			{
				TestID: "SSH-7408", Kind: "warning", Description: "harden ssh", Actionable: true,
				Fixes:   []checkreport.Fix{{TestID: "SSH-7408-ROOTLOGIN", Satisfied: false}},
				Sources: []string{"lynis"},
			},
			{TestID: "MISC-0001", Kind: "suggestion", Description: "minor thing", Actionable: false, Sources: []string{"lynis"}},
		},
		Unmatched: []checkreport.Fix{
			{TestID: "THEMIS-FAIL2BAN", Description: "fail2ban jail", Satisfied: false},
			{TestID: "THEMIS-OK", Description: "already ok", Satisfied: true},
		},
	}

	buf := &bytes.Buffer{}
	printCheckReport(buf, &report, false)
	out := buf.String()

	for _, want := range []string{
		"audit reported 2 finding(s)",
		"Lynis findings",
		"SSH-7408",
		"themis fix:",
		"can't act on directly", // deemphasized block header
		"MISC-0001",
		"unmatched themis fixes",
		"THEMIS-FAIL2BAN",
		"not satisfied",
		"themis apply",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n---\n%s", want, out)
		}
	}
}

func TestPrintCheckReportSplitsFindingsBySource(t *testing.T) {
	report := checkreport.Report{
		Findings: []checkreport.Finding{
			{TestID: "HRDN-7230", Kind: "suggestion", Description: "install a malware scanner", Solution: "install rkhunter", Actionable: true, Sources: []string{"lynis"}},
			{TestID: "THEMIS-FAIL2BAN", Kind: "warning", Description: "fail2ban is not running", Actionable: true, Sources: []string{"themis"}},
		},
	}

	buf := &bytes.Buffer{}
	printCheckReport(buf, &report, false)
	out := buf.String()

	lynisSection := strings.Index(out, "Lynis findings")
	themisSection := strings.Index(out, "themis-native findings")
	hrdn := strings.Index(out, "HRDN-7230")
	fail2ban := strings.Index(out, "THEMIS-FAIL2BAN")

	if lynisSection == -1 || themisSection == -1 {
		t.Fatalf("expected both a Lynis and a themis-native section header:\n%s", out)
	}
	if lynisSection >= hrdn || hrdn >= themisSection || themisSection >= fail2ban {
		t.Errorf("expected HRDN-7230 under the Lynis section and THEMIS-FAIL2BAN under the themis-native section, got order lynisSection=%d hrdn=%d themisSection=%d fail2ban=%d:\n%s",
			lynisSection, hrdn, themisSection, fail2ban, out)
	}
}

func TestPrintCheckReportShowAllHidesNothing(t *testing.T) {
	report := checkreport.Report{
		Findings: []checkreport.Finding{
			{TestID: "MISC-0001", Kind: "suggestion", Description: "minor", Actionable: false},
		},
	}

	buf := &bytes.Buffer{}
	printCheckReport(buf, &report, true)
	if strings.Contains(buf.String(), "can't act on directly") {
		t.Errorf("with --all nothing should be de-emphasized:\n%s", buf.String())
	}
}

func TestPrintCheckReportShowsDriftAheadOfFindings(t *testing.T) {
	report := checkreport.Report{
		Drift: []checkreport.Finding{
			{TestID: "THEMIS-FAIL2BAN", Description: "fail2ban stopped running", Details: "applied 2026-01-01T00:00:00Z, no longer satisfied"},
		},
		Findings: []checkreport.Finding{
			{TestID: "MISC-0001", Kind: "suggestion", Description: "minor thing", Actionable: false},
		},
	}

	buf := &bytes.Buffer{}
	printCheckReport(buf, &report, false)
	out := buf.String()

	for _, want := range []string{
		"drifted since they were last applied",
		"THEMIS-FAIL2BAN",
		"fail2ban stopped running",
		"applied 2026-01-01T00:00:00Z, no longer satisfied",
		"themis apply",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n---\n%s", want, out)
		}
	}
	if strings.Index(out, "THEMIS-FAIL2BAN") > strings.Index(out, "MISC-0001") {
		t.Error("expected drift to print ahead of the generic finding list")
	}
}

func TestPrintCheckReportOmitsDriftSectionWhenEmpty(t *testing.T) {
	report := checkreport.Report{
		Findings: []checkreport.Finding{
			{TestID: "MISC-0001", Kind: "suggestion", Description: "minor thing", Actionable: false},
		},
	}

	buf := &bytes.Buffer{}
	printCheckReport(buf, &report, false)
	if strings.Contains(buf.String(), "drifted") {
		t.Errorf("expected no drift section when Report.Drift is empty:\n%s", buf.String())
	}
}

func TestPrintFindingBlockStripsControlChars(t *testing.T) {
	f := checkreport.Finding{
		TestID:      "SSH-7408\x1b[2J",
		Kind:        "warning\x1b[0m",
		Description: "harden ssh\x1b[31mHIDDEN\x1b[0m",
		Solution:    "\x1b]0;pwned\x07run this",
	}

	buf := &bytes.Buffer{}
	printFindingBlock(buf, &f)
	out := buf.String()

	if strings.ContainsRune(out, 0x1b) {
		t.Errorf("expected no ESC bytes in output, got %q", out)
	}
	if strings.ContainsRune(out, 0x07) {
		t.Errorf("expected no BEL bytes in output, got %q", out)
	}
	for _, want := range []string{"SSH-7408", "harden ssh", "HIDDEN", "run this"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q after sanitizing\n---\n%s", want, out)
		}
	}
}

func TestPrintDeemphasizedStripsControlChars(t *testing.T) {
	deemph := []checkreport.Finding{
		{TestID: "MISC-0001\x1b[2J", Description: "note\x1b[31mHIDDEN\x1b[0m"},
	}

	buf := &bytes.Buffer{}
	printDeemphasized(buf, deemph)
	out := buf.String()

	if strings.ContainsRune(out, 0x1b) {
		t.Errorf("expected no ESC bytes in output, got %q", out)
	}
}

func TestPrintCheckReportShowsUnverifiedFixesWithTheReason(t *testing.T) {
	report := checkreport.Report{
		Unverified: []checkreport.Finding{
			{TestID: "SSH-7408-ROOTLOGIN", Details: "running sshd -T: exit status 255\x1b[2J"},
		},
	}

	buf := &bytes.Buffer{}
	printCheckReport(buf, &report, false)
	out := buf.String()

	for _, want := range []string{"1 applied fix(es) could not be verified", "SSH-7408-ROOTLOGIN", "running sshd -T: exit status 255"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n---\n%s", want, out)
		}
	}
	if strings.Contains(out, "drifted") || strings.ContainsRune(out, 0x1b) {
		t.Errorf("unverified must not read as drift or carry control characters: %q", out)
	}
}

// TestCheckCmdRunEReportsMissingLynisAndFails: a missing lynis no longer
// hides the rest of the report, but the run still fails.
func TestCheckCmdRunEReportsMissingLynisAndFails(t *testing.T) {
	if _, err := exec.LookPath("lynis"); err == nil {
		t.Skip("lynis is installed on this host; skipping the missing-binary path")
	}

	t.Setenv(config.EnvVar, filepath.Join(t.TempDir(), "unused-config.yaml"))
	withStubbedChecks(t)

	buf := &bytes.Buffer{}
	checkCmd.SetOut(buf)
	checkCmd.SetContext(context.Background())
	defer checkCmd.SetOut(nil)

	err := checkCmd.RunE(checkCmd, nil)
	if err == nil {
		t.Fatal("expected an error when the lynis binary is missing")
	}
	if !strings.Contains(err.Error(), "lynis") {
		t.Errorf("err = %v, want it to name lynis", err)
	}
	out := buf.String()
	// The hint is "install lynis ..." or, when not root, "sudo themis check".
	for _, want := range []string{"1 audit source(s) failed", "Lynis", "run ", "audit reported"} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q\n---\n%s", want, out)
		}
	}
}
