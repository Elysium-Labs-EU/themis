package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/Elysium-Labs-EU/themis/internal/fix"
	"github.com/Elysium-Labs-EU/themis/internal/state"
	"github.com/Elysium-Labs-EU/themis/internal/ui"
	"github.com/spf13/cobra"
)

var (
	applyForce bool
	applyYes   bool
	applyTrust string
)

// applyOutcome is what happened when runApply tried to bring one planned
// fix to satisfied.
type applyOutcome int

const (
	outcomeSkipped applyOutcome = iota
	outcomeHeld                 // left alone: not asked for, or waiting on something
	outcomeApplied
	outcomeFailed
)

// runApply applies every unsatisfied planned fix and persists rollback
// state to statePath. kill -9 can't be trapped by a signal handler, so each
// fix's revert data is saved before the fix changes the host, not after.
//
// A single fix failing (e.g. a Debian-specific fix shelling out to a
// binary that doesn't exist on this platform) does not abort the run:
// each fix is independent, so the loop always continues to the rest and
// reports every failure in a summary at the end (issue #9 — Alpine has no
// apt-get, but that must not block platform-neutral fixes like KRNL-6000
// from being attempted). A state.Save I/O failure is different: it means
// rollback data can no longer be trusted to persist for anything applied
// after it, so that still aborts the run immediately.
func runApply(cmd *cobra.Command, statePath string) error {
	planned, err := resolveFixes()
	if err != nil {
		return err
	}

	existing, err := state.LoadOrEmpty(statePath)
	if err != nil {
		return fmt.Errorf("loading existing rollback state: %w", err)
	}
	snap := state.Snapshot{AppliedAt: time.Now().UTC(), Entries: existing.Entries}
	applied, held := 0, 0
	var failed []string
	for _, p := range planned {
		outcome, applyErr := applyPlannedFix(cmd, statePath, &p, &snap)
		if applyErr != nil {
			return applyErr
		}
		switch outcome {
		case outcomeApplied:
			applied++
		case outcomeFailed:
			failed = append(failed, p.TestID)
		case outcomeHeld:
			held++
		case outcomeSkipped:
		}
	}

	return reportApplyOutcome(cmd, statePath, applied, held, failed)
}

// applyPlannedFix brings a single planned fix to satisfied — failing it when
// its state could not be checked, skipping it
// (already satisfied, or a Warn the operator hasn't --force'd past),
// resolving a trust exemption if the fix needs one, and applying — printing
// progress the same way for every case. Only a state.Save I/O failure
// returns a non-nil error; every other outcome (including an Apply failure)
// is reported via the returned applyOutcome instead, since one fix failing
// must not abort the rest of the run.
func applyPlannedFix(cmd *cobra.Command, statePath string, p *PlannedFix, snap *state.Snapshot) (applyOutcome, error) {
	if p.Unverified != "" {
		printFixUnverified(cmd.OutOrStdout(), p.TestID, p.Unverified)
		return outcomeFailed, nil
	}
	printSkipped(cmd.OutOrStdout(), p.TestID, p.Skipped)
	if p.Satisfied {
		if len(p.Skipped) > 0 {
			return outcomeHeld, nil
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — already satisfied\n", ui.FixLabel("[ok]", ui.StatusSatisfied), ui.TextBold.Render(p.TestID))
		return outcomeSkipped, nil
	}
	f := fix.Registry[p.TestID]

	if outcome, stop := checkApplyWarn(cmd, f.Warn, p.TestID); stop {
		return outcome, nil
	}

	if !optedIn(cmd, f.OptIn) {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — not applied; run apply --%s to apply it\n", ui.FixLabel("[opt-in]", ui.StatusPending), ui.TextBold.Render(p.TestID), f.OptIn)
		return outcomeHeld, nil
	}
	if len(p.Skipped) > 0 && f.OptIn != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — run apply --%s again once the skipped sites are resolved\n", ui.FixLabel("[note]", ui.StatusWarned), ui.TextBold.Render(p.TestID), f.OptIn)
	}

	if f.SetTrust != nil {
		cidr, trustErr := resolveTrustedCIDR(cmd.InOrStdin(), cmd.OutOrStdout(), p.TestID, applyYes, applyTrust)
		if trustErr != nil {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — resolving trusted network: %s\n", ui.FixLabel("[failed]", ui.StatusFailed), ui.TextBold.Render(p.TestID), trustErr)
			return outcomeFailed, nil
		}
		f.SetTrust(cidr)
	}

	if f.Notice != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — %s\n", ui.FixLabel("[note]", ui.StatusWarned), ui.TextBold.Render(p.TestID), f.Notice)
	}

	return applyAndSave(cmd, statePath, f.Apply, p, snap)
}

// optedIn reports whether a fix that needs flag may be applied. A fix without
// one always may.
func optedIn(cmd *cobra.Command, flag string) bool {
	if flag == "" {
		return true
	}
	on, err := cmd.Flags().GetBool(flag)
	return err == nil && on
}

// printSkipped shows what the fix leaves alone and why.
func printSkipped(out io.Writer, testID string, skipped []string) {
	for _, reason := range skipped {
		_, _ = fmt.Fprintf(out, "  %s %s — %s\n", ui.FixLabel("[skip]", ui.StatusWarned), ui.TextBold.Render(testID), sanitizeForTerminal(reason))
	}
}

// checkApplyWarn runs warn (a Fix's Warn field, if set) and reports whether
// applyPlannedFix should stop here without applying: stop is true when warn
// itself failed (outcome outcomeFailed) or detected something the operator
// hasn't --force'd past (outcome outcomeHeld). stop is false — proceed to
// apply — when there's nothing to warn about.
func checkApplyWarn(cmd *cobra.Command, warn func() (string, bool, error), testID string) (outcome applyOutcome, stop bool) {
	if warn == nil {
		return outcomeSkipped, false
	}
	msg, detected, warnErr := warn()
	if warnErr != nil {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — checking for warnings: %s\n", ui.FixLabel("[failed]", ui.StatusFailed), ui.TextBold.Render(testID), warnErr)
		return outcomeFailed, true
	}
	if detected && !applyForce {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — %s\n", ui.FixLabel("[warn]", ui.StatusWarned), ui.TextBold.Render(testID), msg)
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "           %s\n", ui.TextMuted.Render("skipped — review and rerun with --force to apply anyway"))
		return outcomeHeld, true
	}
	return outcomeSkipped, false
}

// applyAndSave calls apply (a Fix's Apply field) and persists its revert data
// to statePath. What the fix records is saved before it changes the host, so a
// killed run can still be rolled back.
func applyAndSave(cmd *cobra.Command, statePath string, apply func(fix.Recorder) ([]byte, error), p *PlannedFix, snap *state.Snapshot) (applyOutcome, error) {
	prior := snap.Entries
	var recorded bool
	var recordErr error
	record := func(revertData []byte) error {
		recordErr = saveRevertData(statePath, snap, prior, p.TestID, revertData)
		recorded = recorded || recordErr == nil
		return recordErr
	}

	revertData, applyErr := apply(record)
	switch {
	case recordErr != nil:
		return outcomeFailed, fmt.Errorf("applying %s: %w", p.TestID, errors.Join(applyErr, recordErr))
	case applyErr != nil && revertData == nil:
		// The fix left nothing to undo, so what it recorded goes again.
		if recorded {
			snap.Entries = prior
			if err := saveOrClear(statePath, *snap); err != nil {
				return outcomeFailed, fmt.Errorf("applying %s: %w (%w)", p.TestID, applyErr, err)
			}
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — %s\n", ui.FixLabel("[failed]", ui.StatusFailed), ui.TextBold.Render(p.TestID), applyErr)
		return outcomeFailed, nil
	}

	if err := saveRevertData(statePath, snap, prior, p.TestID, revertData); err != nil {
		if applyErr != nil {
			return outcomeFailed, fmt.Errorf("applying %s: %w (%w)", p.TestID, applyErr, err)
		}
		return outcomeFailed, fmt.Errorf("applying %s: succeeded but %w", p.TestID, err)
	}
	if applyErr != nil {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — %s (partial mutation recorded and revertible; rollback state saved to %s)\n", ui.FixLabel("[failed]", ui.StatusFailed), ui.TextBold.Render(p.TestID), applyErr, statePath)
		return outcomeFailed, nil
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — %s\n", ui.FixLabel("[applied]", ui.StatusChanged), ui.TextBold.Render(p.TestID), p.Description)
	return outcomeApplied, nil
}

// saveRevertData saves prior, the entries from before this fix ran, with
// testID's revert data added.
func saveRevertData(statePath string, snap *state.Snapshot, prior []state.Entry, testID string, data []byte) error {
	entries, err := withRevertData(prior, testID, data)
	if err != nil {
		return err
	}
	snap.Entries = entries
	if err := state.Save(statePath, *snap); err != nil {
		return fmt.Errorf("failed to save rollback state: %w", err)
	}
	return nil
}

// saveOrClear saves snap, or removes the state file when it has no entries.
func saveOrClear(statePath string, snap state.Snapshot) error {
	if len(snap.Entries) == 0 {
		if err := state.Clear(statePath); err != nil {
			return fmt.Errorf("clearing rollback state: %w", err)
		}
		return nil
	}
	if err := state.Save(statePath, snap); err != nil {
		return fmt.Errorf("saving rollback state: %w", err)
	}
	return nil
}

// withRevertData returns entries with testID's revert data, merged with what an
// earlier run recorded when the fix knows how. entries is not mutated.
func withRevertData(entries []state.Entry, testID string, data []byte) ([]state.Entry, error) {
	i := slices.IndexFunc(entries, func(e state.Entry) bool { return e.TestID == testID })
	if merge := fix.Registry[testID].Merge; merge != nil && i >= 0 {
		merged, err := merge(entries[i].RevertData, data)
		if err != nil {
			return nil, fmt.Errorf("merging rollback state: %w", err)
		}
		data = merged
	}
	return state.Upsert(entries, state.Entry{TestID: testID, RevertData: data}), nil
}

// reportApplyOutcome prints the run summary and turns any failures into the
// error runApply returns.
func reportApplyOutcome(cmd *cobra.Command, statePath string, applied, held int, failed []string) error {
	if len(failed) > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n%s %d fix(es) applied, %d fix(es) failed: %s\n", ui.LabelError.Render("✗"), applied, len(failed), strings.Join(failed, ", "))
		return fmt.Errorf("%d fix(es) failed to apply: %s (rollback state for anything that did succeed is already saved to %s)", len(failed), strings.Join(failed, ", "), statePath)
	}
	if applied == 0 && held > 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n%s nothing applied — %d fix(es) left alone, see above\n", ui.LabelWarning.Render("!"), held)
		return nil
	}
	if applied == 0 {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n%s all checks already satisfied — nothing to apply\n", ui.LabelSuccess.Render("✓"))
		return nil
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n%s applied %d fix(es). Rollback state saved to %s\n", ui.LabelSuccess.Render("✓"), applied, statePath)
	return nil
}

// resolveTrustedCIDR decides which CIDR (if any) a TrustNetwork-affecting
// fix (e.g. fail2ban's ignoreip allowlist) should exempt from its own
// enforcement, so applying it can't ban the operator's own connection.
// --trust wins outright (also covers unattended/cron runs); --yes applies
// with no exemption; otherwise the operator is prompted interactively.
func resolveTrustedCIDR(in io.Reader, out io.Writer, testID string, yes bool, trustFlag string) (string, error) {
	if trustFlag != "" {
		cidr, err := normalizeCIDR(trustFlag)
		if err != nil {
			return "", fmt.Errorf("--trust %q: %w", trustFlag, err)
		}
		return cidr, nil
	}
	if yes {
		return "", nil
	}

	current, hasCurrent := fix.CurrentConnectionCIDR()
	_, _ = fmt.Fprintf(out, "  %s %s can ban an address after repeated failed logins — including yours, if you mistype a password while managing this host remotely.\n",
		ui.LabelWarning.Render("?"), ui.TextBold.Render(testID))
	if hasCurrent {
		_, _ = fmt.Fprintf(out, "    Exempt a trusted network from ever being banned? [n]o (default) / [c]urrent connection (%s) / <CIDR>\n  > ", current)
	} else {
		_, _ = fmt.Fprint(out, "    Exempt a trusted network from ever being banned? [n]o (default) / <CIDR>\n  > ")
	}
	line, _ := bufio.NewReader(in).ReadString('\n')
	return resolveTrustAnswer(line, current)
}

// resolveTrustAnswer turns a raw prompt answer into the CIDR to exempt (""
// for no exemption), given the detected current-connection CIDR ("" if
// none). Pure — no I/O.
func resolveTrustAnswer(answer, currentCIDR string) (string, error) {
	answer = strings.TrimSpace(strings.ToLower(answer))
	switch answer {
	case "", "n", "no":
		return "", nil
	case "c", "current":
		if currentCIDR == "" {
			return "", errors.New("no current SSH connection detected (SSH_CONNECTION unset) — rerun with --trust <cidr> instead")
		}
		return currentCIDR, nil
	default:
		return normalizeCIDR(answer)
	}
}

// normalizeCIDR accepts either a bare IP (widened to a host-only /32 or
// /128 route) or an already-valid CIDR, and returns canonical CIDR form.
// Pure — no I/O.
func normalizeCIDR(s string) (string, error) {
	if _, _, err := net.ParseCIDR(s); err == nil {
		return s, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", fmt.Errorf("%q is not a valid IP or CIDR", s)
	}
	if ip.To4() != nil {
		return s + "/32", nil
	}
	return s + "/128", nil
}

var applyCmd = &cobra.Command{
	Use:   "apply",
	Short: "Apply all unsatisfied registered fixes and save rollback state",
	RunE: func(cmd *cobra.Command, _ []string) error {
		if err := requireRoot("apply", "apply fixes to system files and services"); err != nil {
			return err
		}
		return runApply(cmd, state.DefaultPath)
	},
}

func init() {
	applyCmd.Flags().Bool(fix.HSTSFlag, false, "also turn on HSTS in nginx (rollback cannot clear what browsers have cached)")
	applyCmd.Flags().BoolVar(&applyForce, "force", false, "apply fixes even if they report a warning")
	applyCmd.Flags().BoolVarP(&applyYes, "yes", "y", false, "skip interactive trust-network prompts, applying with no exemption (for unattended/cron runs)")
	applyCmd.Flags().StringVar(&applyTrust, "trust", "", "CIDR to exempt from fixes that can affect trusted networks/IPs (e.g. fail2ban ignoreip), non-interactive")
}
