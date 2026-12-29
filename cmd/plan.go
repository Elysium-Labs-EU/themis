package cmd

import (
	"fmt"
	"io"
	"sort"

	"github.com/Elysium-Labs-EU/themis/internal/checkreport"
	"github.com/Elysium-Labs-EU/themis/internal/fix"
	"github.com/Elysium-Labs-EU/themis/internal/ui"
	"github.com/spf13/cobra"
)

// PlannedFix is one registry Fix and whether it is currently satisfied.
type PlannedFix struct {
	TestID      string
	Description string
	// WarnMessage mirrors cmd/apply.go's own Fix.Warn check, so plan reports
	// the same "skipped, no mutation" outcome apply will actually produce
	// for an unsatisfied fix apply would warn on instead of applying.
	WarnMessage string
	// Unverified is why Check could not establish the state, empty when it
	// did. Apply leaves such a fix alone.
	Unverified string
	// Skipped is what the fix leaves alone, each with the reason.
	Skipped   []string
	Satisfied bool
	Warned    bool
}

// resolveFixes checks every registered Fix and returns the result in a
// stable, sorted order. For an unsatisfied fix with a Warn func, Warn is
// also evaluated here so the result matches what cmd/apply.go's runApply
// will actually do, rather than just what Check reports. A Check that fails
// marks that one fix as unverified and does not stop the others.
func resolveFixes() ([]PlannedFix, error) {
	ids := make([]string, 0, len(fix.Registry))
	for id := range fix.Registry {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	planned := make([]PlannedFix, 0, len(ids))
	for _, id := range ids {
		f := fix.Registry[id]
		satisfied, err := f.Check()
		if err != nil {
			planned = append(planned, PlannedFix{TestID: id, Description: f.Description, Unverified: err.Error()})
			continue
		}
		p := PlannedFix{TestID: id, Description: f.Description, Satisfied: satisfied}
		if f.Skipped != nil {
			p.Skipped = f.Skipped()
		}
		if !satisfied && f.Warn != nil {
			msg, detected, warnErr := f.Warn()
			if warnErr != nil {
				return nil, fmt.Errorf("checking %s for warnings: %w", id, warnErr)
			}
			if detected {
				p.Warned = true
				p.WarnMessage = msg
			}
		}
		planned = append(planned, p)
	}
	return planned, nil
}

// resolveCheckFixes runs resolveFixes and resolves each result against
// the Lynis test ID it addresses, for merging with lynis.Audit output.
func resolveCheckFixes() ([]checkreport.Fix, error) {
	planned, err := resolveFixes()
	if err != nil {
		return nil, err
	}
	fixes := make([]checkreport.Fix, 0, len(planned))
	for _, p := range planned {
		fixes = append(fixes, checkreport.Fix{
			TestID:      p.TestID,
			LynisID:     fix.Registry[p.TestID].LynisTestID(),
			Description: p.Description,
			// A fix that skips something is not done, whatever Check says.
			Satisfied:  p.Satisfied && len(p.Skipped) == 0,
			Skipped:    p.Skipped,
			Unverified: p.Unverified,
			ApplyFlag:  fix.Registry[p.TestID].OptIn,
		})
	}
	return fixes, nil
}

// printFixUnverified shows a fix whose state could not be established, and why.
func printFixUnverified(out io.Writer, testID, reason string) {
	_, _ = fmt.Fprintf(out, "  %s %s — could not be checked: %s\n",
		ui.FixLabel("[unverified]", ui.StatusWarned), testID, sanitizeForTerminal(reason))
}

var planCmd = &cobra.Command{
	Use:   "plan",
	Short: "Show which registered fixes would be applied",
	RunE: func(cmd *cobra.Command, _ []string) error {
		planned, err := resolveFixes()
		if err != nil {
			return err
		}
		toApply, warned, satisfied, optIn, waiting, unverified := 0, 0, 0, 0, 0, 0
		for _, p := range planned {
			printSkipped(cmd.OutOrStdout(), p.TestID, p.Skipped)
			flag := fix.Registry[p.TestID].OptIn
			switch {
			case p.Unverified != "":
				unverified++
				printFixUnverified(cmd.OutOrStdout(), p.TestID, p.Unverified)
			case p.Satisfied && len(p.Skipped) > 0:
				waiting++
			case p.Satisfied:
				satisfied++
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — %s\n", ui.FixLabel("[ok]", ui.StatusSatisfied), p.TestID, p.Description)
			case p.Warned:
				warned++
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — %s\n", ui.FixLabel("[warn]", ui.StatusWarned), p.TestID, p.WarnMessage)
			default:
				label := "[+apply]"
				if flag != "" {
					label = "[opt-in]"
					optIn++
				} else {
					toApply++
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %s %s — %s\n", ui.FixLabel(label, ui.StatusPending), p.TestID, p.Description)
				if notice := fix.Registry[p.TestID].Notice; notice != "" {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "           %s\n", ui.TextMuted.Render(notice))
				}
			}
		}
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "\n%d fix(es) would be applied, %d already satisfied, %d would be skipped with a warning.\n",
			toApply, satisfied, warned)
		if waiting > 0 {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d fix(es) are waiting on the sites marked [skip].\n", waiting)
		}
		if unverified > 0 {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d fix(es) could not be checked and would not be applied.\n", unverified)
		}
		if optIn > 0 {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%d fix(es) are applied only when asked for.\n", optIn)
		}
		return nil
	},
}
