package cmd

import (
	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/checkreport"
	"github.com/spf13/cobra"
)

type apiFix struct {
	TestID      string `json:"test_id"`
	Description string `json:"description"`
	// ApplyFlag is the `apply` flag the fix needs, if any.
	ApplyFlag string `json:"apply_flag,omitempty"`
	// UnverifiedReason is why the fix could not be checked, if it could not.
	UnverifiedReason string   `json:"unverified_reason,omitempty"`
	Skipped          []string `json:"skipped,omitempty"`
	Satisfied        bool     `json:"satisfied"`
}

func newAPIFix(f *checkreport.Fix) apiFix {
	return apiFix{
		TestID:           f.TestID,
		Description:      f.Description,
		Satisfied:        f.Satisfied,
		Skipped:          f.Skipped,
		ApplyFlag:        f.ApplyFlag,
		UnverifiedReason: f.Unverified,
	}
}

type apiFinding struct {
	TestID      string   `json:"test_id"`
	Kind        string   `json:"kind"`
	Description string   `json:"description"`
	Solution    string   `json:"solution"`
	Sources     []string `json:"sources"`
	Fixes       []apiFix `json:"fixes"`
	Actionable  bool     `json:"actionable"`
	Malformed   bool     `json:"malformed"`
}

type apiDrift struct {
	TestID      string `json:"test_id"`
	Description string `json:"description"`
	Details     string `json:"details"`
}

type apiSourceFailure struct {
	Source string `json:"source"`
	Error  string `json:"error"`
}

type apiCheckResult struct {
	Findings       []apiFinding `json:"findings"`
	UnmatchedFixes []apiFix     `json:"unmatched_fixes"`
	Drift          []apiDrift   `json:"drift"`
	// Unverified has the shape of Drift: applied fixes that could not be
	// checked, with the reason in details.
	Unverified     []apiDrift         `json:"unverified"`
	SourceFailures []apiSourceFailure `json:"source_failures"`
}

var apiCheckCmd = &cobra.Command{
	Use:   "check",
	Short: "Run an audit and return findings merged with themis fixes as JSON",
	Long: `Run every audit source (Lynis, themis-native checks) and return each
finding merged with any themis fix that tracks it, plus themis fixes that
have no matching finding. Unlike ` + "`themis check`" + `, nothing is filtered — the
"actionable" field marks findings that are noise (no themis fix, no
solution hint, not a warning) versus ones worth acting on. "sources" is
what tells a caller who asserted a given finding (Lynis vs a
themis-native check vs OpenSCAP) without guessing from the test_id format.

Output schema (stdout, JSON):
  {
    "findings": [
      {
        "test_id":     string  -- source test ID (Lynis, or THEMIS-* for native checks)
        "kind":        string  -- "suggestion" or "warning"
        "description": string
        "solution":    string  -- the source's own remediation hint, "-" if none
        "sources":     []string -- audit source(s) that reported this finding, e.g. ["lynis"]
        "actionable":  bool    -- false if no themis fix, no solution, and not a warning
        "malformed":   bool    -- true if the source finding's own fields failed validation (never actionable)
        "fixes": [
          { "test_id": string, "description": string, "satisfied": bool }
        ]
      }
    ],
    "unmatched_fixes": [
      { "test_id": string, "description": string, "satisfied": bool }
      -- themis fixes whose tracked test ID was not reported by any audit
         source this run; not native-specific — a Lynis-tracked fix lands
         here just as readily when Lynis's own scan found nothing wrong
      -- in both fix lists, "unverified_reason" (string) is present when the
         state of the fix could not be checked; "satisfied" is then false and
         apply leaves the fix alone
    ],
    "drift": [
      { "test_id": string, "description": string, "details": string }
      -- fixes a prior ` + "`themis apply`" + ` confirmed satisfied that osquery now
         reports as no longer holding; kept separate from "findings" since
         it's a regression, not a fresh suggestion
    ],
    "unverified": [
      { "test_id": string, "description": string, "details": string }
      -- applied fixes that could not be checked for drift; "details" says why
    ],
    "source_failures": [
      { "source": string, "error": string }
      -- audit sources that failed; the other sources still ran, so the
         report is incomplete and the exit code is 1
    ]
  }

Error schema (stderr, JSON):
  { "error": "string" }

Exit codes:
  0  success
  1  error; stdout still has the report when only audit sources failed`,
	Example: `  themis api check
  themis api check | jq '.findings[] | select(.actionable)'
  themis api check | jq '[.findings[].fixes[] | select(.satisfied == false)]'`,
	Args:          cobra.NoArgs,
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		opCfg, err := loadOperatorConfig()
		if err != nil {
			return writeJSONErr(cmd, err)
		}
		srcs, err := audit.Enabled(checkSourceConfig(opCfg.Sources, readCheckFlags(cmd)))
		if err != nil {
			return writeJSONErr(cmd, err)
		}
		findings, failures := audit.Run(cmd.Context(), srcs)
		fixes, err := resolveCheckFixes()
		if err != nil {
			return writeJSONErr(cmd, err)
		}
		report := checkreport.Build(findings, fixes)

		result := apiCheckResult{
			Findings:       make([]apiFinding, 0, len(report.Findings)),
			UnmatchedFixes: make([]apiFix, 0, len(report.Unmatched)),
			Drift:          make([]apiDrift, 0, len(report.Drift)),
			Unverified:     make([]apiDrift, 0, len(report.Unverified)),
			SourceFailures: make([]apiSourceFailure, 0, len(failures)),
		}
		for _, f := range report.Findings {
			fs := make([]apiFix, 0, len(f.Fixes))
			for _, fx := range f.Fixes {
				fs = append(fs, newAPIFix(&fx))
			}
			result.Findings = append(result.Findings, apiFinding{
				TestID:      f.TestID,
				Kind:        f.Kind,
				Description: f.Description,
				Solution:    f.Solution,
				Sources:     f.Sources,
				Actionable:  f.Actionable,
				Malformed:   f.Malformed,
				Fixes:       fs,
			})
		}
		for _, f := range report.Unmatched {
			result.UnmatchedFixes = append(result.UnmatchedFixes, newAPIFix(&f))
		}
		for _, d := range report.Drift {
			result.Drift = append(result.Drift, apiDrift{TestID: d.TestID, Description: d.Description, Details: d.Details})
		}
		for _, u := range report.Unverified {
			result.Unverified = append(result.Unverified, apiDrift{TestID: u.TestID, Description: u.Description, Details: u.Details})
		}
		for _, f := range failures {
			result.SourceFailures = append(result.SourceFailures, apiSourceFailure{Source: f.Source, Error: f.Err.Error()})
		}

		if err := writeJSON(cmd, result); err != nil {
			return err
		}
		if err := audit.IncompleteError(failures); err != nil {
			return writeJSONErr(cmd, err)
		}
		return nil
	},
}
