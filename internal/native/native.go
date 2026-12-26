// Package native implements themis-native audit checks: things Lynis
// handles poorly or doesn't check at all, with no external tool
// dependency. It plugs into audit.Run as one more audit.Source alongside
// Lynis.
package native

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/binpath"
	"github.com/Elysium-Labs-EU/themis/internal/fix"
)

// Source runs themis's own native checks as a pluggable audit.Source.
type Source struct{}

// NewSource returns a themis-native audit.Source.
func NewSource() Source { return Source{} }

// init registers themis-native in the audit source registry so the
// command layer builds it by name via audit.Enabled. order 20 keeps it
// after lynis, matching the historical order. cfg.NativeEnabled gates
// whether it runs at all — an operator config file's
// sources.native.enabled: false leaves it out of the enabled set
// entirely.
func init() {
	audit.Register("themis", 20, func(cfg audit.SourceConfig) (audit.Source, error) {
		if !cfg.NativeEnabled {
			return nil, audit.ErrSourceNotEnabled
		}
		return NewSource(), nil
	})
}

// Name identifies this source as "themis".
func (Source) Name() string { return "themis" }

// commandRunner runs an external command and returns its combined
// stdout+stderr. Its shape matches runCmdOutput below, which is the
// production implementation Run wires by default; fail2banFinding,
// unattendedUpgradesFinding, and packageInstalled all take one as a
// parameter instead of shelling out directly, so run and its callers are
// testable with a fake runner instead of a live host.
type commandRunner func(ctx context.Context, name string, args ...string) (string, error)

// fileReader reads a host config file, reporting existed=false rather
// than an error when it is absent. fix.ReadFileOrEmpty is the production
// implementation; checks take one so their tests don't depend on how the
// machine running them happens to be configured.
type fileReader func(path string) (content []byte, existed bool, err error)

// Run executes every native check and returns their findings.
func (Source) Run(ctx context.Context) ([]audit.Finding, error) {
	return run(ctx, runCmdOutput, fetchHTTPS, fix.ReadFileOrEmpty)
}

// run is the injectable core behind Source.Run.
func run(ctx context.Context, runner commandRunner, fetch httpFetcher, readFile fileReader) ([]audit.Finding, error) {
	var findings []audit.Finding

	f2b, err := fail2banFinding(ctx, runner, readFile)
	if err != nil {
		return nil, err
	}
	if f2b != nil {
		findings = append(findings, *f2b)
	}

	uu, err := unattendedUpgradesFinding(ctx, runner, readFile)
	if err != nil {
		return nil, err
	}
	if uu != nil {
		findings = append(findings, *uu)
	}

	if origins := unattendedOriginsFinding(ctx, runner); origins != nil {
		findings = append(findings, *origins)
	}

	if nr := needrestartFinding(ctx, runner); nr != nil {
		findings = append(findings, *nr)
	}

	findings = append(findings, nginxFindings(ctx, runner, fetch)...)

	return findings, nil
}

// runCmd runs name with args via runner, discarding output and reporting
// only whether it succeeded.
func runCmd(ctx context.Context, runner commandRunner, name string, args ...string) error {
	_, err := runner(ctx, name, args...)
	return err
}

// runCmdOutput is commandRunner's production implementation: it shells
// out for real and returns stdout+stderr on success too. Takes ctx
// (unlike internal/fix's runCmd) so a themis check honors audit.Run's
// cancellation instead of running unbounded. name is resolved against
// binpath's trusted dirs rather than $PATH — themis check can run as
// root, and a bare name search would let anything planted earlier in an
// inherited $PATH execute in its place. The child's own $PATH is pinned
// the same way, in case it shells out further internally.
func runCmdOutput(ctx context.Context, name string, args ...string) (string, error) {
	bin, err := binpath.Resolve(name)
	if err != nil {
		return "", fmt.Errorf("resolving %s: %w", name, err)
	}
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // bin resolved from a fixed trusted-dir allowlist, not $PATH or user input
	cmd.Env = binpath.Environ(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("running %s %s: %w", name, strings.Join(args, " "), err)
	}
	return string(out), nil
}

// packageInstalled reports whether name is actually installed — not just
// known to dpkg. Not reused from internal/fix, whose equivalent doesn't
// take a context — this one honors audit.Run's cancellation via the
// injected runner. `dpkg -s` exits 0 even for a package left in the
// "deinstall ok config-files" state (removed with `apt-get remove`, not
// `purge`: binaries gone, conffiles survive), so this checks dpkg's
// Status field directly and requires "install ok installed".
func packageInstalled(ctx context.Context, runner commandRunner, name string) bool {
	out, err := runner(ctx, "dpkg-query", "-W", "-f=${Status}", name)
	if err != nil {
		return false
	}
	return dpkgStatusInstalled(out)
}

// dpkgStatusInstalled reports whether a dpkg-query ${Status} value
// indicates a package with its files actually present. Pure — no I/O.
func dpkgStatusInstalled(status string) bool {
	return strings.TrimSpace(status) == "install ok installed"
}
