package native

import (
	"context"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
)

// needrestartTestID reports a host that applies updates automatically but
// has no way to tell which running services still use the old code.
const needrestartTestID = "THEMIS-NEEDRESTART"

// needrestartFinding reports THEMIS-NEEDRESTART when unattended-upgrades is
// installed and needrestart is not. Lynis DEB-0831 mentions needrestart too,
// but only inside its description text with no solution hint, so it lands in
// the hidden "can't act on" group. This check is configuration only: it does
// not run needrestart or report which services are stale right now.
func needrestartFinding(ctx context.Context, runner commandRunner) *audit.Finding {
	return needrestartDecision(
		packageInstalled(ctx, runner, "unattended-upgrades"),
		packageInstalled(ctx, runner, "needrestart"),
	)
}

// needrestartDecision returns a finding only when automatic updates are in
// use and needrestart is missing. Without unattended-upgrades the advice
// would be noise, and unattendedUpgradesFinding already covers that gap.
// Pure — no I/O.
func needrestartDecision(autoUpdates, needrestartInstalled bool) *audit.Finding {
	if !autoUpdates || needrestartInstalled {
		return nil
	}
	return &audit.Finding{
		TestID:      needrestartTestID,
		Description: "needrestart is not installed, so services keep running old library versions after unattended upgrades",
		Details:     "-",
		Solution:    "apt-get install needrestart",
		Kind:        "suggestion",
		Source:      "themis",
	}
}
