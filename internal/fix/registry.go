// Package fix implements checkable, revertible hardening actions. Each
// Fix maps to a Lynis test ID (or a themis-native ID for checks with no
// Lynis equivalent) and knows how to detect, apply, and revert itself.
package fix

// Recorder saves a fix's revert data. Each call during one Apply replaces the
// one before. A fix that gets an error must not change the host.
type Recorder func(revertData []byte) error

// Fix describes one hardening action: how to detect current state, apply
// the fix, and revert it using the data Apply returned.
type Fix struct {
	// Check errors when it cannot establish the state. Callers then report
	// the fix as unverified: not satisfied, and not to be applied.
	Check func() (satisfied bool, err error)
	// Apply calls record before every change it makes to the host, with the
	// revert data that undoes it. It returns the final revert data, which
	// comes with the error when a change stayed on the host. An error without
	// revert data means there is nothing to undo.
	Apply  func(record Recorder) (revertData []byte, err error)
	Revert func(revertData []byte) error
	// Warn, if set, is checked by `apply` before Apply runs. It reports a
	// situation this fix can't safely reason about on its own (e.g. another
	// tool already managing the same surface) so the fix is skipped and the
	// message shown instead of applied outright. A caller can still force
	// the apply through once they've reviewed it.
	Warn func() (message string, detected bool, err error)
	// Notice, if set, is what the operator must know about a fix that Revert
	// cannot fully undo. `plan` shows it, and `apply` prints it before Apply.
	Notice string
	// OptIn, if set, is the `apply` flag without which the fix is never
	// applied.
	OptIn string
	// Skipped, if set, names what the fix leaves alone and why. `plan` and
	// `apply` show it, so that "satisfied" does not hide it.
	Skipped func() []string
	// RevertWarn, if set, is checked by `rollback` before Revert runs. It
	// reports whether the file Revert is about to overwrite has changed
	// since Apply wrote it — e.g. an admin added a legitimate line in the
	// window between apply and rollback — so Revert is skipped and the
	// message shown instead of silently discarding that drift. A caller
	// can still force the revert through once they've reviewed it.
	RevertWarn func(revertData []byte) (message string, detected bool, err error)
	// SetTrust, if set, means this fix can affect trusted networks/IPs
	// (e.g. fail2ban's ignoreip allowlist) — `apply` resolves a CIDR to
	// exempt (interactively, or from --yes/--trust) and calls SetTrust with
	// it (or "" for no exemption) before Apply runs.
	SetTrust func(cidr string)
	// Merge combines the revert data already recorded for this fix with that
	// of a later Apply, keeping the original state from before the first one.
	// Without it the later data replaces the earlier and rollback restores
	// what themis itself had set up, so every registered Fix sets it.
	Merge  func(recorded, latest []byte) ([]byte, error)
	TestID string
	// LynisID is the raw Lynis test ID this fix addresses, when it
	// differs from TestID (e.g. one Lynis finding split across several
	// fixes). Empty means LynisID == TestID.
	LynisID     string
	Description string
}

// LynisTestID returns the raw Lynis test ID this fix addresses.
func (f Fix) LynisTestID() string { //nolint:gocritic // value receiver kept so map-index call sites (e.g. Registry[id].LynisTestID()) stay addressable
	if f.LynisID != "" {
		return f.LynisID
	}
	return f.TestID
}

// Registry maps test IDs to their Fix. Built once as plain data; callers
// (cmd/plan.go, cmd/apply.go) are the only code that invokes the funcs.
var Registry = map[string]Fix{
	"SSH-7408-ROOTLOGIN":  sshPermitRootLoginFix(),
	"SSH-7408-PASSWDAUTH": sshPasswordAuthFix(),
	"FIRE-4590":           firewallDefaultDenyFix(),
	"PKGS-7392":           autoUpdatesFix(),
	"KRNL-6000":           sysctlHardeningFix(),
	Fail2banTestID:        fail2banFix(),
	NginxTLSTestID:        nginxTLSFix(),
	NginxHeadersTestID:    nginxHeadersFix(),
	NginxHSTSTestID:       nginxHSTSFix(),
	NginxRedirectTestID:   nginxRedirectFix(),
}
