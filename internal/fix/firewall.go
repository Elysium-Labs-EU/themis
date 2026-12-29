package fix

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/Elysium-Labs-EU/themis/internal/binpath"
	"github.com/Elysium-Labs-EU/themis/internal/sshd"
)

type firewallState struct {
	PrevDefaultIncoming string   `json:"prev_default_incoming"`
	AllowedPorts        []string `json:"allowed_ports"`
	WasActive           bool     `json:"was_active"`
	WasInstalled        bool     `json:"was_installed"`
}

// mergeFirewallState keeps the first recorded original and adds the ports a
// later Apply allowed, so Revert removes those too. Pure — no I/O.
func mergeFirewallState(recorded, latest firewallState) firewallState {
	for _, port := range latest.AllowedPorts {
		if !slices.Contains(recorded.AllowedPorts, port) {
			recorded.AllowedPorts = append(recorded.AllowedPorts, port)
		}
	}
	return recorded
}

func firewallDefaultDenyFix() Fix {
	return firewallDefaultDenyFixWith(sshdListenPorts, runCmd, runCmdOutput, packageInstalled)
}

// firewallDefaultDenyFixWith builds the FIRE-4590 fix with effect seams
// parameterized, so Check/Apply/Revert are unit-testable with fake ufw
// runners instead of touching the real firewall.
func firewallDefaultDenyFixWith(sshPorts portsReader, run cmdRunner, outRun outputRunner, pkgInstalled pkgChecker) Fix {
	return Fix{
		TestID:      "FIRE-4590",
		Description: "enable ufw with a default-deny incoming policy while preserving SSH access",
		Check:       func() (bool, error) { return firewallCheck(sshPorts, outRun) },
		Apply: func(record Recorder) ([]byte, error) {
			ports, err := sshPorts()
			if err != nil {
				return nil, err
			}
			return firewallApply(ports, run, outRun, pkgInstalled, record)
		},
		Merge: func(recorded, latest []byte) ([]byte, error) {
			return mergeState(recorded, latest, mergeFirewallState)
		},
		Revert: func(data []byte) error { return firewallRevert(data, run) },
	}
}

// firewallCheck reports whether ufw is active with a default-deny incoming
// policy AND an allow rule for every port sshd is configured to listen on,
// reading `ufw status verbose` via the injected runner and the ports from
// sshPorts. Requiring the SSH allow rule (not just default-deny) matters
// because a box that is already active+deny-incoming with no SSH rule is
// exactly the locked-out state issue #18 describes — Check must not report
// that as "satisfied".
func firewallCheck(sshPorts portsReader, outRun outputRunner) (bool, error) {
	ports, err := sshPorts() // first: without the ports, Apply must not run
	if err != nil {
		return false, err
	}
	out, err := outRun("ufw", "status", "verbose")
	if err != nil {
		return false, nil //nolint:nilerr // ufw not installed/runnable means the check is simply unsatisfied
	}
	if !strings.Contains(out, "Status: active") || parseDefaultIncoming(out) != "deny" {
		return false, nil
	}
	for _, port := range ports {
		if !ufwAllowsPort(out, port) {
			return false, nil
		}
	}
	return true, nil
}

// firewallApply installs ufw if needed, captures prior state, allows the
// port(s) sshd is actually configured to listen on, sets the default-deny
// incoming policy, enables ufw, and returns the JSON revert state.
//
// The allow rule(s) must be added before the default-deny policy takes
// effect: without them, enabling ufw with default-deny-incoming and no
// exception immediately cuts off any operator connected over SSH, with no
// way back in short of console/IPMI access (issue #18). Only ports that
// weren't already allowed are recorded in AllowedPorts, so Revert removes
// exactly what this Apply added rather than a rule that predates themis.
func firewallApply(sshPorts []string, run cmdRunner, outRun outputRunner, pkgInstalled pkgChecker, record Recorder) ([]byte, error) {
	wasInstalled := pkgInstalled("ufw")
	state := firewallState{WasInstalled: wasInstalled}
	if !wasInstalled {
		if err := record(firewallRevertData(state)); err != nil {
			return nil, err
		}
		if err := run("apt-get", "install", "-y", "ufw"); err != nil {
			return firewallRevertData(state), err
		}
	}
	out, _ := outRun("ufw", "status", "verbose")
	state.WasActive = strings.Contains(out, "Status: active")
	state.PrevDefaultIncoming = parseDefaultIncoming(out)

	var missing []string
	for _, port := range sshPorts {
		if !ufwAllowsPort(out, port) {
			missing = append(missing, port) // one already allowed is not ours to revert
		}
	}
	planned := state
	planned.AllowedPorts = missing
	if err := record(firewallRevertData(planned)); err != nil {
		if wasInstalled {
			return nil, err
		}
		return firewallRevertData(state), err
	}
	for _, port := range missing {
		if err := run("ufw", "allow", port+"/tcp"); err != nil {
			return firewallRevertData(state), err
		}
		state.AllowedPorts = append(state.AllowedPorts, port)
	}

	if err := run("ufw", "default", "deny", "incoming"); err != nil {
		return firewallRevertData(state), err
	}
	if err := run("ufw", "--force", "enable"); err != nil {
		return firewallRevertData(state), err
	}
	data, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("marshaling firewall revert state: %w", err)
	}
	return data, nil
}

// firewallRevertData marshals state for a failure branch that follows a
// real write (an ufw install and/or allow rules already on the host), so
// `apply` can still save it for a later rollback. A marshal
// failure here (practically unreachable for this plain-data struct) only
// costs the partial revert data, not correctness — the caller's original
// error is what must still surface.
func firewallRevertData(state firewallState) []byte {
	data, err := json.Marshal(state)
	if err != nil {
		return nil
	}
	return data
}

// firewallRevert removes ufw if we installed it (which also drops any rule
// it holds, including the SSH allow rule Apply added), otherwise deletes the
// SSH allow rule(s) Apply added, restores the prior default-incoming policy,
// and disables ufw if it wasn't active before.
func firewallRevert(data []byte, run cmdRunner) error {
	var state firewallState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("unmarshaling firewall revert state: %w", err)
	}
	if !state.WasInstalled {
		return run("apt-get", "remove", "-y", "ufw")
	}
	for _, port := range state.AllowedPorts {
		if err := run("ufw", "delete", "allow", port+"/tcp"); err != nil {
			return err
		}
	}
	if state.PrevDefaultIncoming != "" {
		if err := run("ufw", "default", state.PrevDefaultIncoming, "incoming"); err != nil {
			return err
		}
	}
	if !state.WasActive {
		return run("ufw", "--force", "disable")
	}
	return nil
}

// portsReader returns the port(s) ufw must allow before a default-deny
// incoming policy is enabled. Tests inject a fake.
type portsReader func() ([]string, error)

func sshdListenPorts() ([]string, error) { return sshListenPortsFrom(sshdConfigPath, readSSHD) }

// sshListenPortsFrom returns the port(s) sshd is configured to listen on. A
// host with neither sshd nor a config at configPath gets sshd's default, 22:
// the rule does no harm there, and keeps the host reachable when sshd is
// installed later. Any other failure is an error, because a wrong guess locks
// the operator out. A config without sshd may belong to one that is installed
// outside the trusted dirs.
func sshListenPortsFrom(configPath string, effective sshdReader) ([]string, error) {
	config, err := effective()
	if errors.Is(err, binpath.ErrNotFound) {
		if _, statErr := os.Stat(configPath); errors.Is(statErr, os.ErrNotExist) {
			return []string{"22"}, nil
		}
	}
	if err != nil {
		return nil, err
	}
	ports, err := sshd.ListenPorts(config)
	if err != nil {
		return nil, fmt.Errorf("finding the ports sshd listens on: %w", err)
	}
	return ports, nil
}

// ufwAllowsPort reports whether `ufw status verbose` output already shows an
// ALLOW rule for port (as "<port>/tcp"). Port 22 also matches ufw's built-in
// "OpenSSH" app profile, since operators commonly `ufw allow OpenSSH` rather
// than the raw port number. Pure — no I/O.
func ufwAllowsPort(statusOutput, port string) bool {
	for line := range strings.SplitSeq(statusOutput, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.Contains(line, "ALLOW") {
			continue
		}
		if fields[0] == port+"/tcp" {
			return true
		}
		if port == "22" && fields[0] == "OpenSSH" {
			return true
		}
	}
	return false
}

// parseDefaultIncoming extracts the incoming default policy ("deny",
// "allow", "reject", or "" if not found) from `ufw status verbose`
// output. Pure — no I/O.
func parseDefaultIncoming(statusOutput string) string {
	for line := range strings.SplitSeq(statusOutput, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "Default:") {
			continue
		}
		for _, policy := range []string{"deny", "allow", "reject"} {
			if strings.Contains(trimmed, policy+" (incoming)") {
				return policy
			}
		}
	}
	return ""
}
