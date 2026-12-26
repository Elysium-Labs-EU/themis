package fix

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
)

const fail2banJailLocalPath = "/etc/fail2ban/jail.local"

// banactionMultiport scopes a ban to the jail's own port (e.g. sshd's port
// 22) instead of the whole offending IP. Without this pin, a distro's
// default banaction — or an iptables-allports override elsewhere in the
// fail2ban config — can collaterally block unrelated services (e.g. a VPN)
// that happen to share the banned IP.
const banactionMultiport = "iptables-multiport"

type fail2banState struct {
	// TrustedCIDR is the CIDR (if any) SetTrust passed before Apply ran,
	// captured so RevertWarn can recompute the exact content Apply wrote —
	// ensureIgnoreIP depends on it and it isn't otherwise derivable from
	// PrevConfig alone. A state.json from before this field existed
	// unmarshals it as "", matching the no-exemption default.
	TrustedCIDR string `json:"trusted_cidr,omitempty"`
	// LaterCIDRs are the other networks later applies exempted, in order.
	// Each stays in jail.local, so RevertWarn needs all of them.
	LaterCIDRs []string `json:"later_cidrs,omitempty"`
	// Written is the content the last finished apply wrote to jail.local. State
	// from before this field existed has none, and it is recomputed.
	Written []byte `json:"written,omitempty"`
	// Writing is set while a write of jail.local is pending, and stays set if
	// apply was killed. Replaced is what the last write replaced.
	Writing       []byte `json:"writing,omitempty"`
	Replaced      []byte `json:"replaced,omitempty"`
	PrevConfig    []byte `json:"prev_config"`
	WasInstalled  bool   `json:"was_installed"`
	ConfigExisted bool   `json:"config_existed"`
	WasActive     bool   `json:"was_active"`
	WasEnabled    bool   `json:"was_enabled"`
	// Edited is set when an apply wrote over content that was not themis's.
	Edited bool `json:"edited,omitempty"`
}

// mergeFail2banState keeps the first recorded original and adds the network a
// later Apply exempted. Pure — no I/O.
func mergeFail2banState(recorded, latest fail2banState) fail2banState { //nolint:gocritic // value semantics for plain data
	if latest.Replaced != nil && !slices.Contains(fail2banOwnContents(recorded), string(latest.Replaced)) {
		recorded.Edited = true
	}
	if latest.Written != nil {
		recorded.Written = latest.Written
	}
	// Data from before a write, or from a failed one, says nothing about one.
	if latest.Written != nil || latest.Writing != nil {
		recorded.Writing, recorded.Replaced = latest.Writing, latest.Replaced
	}
	cidr := latest.TrustedCIDR
	if cidr != "" && cidr != recorded.TrustedCIDR && !slices.Contains(recorded.LaterCIDRs, cidr) {
		recorded.LaterCIDRs = append(recorded.LaterCIDRs, cidr)
	}
	return recorded
}

// fail2banFix has no Lynis equivalent — it demonstrates a themis-native
// check registered outside the Lynis-wrap path.
func fail2banFix() Fix {
	return fail2banFixWith(fail2banJailLocalPath, runCmd, packageInstalled)
}

// fail2banFixWith builds the THEMIS-FAIL2BAN fix with the jail.local path
// and effect seams parameterized, so the Check/Apply/Revert logic is
// unit-testable against a temp file with fake runners (mirrors
// sshDisableDirectiveFixAt's rationale).
func fail2banFixWith(path string, run cmdRunner, pkgInstalled pkgChecker) Fix {
	var trustedCIDR string
	return Fix{
		TestID:      Fail2banTestID,
		Description: "install and enable fail2ban with an sshd jail",
		Warn:        fail2banWarn,
		SetTrust:    func(cidr string) { trustedCIDR = cidr },
		Check:       func() (bool, error) { return fail2banCheck(path, run) },
		Apply: func(record Recorder) ([]byte, error) {
			return fail2banApply(path, run, pkgInstalled, trustedCIDR, record)
		},
		Merge: func(recorded, latest []byte) ([]byte, error) {
			return mergeState(recorded, latest, mergeFail2banState)
		},
		RevertWarn: func(data []byte) (string, bool, error) { return fail2banRevertWarn(data, path) },
		Revert:     func(data []byte) error { return fail2banRevert(data, path, run) },
	}
}

// fail2banCheck reports whether fail2ban is active with an enabled, port-
// scoped [sshd] jail in the config at path. Effects (systemctl, file read)
// are at the edges via the injected runner.
func fail2banCheck(path string, run cmdRunner) (bool, error) {
	if err := run("systemctl", "is-active", "--quiet", "fail2ban"); err != nil {
		return false, nil //nolint:nilerr // service not active means the check is simply unsatisfied
	}
	content, existed, err := ReadFileOrEmpty(path)
	if err != nil {
		return false, err
	}
	return existed && SSHDJailEnabled(string(content)) && SSHDBanactionScoped(string(content)), nil
}

// fail2banApply installs fail2ban if needed, patches the [sshd] jail into
// the config at path, exempts trustedCIDR from ever being banned (if set),
// enables the service, and returns the JSON revert state.
//
// The config is read before the install. Every failure after the install
// returns the revert state with the error.
func fail2banApply(path string, run cmdRunner, pkgInstalled pkgChecker, trustedCIDR string, record Recorder) ([]byte, error) {
	original, existed, err := ReadFileOrEmpty(path)
	if err != nil {
		return nil, err
	}
	wasInstalled := pkgInstalled("fail2ban")
	if !wasInstalled {
		intent := fail2banState{PrevConfig: original, ConfigExisted: existed}
		if recordErr := record(fail2banRevertData(intent)); recordErr != nil {
			return nil, recordErr
		}
		if installErr := run("apt-get", "install", "-y", "fail2ban"); installErr != nil {
			return nil, installErr
		}
	}
	state := fail2banState{
		WasInstalled:  wasInstalled,
		PrevConfig:    original,
		ConfigExisted: existed,
		WasActive:     run("systemctl", "is-active", "--quiet", "fail2ban") == nil,
		WasEnabled:    run("systemctl", "is-enabled", "--quiet", "fail2ban") == nil,
	}
	updated := ensureSSHDJail(string(original))
	updated = ensureIgnoreIP(updated, trustedCIDR)
	pending := state
	pending.Writing, pending.Replaced = []byte(updated), original
	if recordErr := record(fail2banRevertData(pending)); recordErr != nil {
		if wasInstalled {
			return nil, recordErr
		}
		return fail2banRevertData(state), recordErr
	}
	if writeErr := writeFile(path, []byte(updated), 0o644); writeErr != nil {
		// TrustedCIDR stays empty: it never reached the config.
		return fail2banRevertData(state), writeErr
	}
	state.TrustedCIDR = trustedCIDR
	state.Written, state.Replaced = []byte(updated), original
	data, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("marshaling fail2ban revert state: %w", err)
	}
	if enableErr := run("systemctl", "enable", "--now", "fail2ban"); enableErr != nil {
		// jail.local above already landed on disk, so this failure's revert
		// data is real and known — return it so `apply` can save
		// it and a later rollback can undo the partial mutation.
		return data, enableErr
	}
	return data, nil
}

// fail2banRevertData marshals state for a failed config write. A marshal
// failure only costs the revert data: the caller's error still surfaces.
func fail2banRevertData(state fail2banState) []byte { //nolint:gocritic // value semantics for plain data
	data, err := json.Marshal(state)
	if err != nil {
		return nil
	}
	return data
}

// fail2banOwnContents is every content jail.local can hold without an edit by
// someone else. Pure — no I/O.
func fail2banOwnContents(state fail2banState) []string { //nolint:gocritic // value semantics for plain data
	own := []string{string(state.PrevConfig)}
	if state.Written == nil && state.Writing == nil {
		expected := ensureIgnoreIP(ensureSSHDJail(string(state.PrevConfig)), state.TrustedCIDR)
		for _, cidr := range state.LaterCIDRs {
			expected = ensureIgnoreIP(expected, cidr)
		}
		return append(own, expected)
	}
	contents := [][]byte{state.Written, state.Writing}
	if state.Writing != nil {
		contents = append(contents, state.Replaced)
	}
	for _, content := range contents {
		if content != nil {
			own = append(own, string(content))
		}
	}
	return own
}

// fail2banRevertWarn reports whether the config at path holds edits that
// restoring PrevConfig would discard.
func fail2banRevertWarn(data []byte, path string) (string, bool, error) {
	var state fail2banState
	if err := json.Unmarshal(data, &state); err != nil {
		return "", false, fmt.Errorf("unmarshaling fail2ban revert state: %w", err)
	}
	own := fail2banOwnContents(state)
	if state.Edited {
		own = own[:1] // whatever was written since holds the edits
	}
	return driftWarning(path, own[len(own)-1], own...)
}

// fail2banRevert restores the config at path (or removes it if it didn't
// exist) and undoes the install/enable using the JSON revert state,
// restoring the service's prior active/enabled state rather than
// unconditionally leaving it running (issue #14: a box where fail2ban was
// installed-but-inactive before apply must end rollback inactive again, not
// permanently running).
func fail2banRevert(data []byte, path string, run cmdRunner) error {
	var state fail2banState
	if err := json.Unmarshal(data, &state); err != nil {
		return fmt.Errorf("unmarshaling fail2ban revert state: %w", err)
	}
	if state.ConfigExisted {
		if err := writeFile(path, state.PrevConfig, 0o644); err != nil {
			return err
		}
	} else if err := removeFile(path); err != nil {
		return err
	}
	if !state.WasInstalled {
		_ = run("systemctl", "disable", "--now", "fail2ban")
		return run("apt-get", "remove", "-y", "fail2ban")
	}
	switch {
	case !state.WasActive && !state.WasEnabled:
		return run("systemctl", "disable", "--now", "fail2ban")
	case !state.WasActive:
		return run("systemctl", "stop", "fail2ban")
	case !state.WasEnabled:
		if err := run("systemctl", "disable", "fail2ban"); err != nil {
			return err
		}
		return run("systemctl", "restart", "fail2ban")
	default:
		return run("systemctl", "restart", "fail2ban")
	}
}

// fail2banWarn flags hosts where pinning banaction ourselves may not be the
// right call. A WireGuard endpoint often routes many distinct users behind
// one shared tunnel IP, so a port-scoped ban can still be too coarse for
// that traffic. CrowdSec manages its own bans through the same
// iptables/nftables surface fail2ban does, so two ban managers touching
// overlapping rules can conflict in ways themis has no visibility into.
// Rather than silently rewrite banaction either way, surface what was found
// and let the operator decide.
func fail2banWarn() (string, bool, error) {
	msg, detected := fail2banWarnMessage(wireguardConfigured(), crowdsecActive())
	return msg, detected, nil
}

// fail2banWarnMessage builds the advisory message from what was detected.
// Pure — no I/O — so the wording/joining logic is testable without faking
// systemctl or the filesystem.
func fail2banWarnMessage(hasWireguard, hasCrowdsec bool) (string, bool) {
	var found []string
	if hasWireguard {
		found = append(found, "a WireGuard config")
	}
	if hasCrowdsec {
		found = append(found, "CrowdSec")
	}
	if len(found) == 0 {
		return "", false
	}
	msg := fmt.Sprintf(
		"detected %s on this host — pinning fail2ban's [sshd] banaction to %s changes how it bans IPs; review whether that fits your setup, then rerun apply with --force once you have",
		strings.Join(found, " and "), banactionMultiport,
	)
	return msg, true
}

// wireguardConfigured reports whether any WireGuard interface config is
// present, regardless of whether the interface is currently up.
func wireguardConfigured() bool {
	entries, err := os.ReadDir("/etc/wireguard")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".conf") {
			return true
		}
	}
	return false
}

// crowdsecActive reports whether CrowdSec or its firewall bouncer is
// running — either can already be managing bans on this host.
func crowdsecActive() bool {
	return runCmd("systemctl", "is-active", "--quiet", "crowdsec") == nil ||
		runCmd("systemctl", "is-active", "--quiet", "crowdsec-firewall-bouncer") == nil
}

// SSHDJailEnabled reports whether jail.local has "enabled = true" inside
// its [sshd] section. Pure — no I/O. Exported for internal/native, which
// checks the same config for the THEMIS-FAIL2BAN finding.
func SSHDJailEnabled(content string) bool {
	return sectionHasKeyValue(content, "sshd", "enabled", "true")
}

// SSHDBanactionScoped reports whether jail.local pins the [sshd] section's
// banaction to iptables-multiport, so a ban only blocks the jail's port
// rather than the whole IP. Pure — no I/O. Exported for internal/native,
// which checks the same config for the THEMIS-FAIL2BAN finding.
func SSHDBanactionScoped(content string) bool {
	return sectionHasKeyValue(content, "sshd", "banaction", banactionMultiport)
}

// sectionHasKeyValue reports whether "key = value" appears verbatim inside
// the named INI section. Pure — no I/O.
func sectionHasKeyValue(content, section, key, value string) bool {
	inSection := false
	for line := range strings.SplitSeq(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inSection = trimmed == "["+section+"]"
			continue
		}
		if inSection && trimmed == key+" = "+value {
			return true
		}
	}
	return false
}

// ensureSSHDJail makes sure jail.local has a [sshd] section that is enabled
// and pins banaction to iptables-multiport, creating or patching the
// section as needed. backend = systemd is used instead of the default
// logpath because Debian 12+ has no /var/log/auth.log without rsyslog
// installed — sshd logs to the journal only, and fail2ban refuses to start
// if its configured logpath doesn't exist. Pure — no I/O.
func ensureSSHDJail(content string) string {
	if !hasSection(content, "sshd") {
		if content != "" && !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		return content + "\n[sshd]\nenabled = true\nbackend = systemd\nbanaction = " + banactionMultiport + "\n"
	}
	content = setSectionKey(content, "sshd", "enabled", "true")
	return setSectionKey(content, "sshd", "banaction", banactionMultiport)
}

// ensureIgnoreIP exempts cidr from ever being banned by adding it to
// jail.local's [DEFAULT] ignoreip allowlist, creating the section or
// extending an existing ignoreip line as needed. A no-op if cidr is empty
// (no exemption requested) or already listed. When the [DEFAULT] section
// has to be created, or has no ignoreip line yet, the 127.0.0.1/8 and ::1
// loopback entries are seeded alongside cidr — fail2ban's own baseline
// ignoreip default, which a jail.local override would otherwise silently
// replace rather than extend. Pure — no I/O.
func ensureIgnoreIP(content, cidr string) string {
	if cidr == "" {
		return content
	}
	if !hasSection(content, "DEFAULT") {
		if content != "" && !strings.HasSuffix(content, "\n") {
			content += "\n"
		}
		return content + "\n[DEFAULT]\nignoreip = 127.0.0.1/8 ::1 " + cidr + "\n"
	}
	existing := sectionKeyValue(content, "DEFAULT", "ignoreip")
	if slices.Contains(strings.Fields(existing), cidr) {
		return content
	}
	updated := "127.0.0.1/8 ::1 " + cidr
	if existing != "" {
		updated = existing + " " + cidr
	}
	return setSectionKey(content, "DEFAULT", "ignoreip", updated)
}

// sectionKeyValue returns the value of "key = value" within the named INI
// section, or "" if the key isn't set there. Pure — no I/O.
func sectionKeyValue(content, section, key string) string {
	inSection := false
	for line := range strings.SplitSeq(content, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			inSection = trimmed == "["+section+"]"
			continue
		}
		if inSection && strings.HasPrefix(trimmed, key+" =") {
			return strings.TrimSpace(strings.TrimPrefix(trimmed, key+" ="))
		}
	}
	return ""
}

// hasSection reports whether content contains a "[section]" header.
func hasSection(content, section string) bool {
	for line := range strings.SplitSeq(content, "\n") {
		if strings.TrimSpace(line) == "["+section+"]" {
			return true
		}
	}
	return false
}

// setSectionKey ensures "key = value" appears exactly once within the named
// section, updating an existing "key = ..." line in place or appending one
// at the end of the section if absent. Assumes the section already exists.
func setSectionKey(content, section, key, value string) string {
	lines := strings.Split(content, "\n")
	target := key + " = " + value
	inSection := false
	sectionEnd := -1
	found := false
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "[") {
			if inSection && sectionEnd == -1 {
				sectionEnd = i
			}
			inSection = trimmed == "["+section+"]"
			continue
		}
		if inSection {
			sectionEnd = i + 1
			if strings.HasPrefix(trimmed, key+" =") {
				lines[i] = target
				found = true
			}
		}
	}
	if found {
		return strings.Join(lines, "\n")
	}
	if sectionEnd == -1 {
		sectionEnd = len(lines)
	}
	out := make([]string, 0, len(lines)+1)
	out = append(out, lines[:sectionEnd]...)
	out = append(out, target)
	out = append(out, lines[sectionEnd:]...)
	return strings.Join(out, "\n")
}
