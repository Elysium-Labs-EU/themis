package osquery

import (
	"sort"
	"strings"
)

// DriftCheck maps one internal/fix registry TestID to an osquery query
// that independently re-verifies it still holds. Pure — Satisfied only
// interprets rows already fetched by Query.
type DriftCheck struct {
	Satisfied   func(rows []Row) bool
	TestID      string
	Description string
	Query       string
}

// sysctlDesired mirrors internal/fix's sysctlHardeningSettings: the
// kernel network parameters KRNL-6000 sets via a sysctl drop-in.
var sysctlDesired = map[string]string{
	"net.ipv4.conf.all.accept_source_route":     "0",
	"net.ipv4.conf.default.accept_source_route": "0",
	"net.ipv4.conf.all.send_redirects":          "0",
	"net.ipv4.conf.default.send_redirects":      "0",
	"net.ipv4.conf.all.accept_redirects":        "0",
	"net.ipv4.conf.default.accept_redirects":    "0",
	"net.ipv4.tcp_syncookies":                   "1",
	"net.ipv4.icmp_echo_ignore_broadcasts":      "1",
}

// sysctlQuery builds the system_controls query for every key in
// sysctlDesired, in a stable (sorted) order so the query string itself
// is deterministic and diffable.
func sysctlQuery() string {
	names := make([]string, 0, len(sysctlDesired))
	for name := range sysctlDesired {
		names = append(names, name)
	}
	sort.Strings(names)

	quoted := make([]string, len(names))
	for i, name := range names {
		quoted[i] = "'" + name + "'"
	}
	return "SELECT name, current_value FROM system_controls WHERE name IN (" + strings.Join(quoted, ", ") + ")"
}

// sysctlsHold reports whether every sysctlDesired key is present in rows
// with its desired value. Pure — no I/O.
func sysctlsHold(rows []Row) bool {
	got := make(map[string]string, len(rows))
	for _, r := range rows {
		got[r["name"]] = r["current_value"]
	}
	for name, want := range sysctlDesired {
		if got[name] != want {
			return false
		}
	}
	return true
}

// sshdValue returns the value of keyword in effective, the output of
// `sshd -T`, or found=false when it is not listed. Pure — no I/O.
func sshdValue(effective, keyword string) (value string, found bool) {
	for line := range strings.SplitSeq(effective, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && strings.EqualFold(k, keyword) {
			return v, true
		}
	}
	return "", false
}

// fail2banActive reports whether systemd_units shows fail2ban.service in
// the "active" state. Pure — no I/O.
func fail2banActive(rows []Row) bool {
	return len(rows) > 0 && rows[0]["active_state"] == "active"
}

// SSHDriftCheck maps one internal/fix registry TestID to the keyword in
// sshd's effective config that must still be "no".
type SSHDriftCheck struct {
	TestID      string
	Description string
	Keyword     string
}

// SSHChecks is every SSH fix this package re-verifies. They ask sshd
// itself: current stable osquery (5.24) has no sshd_config table, and its
// augeas table does not see files that sshd_config includes.
var SSHChecks = []SSHDriftCheck{
	{
		TestID:      "SSH-7408-ROOTLOGIN",
		Description: "SSH root login was re-enabled since it was last hardened",
		Keyword:     "permitrootlogin",
	},
	{
		TestID:      "SSH-7408-PASSWDAUTH",
		Description: "SSH password authentication was re-enabled since it was last hardened",
		Keyword:     "passwordauthentication",
	},
}

// Checks is every fix.Registry TestID this package can independently
// re-verify via osquery, and how. SSHChecks holds the ones it asks sshd.
//
// FIRE-4590 (firewall default-deny) and PKGS-7392 (unattended upgrades)
// are deliberately not covered here: FIRE-4590 has no single osquery
// table that works the same way across ufw, nftables, and raw iptables
// setups, and PKGS-7392 depends on both a package and a config file
// together, which osquery's package tables alone can't resolve. Both
// stay covered by the existing lynis/native sources instead.
//
// THEMIS-FAIL2BAN covers only the service. osquery cannot read jail.local,
// so a disabled sshd jail or a changed banaction is not reported as drift.
// The native source reports both as a THEMIS-FAIL2BAN finding.
var Checks = []DriftCheck{
	{
		TestID:      "KRNL-6000",
		Description: "kernel network hardening sysctls reverted since they were last applied",
		Query:       sysctlQuery(),
		Satisfied:   sysctlsHold,
	},
	{
		TestID:      "THEMIS-FAIL2BAN",
		Description: "fail2ban stopped running since it was last enabled",
		Query:       "SELECT active_state FROM systemd_units WHERE id = 'fail2ban.service'",
		Satisfied:   fail2banActive,
	},
}
