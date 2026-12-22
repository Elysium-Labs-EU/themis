package native

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
)

const (
	// unattendedOriginsTestID reports enabled apt sources that
	// unattended-upgrades will never install from.
	unattendedOriginsTestID = "THEMIS-UNATTENDED-ORIGINS"
	// unattendedOriginsUnknownTestID reports that the check could not run.
	// It is a separate ID so checkreport's TestID+Kind dedup can never merge
	// "could not assess" with a real finding, and so nothing reads it as clean.
	unattendedOriginsUnknownTestID = "THEMIS-UNATTENDED-ORIGINS-UNKNOWN"

	allowedOriginsMarker = "Allowed origins are:"
	notAllowedMarker     = "Marking not allowed"
	packageIndexType     = "Debian Package Index"

	dryRunTimeout   = 60 * time.Second
	maxDryRunOutput = 1 << 20 // 1 MiB: far above a real dry-run, bounds a hostile one
	maxSnippetItems = 10      // keeps Solution under checkreport's field limit
)

// sourceLine matches the PackageFile description unattended-upgrade logs,
// e.g. a=bookworm,c=main,v=,o=deb.sury.org,l= arch='amd64' site='packages.sury.org' IndexType='Debian Package Index'.
// Origin and label may contain spaces ("MariaDB Enterprise"), so the
// groups are lazy and anchored on the neighboring keys.
var sourceLine = regexp.MustCompile(`a=(.*?),c=.*?,v=.*?,o=(.*?),l=(.*?) arch='.*?' site='(.*?)' IndexType='(.*?)'`)

// safeValue limits origin/label text that is echoed into a suggested apt
// config snippet. Values come from third-party Release files, and an
// operator may paste the snippet into root-owned config, so anything with
// quotes, semicolons, braces or newlines is listed but never emitted.
var safeValue = regexp.MustCompile(`^[A-Za-z0-9 ._:+/~-]*$`)

// aptSource is one enabled apt source that unattended-upgrade refuses.
type aptSource struct {
	Origin  string
	Label   string
	Archive string
	Site    string
}

// unattendedOriginsFinding reports enabled apt sources that sit outside
// unattended-upgrades' allowed origins. This is a configuration gap, not a
// pending-update monitor: it holds whether or not anything is pending.
// Lynis PKGS-7392 only greps "-security" and can't see third-party repos.
//
// The verdict is upstream's own: `unattended-upgrade --dry-run -d` logs
// "Marking not allowed <PackageFile ...>" for every source it rejects, so
// themis does not re-implement origin-pattern matching. Needs root and
// English log text; when the command fails or its output carries no
// "Allowed origins are:" line, the result is an explicit "unable to
// assess" finding, never nil.
func unattendedOriginsFinding(ctx context.Context, runner commandRunner) *audit.Finding {
	if !packageInstalled(ctx, runner, "unattended-upgrades") {
		return nil // already reported by unattendedUpgradesFinding
	}
	ctx, cancel := context.WithTimeout(ctx, dryRunTimeout)
	defer cancel()
	out, err := runner(ctx, "unattended-upgrade", "--dry-run", "-d")
	if err != nil {
		return unattendedOriginsUnknown(fmt.Sprintf("unattended-upgrade --dry-run -d failed: %v", err))
	}
	if len(out) > maxDryRunOutput {
		out = out[:maxDryRunOutput]
	}
	return unattendedOriginsDecision(out)
}

// unattendedOriginsDecision turns dry-run output into a finding. Pure — no I/O.
func unattendedOriginsDecision(out string) *audit.Finding {
	if !strings.Contains(out, allowedOriginsMarker) {
		return unattendedOriginsUnknown(`dry-run output has no "Allowed origins are:" line (not run as root, or a non-English locale)`)
	}
	var flagged []aptSource
	for _, s := range parseNotAllowed(out) {
		if !stockExcluded(s) {
			flagged = append(flagged, s)
		}
	}
	if len(flagged) == 0 {
		return nil
	}
	return &audit.Finding{
		TestID: unattendedOriginsTestID,
		Description: fmt.Sprintf("%d enabled apt source(s) are not in unattended-upgrades' allowed origins, so their updates are never applied automatically: %s",
			len(flagged), originNames(flagged)),
		Details:  describeSources(flagged),
		Solution: originsSolution(flagged),
		Kind:     "suggestion",
		Source:   "themis",
	}
}

// unattendedOriginsUnknown is the "could not assess" outcome.
func unattendedOriginsUnknown(reason string) *audit.Finding {
	return &audit.Finding{
		TestID: unattendedOriginsUnknownTestID,
		// The reason lives in Description, not only Details: checkreport
		// does not carry Details through for audit findings, so a reason
		// kept there would never reach the operator.
		Description: "could not check whether unattended-upgrades covers every enabled apt source: " + reason,
		Details:     reason,
		Solution:    "run themis as root, then verify by hand with: unattended-upgrade --dry-run -d",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// parseNotAllowed returns the distinct package-index sources unattended-upgrade
// marked "not allowed", sorted for stable output. Translation indexes and
// per-arch duplicates collapse. Pure — no I/O.
func parseNotAllowed(out string) []aptSource {
	seen := map[aptSource]bool{}
	for line := range strings.SplitSeq(out, "\n") {
		if !strings.Contains(line, notAllowedMarker) {
			continue
		}
		m := sourceLine.FindStringSubmatch(line)
		if len(m) < 6 || m[5] != packageIndexType {
			continue
		}
		seen[aptSource{Archive: m[1], Origin: m[2], Label: m[3], Site: m[4]}] = true
	}
	sources := make([]aptSource, 0, len(seen))
	for s := range seen {
		sources = append(sources, s)
	}
	sort.Slice(sources, func(i, j int) bool {
		return fmt.Sprint(sources[i]) < fmt.Sprint(sources[j])
	})
	return sources
}

// stockExcluded reports sources Debian's stock config leaves out on purpose
// (-updates and backports), which would be noise to flag. Debian-Security
// is deliberately not excluded: a missing security origin is a real gap.
// Pure — no I/O.
func stockExcluded(s aptSource) bool {
	if s.Origin == "Debian Backports" {
		return true
	}
	return s.Origin == "Debian" && s.Label == "Debian" && strings.HasSuffix(s.Archive, "-updates")
}

// originNames lists the distinct origin names of sources for display in a
// finding Description, which is printed straight to the operator's terminal.
// Origin names come from third-party Release files, so each is reduced to
// the safe character set (anything else shown as "?") and length-capped,
// and the list is capped like the snippet. Pure — no I/O.
func originNames(sources []aptSource) string {
	seen := map[string]bool{}
	var names []string
	for _, s := range sources {
		name := displaySafe(s.Origin)
		if seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	if len(names) > maxSnippetItems {
		extra := len(names) - maxSnippetItems
		names = append(names[:maxSnippetItems], fmt.Sprintf("+%d more", extra))
	}
	return strings.Join(names, ", ")
}

// displaySafe replaces every character outside the safe set with "?" and
// caps the length, so a hostile origin name cannot inject terminal escape
// sequences or flood the report. Pure — no I/O.
func displaySafe(s string) string {
	const maxLen = 64
	mapped := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			strings.ContainsRune(" ._:+/~-", r):
			return r
		}
		return '?'
	}, s)
	if len(mapped) > maxLen {
		return mapped[:maxLen] + "..."
	}
	return mapped
}

// describeSources renders sources as "origin/label (archive, site)". Pure — no I/O.
func describeSources(sources []aptSource) string {
	parts := make([]string, 0, len(sources))
	for _, s := range sources {
		parts = append(parts, fmt.Sprintf("%s/%s (%s, %s)", s.Origin, s.Label, s.Archive, s.Site))
	}
	return strings.Join(parts, "; ")
}

// originsSolution builds an append-only drop-in for the sources whose
// values are safe to echo. It never says #clear: that would replace the
// stock origins instead of adding to them. Pure — no I/O.
func originsSolution(sources []aptSource) string {
	var entries []string
	skipped := false
	for _, s := range sources {
		if !safeValue.MatchString(s.Origin) || !safeValue.MatchString(s.Label) {
			skipped = true
			continue
		}
		if len(entries) == maxSnippetItems {
			skipped = true
			continue
		}
		entry := "origin=" + s.Origin
		if s.Label != "" {
			entry += ",label=" + s.Label
		}
		entries = append(entries, fmt.Sprintf("%q;", entry))
	}
	var b strings.Builder
	b.WriteString("only if you want these updated automatically (a database repo may be better patched by hand), " +
		"add to /etc/apt/apt.conf.d/52unattended-upgrades-local: ")
	if len(entries) > 0 {
		fmt.Fprintf(&b, "Unattended-Upgrade::Origins-Pattern { %s }; ", strings.Join(entries, " "))
	}
	if skipped {
		b.WriteString("(some sources omitted: unusual characters or too many; write those by hand) ")
	}
	b.WriteString("then verify with: unattended-upgrade --dry-run -d")
	return b.String()
}
