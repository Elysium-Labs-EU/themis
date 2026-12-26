package native

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/binpath"
	"github.com/Elysium-Labs-EU/themis/internal/fix"
	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

const (
	// nginxTestID lists the server blocks of the effective nginx config.
	nginxTestID = "THEMIS-NGINX"
	// nginxUnknownTestID reports that nginx is present but its config could
	// not be read, so no nginx check ran.
	nginxUnknownTestID = "THEMIS-NGINX-UNKNOWN"
	// nginxCertTestID reports sites not redirected because of their
	// certificate.
	nginxCertTestID = "THEMIS-NGINX-CERT"

	nginxDumpTimeout = 30 * time.Second
	maxNginxDump     = 4 << 20 // far above any real config
	// nginxPartialTestID reports sites redirected only in part.
	nginxPartialTestID = "THEMIS-NGINX-REDIRECT-PARTIAL"
	// nginxHSTSSkippedTestID reports sites that cannot get HSTS.
	nginxHSTSSkippedTestID = "THEMIS-NGINX-HSTS-SKIPPED"
	maxListedSkips         = 5 // keeps the list under checkreport's field limit
	maxListedServers       = 10
)

// nginxFindings runs every check that needs the effective nginx config. It
// returns nil on a host without nginx.
func nginxFindings(ctx context.Context, runner commandRunner, fetch httpFetcher) []audit.Finding {
	config, unknown := readNginxConfig(ctx, runner)
	if unknown != nil {
		return []audit.Finding{*unknown}
	}
	servers := nginx.Servers(config)
	redirect := nginx.AssessRedirect(config, fix.CertificateCheck())
	hsts := nginx.AssessHSTS(config, fix.CertificateCheck())
	var findings []audit.Finding
	for _, f := range append([]*audit.Finding{
		nginxServersFinding(servers), nginxCSPFinding(servers), nginxTLSFinding(config),
		nginxHeadersFinding(config), nginxHSTSFinding(hsts.Compliant()), nginxHSTSSkippedFinding(hsts.Skipped),
	}, nginxRedirectFindings(redirect)...) {
		if f != nil {
			findings = append(findings, *f)
		}
	}
	sites, skipped := httpsSites(servers)
	return append(findings, securityTxtFindings(ctx, sites, skipped, fetch, time.Now())...)
}

// nginxRedirectFindings reports each thing the redirect assessment found. An
// entry is nil when there is nothing of that kind. Pure — no I/O.
func nginxRedirectFindings(report nginx.RedirectReport) []*audit.Finding { //nolint:gocritic // value, like the other reports
	return []*audit.Finding{nginxRedirectFinding(report), nginxPartialRedirectFinding(report.Partial), nginxCertFinding(report.Skipped)}
}

// readNginxConfig reads the config with `nginx -T`, so that included files
// count. It returns no config and no finding on a host without nginx, and a
// finding when the config could not be read.
func readNginxConfig(ctx context.Context, runner commandRunner) ([]nginx.Directive, *audit.Finding) {
	ctx, cancel := context.WithTimeout(ctx, nginxDumpTimeout)
	defer cancel()
	out, err := runner(ctx, "nginx", "-T")
	if errors.Is(err, binpath.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, nginxUnknown(fmt.Sprintf("nginx -T failed: %v", err))
	}
	if len(out) > maxNginxDump {
		return nil, nginxUnknown("nginx -T output is too large")
	}
	config, err := nginx.Parse(out)
	if err != nil {
		return nil, nginxUnknown(err.Error())
	}
	return config, nil
}

// nginxTLSFinding reports THEMIS-NGINX-TLS when nginx allows old TLS
// versions or weak ciphers. Pure — no I/O.
func nginxTLSFinding(config []nginx.Directive) *audit.Finding {
	if nginx.AssessTLS(config).Compliant() {
		return nil
	}
	return &audit.Finding{
		TestID:      fix.NginxTLSTestID,
		Description: "nginx does not restrict TLS to 1.2/1.3 with modern ciphers",
		Details:     "-",
		Solution:    "-",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// nginxHeadersFinding reports THEMIS-NGINX-HEADERS when a block of the http
// context misses a baseline security header. Pure — no I/O.
func nginxHeadersFinding(config []nginx.Directive) *audit.Finding {
	if nginx.AssessHeaders(config).Compliant() {
		return nil
	}
	return &audit.Finding{
		TestID:      fix.NginxHeadersTestID,
		Description: "nginx does not add all of X-Content-Type-Options, X-Frame-Options and Referrer-Policy (the application may set them itself)",
		Details:     "-",
		Solution:    "-",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// nginxHSTSFinding reports THEMIS-NGINX-HSTS when an HTTPS site whose HTTP
// requests are redirected sends no Strict-Transport-Security. Pure — no I/O.
func nginxHSTSFinding(compliant bool) *audit.Finding {
	if compliant {
		return nil
	}
	return &audit.Finding{
		TestID:      fix.NginxHSTSTestID,
		Description: "nginx does not send Strict-Transport-Security for every HTTPS site that redirects HTTP (enable it with: themis apply --hsts)",
		Details:     "-",
		Solution:    "-",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// nginxHSTSSkippedFinding reports the sites that cannot get
// Strict-Transport-Security, and what blocks each. Pure — no I/O.
func nginxHSTSSkippedFinding(skipped []string) *audit.Finding {
	if len(skipped) == 0 {
		return nil
	}
	parts := make([]string, 0, len(skipped))
	for _, s := range skipped {
		parts = append(parts, printable(s, 3*maxSiteEntry))
	}
	list := joinCapped(parts, maxListedSkips)
	return &audit.Finding{
		TestID:      nginxHSTSSkippedTestID,
		Description: "nginx cannot send Strict-Transport-Security yet for: " + list,
		Details:     list,
		Solution:    "redirect plain HTTP on every listed address to HTTPS (an IPv6 site needs its own 'listen [::]:80;') and fix any certificate problem",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// nginxRedirectFinding reports THEMIS-NGINX-REDIRECT when a site served over
// HTTPS still answers over plain HTTP. Pure — no I/O.
func nginxRedirectFinding(report nginx.RedirectReport) *audit.Finding { //nolint:gocritic // value, like the other reports
	if report.Compliant() {
		return nil
	}
	var names []string
	for i := range report.Redirects {
		for _, n := range report.Redirects[i].Names {
			names = appendNew(names, n)
		}
	}
	list := printable(strings.Join(names, ", "), maxSiteEntry)
	description := "nginx serves these HTTPS sites over plain HTTP without redirecting: " + list
	if len(report.Proxy) > 0 {
		description += " (a TLS-terminating proxy may be in front: " + strings.Join(report.Proxy, ", ") + ")"
	}
	return &audit.Finding{
		TestID:      fix.NginxRedirectTestID,
		Description: description,
		Details:     list,
		Solution:    "-",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// nginxPartialRedirectFinding reports the sites whose redirect themis leaves
// alone because it covers only some requests. Pure — no I/O.
func nginxPartialRedirectFinding(partial []string) *audit.Finding {
	if len(partial) == 0 {
		return nil
	}
	list := printable(joinCapped(partial, maxListedSkips), 2*maxSiteEntry)
	return &audit.Finding{
		TestID:      nginxPartialTestID,
		Description: "nginx redirects only some plain HTTP requests to HTTPS: " + list,
		Details:     list,
		Solution:    "redirect every request at server level, then run themis again",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// nginxCertFinding reports the sites left without a redirect because their
// certificate is not good. Pure — no I/O.
func nginxCertFinding(skipped []string) *audit.Finding {
	if len(skipped) == 0 {
		return nil
	}
	list := printable(strings.Join(skipped, "; "), 2*maxSiteEntry)
	return &audit.Finding{
		TestID:      nginxCertTestID,
		Description: "no HTTP to HTTPS redirect for sites whose certificate is not good: " + list,
		Details:     list,
		Solution:    "install a certificate that covers the name, is not expired and chains to a trusted root",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// nginxServersFinding lists servers, or returns nil when there are none. It
// carries no solution, so `themis check` shows it only as context. Pure — no I/O.
func nginxServersFinding(servers []nginx.Server) *audit.Finding {
	if len(servers) == 0 {
		return nil
	}
	list := describeServers(servers)
	return &audit.Finding{
		TestID:      nginxTestID,
		Description: fmt.Sprintf("nginx serves %d server block(s): %s", len(servers), list),
		Details:     list,
		Solution:    "-",
		Kind:        "suggestion",
		Source:      "themis",
	}
}

// describeServers lists at most maxListedServers servers. Pure — no I/O.
func describeServers(servers []nginx.Server) string {
	parts := make([]string, 0, len(servers))
	for i := range servers {
		parts = append(parts, describeServer(&servers[i]))
	}
	return joinCapped(parts, maxListedServers)
}

// describeServer renders one server block as "names (listen)". Pure — no I/O.
func describeServer(s *nginx.Server) string {
	const maxLen = 120 // keeps the whole list under checkreport's field limit
	names := "(unnamed)"
	if len(s.Names) > 0 {
		names = strings.Join(s.Names, " ")
	}
	listen := "default port"
	if len(s.Listen) > 0 {
		listen = "listen " + strings.Join(s.Listen, ", ")
	}
	return printable(names+" ("+listen+")", maxLen)
}

// joinCapped joins the first limit parts and counts the rest. Pure — no I/O.
func joinCapped(parts []string, limit int) string {
	if extra := len(parts) - limit; extra > 0 {
		parts = append(parts[:limit:limit], fmt.Sprintf("+%d more", extra))
	}
	return strings.Join(parts, "; ")
}

// printable prepares outside text for the operator's terminal: control and
// escape characters are replaced, and long text is cut. Pure — no I/O.
func printable(s string, maxLen int) string {
	text := []rune(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s))
	if len(text) > maxLen {
		return string(text[:maxLen]) + "..."
	}
	return string(text)
}

// nginxUnknown is the "could not assess" outcome.
func nginxUnknown(reason string) *audit.Finding {
	return &audit.Finding{
		TestID: nginxUnknownTestID,
		// checkreport drops Details, so the reason lives in Description.
		Description: "nginx is installed but its config could not be checked: " + reason,
		Details:     reason,
		Solution:    "run themis as root, then check the config by hand with: nginx -t",
		Kind:        "suggestion",
		Source:      "themis",
	}
}
