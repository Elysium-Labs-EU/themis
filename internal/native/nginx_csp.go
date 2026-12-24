package native

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Elysium-Labs-EU/themis/internal/audit"
	"github.com/Elysium-Labs-EU/themis/internal/nginx"
)

// nginxCSPTestID reports server blocks that send no Content-Security-Policy.
// Detection only: the right policy depends on the site, and a wrong one
// breaks pages.
const nginxCSPTestID = "THEMIS-NGINX-CSP"

// nginxCSPFinding reports the servers without an enforced or report-only
// policy, or returns nil when there are none. Pure — no I/O.
func nginxCSPFinding(servers []nginx.Server) *audit.Finding {
	var missing []nginx.Server
	for i := range servers {
		if !servesNoContent(&servers[i]) && !sendsCSP(&servers[i]) {
			missing = append(missing, servers[i])
		}
	}
	if len(missing) == 0 {
		return nil
	}
	list := describeServers(missing)
	return &audit.Finding{
		TestID: nginxCSPTestID,
		// checkreport drops Details, so the caveat and the list live here.
		Description: fmt.Sprintf("%d nginx server block(s) add no Content-Security-Policy header (the application may set it itself): %s",
			len(missing), list),
		Details: list,
		Solution: `start in report-only mode and watch the browser console before enforcing: ` +
			`add_header Content-Security-Policy-Report-Only "default-src 'self'" always; ` +
			`(an add_header in a block drops all inherited ones, so repeat those next to it)`,
		Kind:   "suggestion",
		Source: "themis",
	}
}

// sendsCSP reports whether s adds a policy to the requests no specific
// location claims: its catch-all location decides when it has one, and the
// server level otherwise.
func sendsCSP(s *nginx.Server) bool {
	if root := catchAll(s); root != nil {
		return hasCSP(nginx.AddHeaders(root.Block, s.Headers))
	}
	return hasCSP(s.Headers)
}

// catchAll returns the "location /" or "location ^~ /" of s, or nil.
func catchAll(s *nginx.Server) *nginx.Directive {
	for i := range s.Directives {
		d := &s.Directives[i]
		if d.Name == "location" && (slices.Equal(d.Args, []string{"/"}) || slices.Equal(d.Args, []string{"^~", "/"})) {
			return d
		}
	}
	return nil
}

// hasCSP reports whether headers hold a policy. nginx sends no header for an
// empty value, so that does not count.
func hasCSP(headers []nginx.Directive) bool {
	return slices.ContainsFunc(headers, func(h nginx.Directive) bool {
		if len(h.Args) < 2 || h.Args[1] == "" {
			return false
		}
		return strings.EqualFold(h.Args[0], "Content-Security-Policy") ||
			strings.EqualFold(h.Args[0], "Content-Security-Policy-Report-Only")
	})
}

// servesNoContent reports whether s only redirects or refuses requests, so
// it has no page a policy could protect. That is so when it returns at server
// level, which runs before any location, or when its catch-all location
// redirects and every other location is under /.well-known/ (ACME).
func servesNoContent(s *nginx.Server) bool {
	if returnsNoPage(s.Directives) {
		return true
	}
	root := catchAll(s)
	if root == nil || !returnsNoPage(root.Block) {
		return false
	}
	for i := range s.Directives {
		d := &s.Directives[i]
		if d != root && d.Name == "location" && len(d.Args) > 0 &&
			!strings.HasPrefix(d.Args[len(d.Args)-1], "/.well-known/") {
			return false
		}
	}
	return true
}

// returnsNoPage reports whether block has a return other than a 2xx with a
// body.
func returnsNoPage(block []nginx.Directive) bool {
	for i := range block {
		args := block[i].Args
		if block[i].Name == "return" && len(args) > 0 && (len(args) == 1 || !strings.HasPrefix(args[0], "2")) {
			return true
		}
	}
	return false
}
