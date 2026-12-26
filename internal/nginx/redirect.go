package nginx

import (
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	httpPort  = "80"
	httpsPort = "443"
	// maxPatternNames bounds the names in one "if", because nginx limits the
	// length of a parameter.
	maxPatternNames = 1500
)

// hostPattern accepts a server_name that is one dotted host name. It rejects
// "_", "localhost", wildcards, regexes and variables, and so also anything
// that would change the meaning of the pattern written to the config.
var hostPattern = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)+$`)

// Redirect is one plain HTTP server block that answers for names which are
// also served over HTTPS.
type Redirect struct {
	Names  []string // the names served over both, sorted
	Server Directive
}

// RedirectReport says which server blocks should redirect to HTTPS.
type RedirectReport struct {
	Redirects []Redirect
	// Skipped names each HTTPS site left alone because of its certificate,
	// with the reason.
	Skipped []string
	// Partial are the names whose block redirects only some requests. Such a
	// block is not edited.
	Partial []string
	// Proxy holds the signs that something in front of nginx terminates TLS
	// and connects over HTTP. A redirect would then loop.
	Proxy []string
}

// Compliant reports whether nothing needs to change.
func (r RedirectReport) Compliant() bool { return len(r.Redirects) == 0 } //nolint:gocritic // value receiver, like the other reports

// Files lists the files Rewrite changes, each once.
func (r RedirectReport) Files() []string { //nolint:gocritic // value receiver, see Compliant
	var files []string
	for i := range r.Redirects {
		files = append(files, r.Redirects[i].Server.File)
	}
	slices.Sort(files)
	return slices.Compact(files)
}

// CertCheck reports why the certificate files of a server block are not good
// for name, or nil when they are.
type CertCheck func(files []string, name string) error

// guardVariable is the variable the redirect is matched in.
const guardVariable = "$themis_https"

// guardOpen and guardClose surround the names in the pattern themis matches
// guardVariable against. redirectBlock writes them and coversName reads them.
const (
	guardOpen  = "^http:(?:"
	guardClose = ")/"
)

// listenAddr is one listen directive of a server block.
type listenAddr struct {
	host, port string
	ssl        bool
}

// AssessRedirect finds the server blocks that answer over plain HTTP, on
// port 80, for a name that another server block, or the same one, serves over
// HTTPS on port 443. A block that already redirects to HTTPS, or that only
// refuses requests, is left alone, as is a name whose certificate check does
// not accept. Pure apart from check.
func AssessRedirect(config []Directive, check CertCheck) RedirectReport {
	http, servers := httpServers(config)
	tlsSockets := socketsWithTLS(servers)
	secure := httpsNames(&http, servers, tlsSockets, check)

	var report RedirectReport
	seen := map[position]bool{}
	for i := range servers {
		s := &servers[i]
		at := position{s.File, s.Start}
		if seen[at] || !answersHTTP(s.Block, tlsSockets) || refuses(s.Block) {
			continue
		}
		names, skipped := splitNames(serverNames(s.Block), secure)
		report.Skipped = append(report.Skipped, skipped...)
		names, partial := notRedirected(s, names)
		report.Partial = append(report.Partial, partial...)
		if len(names) == 0 {
			continue
		}
		seen[at] = true
		report.Redirects = append(report.Redirects, Redirect{Server: *s, Names: names})
	}
	slices.Sort(report.Skipped)
	report.Skipped = slices.Compact(report.Skipped)
	slices.Sort(report.Partial)
	report.Partial = slices.Compact(report.Partial)
	if len(report.Redirects) > 0 {
		report.Proxy = proxySigns(config)
	}
	return report
}

// notRedirected divides names into those the block does not redirect at all,
// and the problem of each it redirects only in part.
func notRedirected(server *Directive, names []string) (none, partial []string) {
	for _, n := range names {
		switch state := httpsRedirect(server.Block, n); state {
		case redirectNone:
			none = append(none, n)
		case redirectSome:
			partial = append(partial, n+": plain HTTP "+state.problem()+" (server block at "+at(server)+")")
		case redirectAll:
		}
	}
	return none, partial
}

// httpServers returns the http block and its server blocks.
func httpServers(config []Directive) (http Directive, servers []Directive) {
	for _, d := range config {
		if d.Name != "http" {
			continue
		}
		http = d
		for _, child := range d.Block {
			if child.Name == "server" && child.Block != nil {
				servers = append(servers, child)
			}
		}
	}
	return http, servers
}

// socketsWithTLS returns the sockets that any server block turns TLS on for.
func socketsWithTLS(servers []Directive) map[listenAddr]bool {
	sockets := map[listenAddr]bool{}
	for i := range servers {
		for _, l := range listens(servers[i].Block) {
			if l.ssl {
				sockets[listenAddr{host: l.host, port: l.port}] = true
			}
		}
	}
	return sockets
}

// splitNames divides the names of a plain HTTP block that are also served
// over HTTPS into those to redirect, sorted, and those left alone, each with
// the problem.
func splitNames(all []string, secure map[string]string) (names, skipped []string) {
	for _, n := range all {
		switch problem, served := secure[n]; {
		case !served:
		case problem != "":
			skipped = append(skipped, n+": "+problem)
		default:
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return slices.Compact(names), skipped
}

// httpsNames are the names that a reachable server block serves on port 443.
// Each maps to why its certificate is not good, or "". A block that refuses
// requests, or sends them back to HTTP, does not count.
func httpsNames(http *Directive, servers []Directive, tlsSockets map[listenAddr]bool, check CertCheck) map[string]string {
	names := map[string]string{}
	for i := range servers {
		block := servers[i].Block
		if !answersHTTPS(block, tlsSockets) || refuses(block) || redirectsTo(block, "http") || rejectsHandshake(block) {
			continue
		}
		files := certFiles(http, block)
		for _, n := range serverNames(block) {
			if problem, ok := names[n]; ok && problem == "" {
				continue
			}
			names[n] = certProblem(files, n, check)
		}
	}
	return names
}

// certProblem says why the certificate files are not good for name, or "".
func certProblem(files []string, name string, check CertCheck) string {
	if len(files) == 0 {
		return "no ssl_certificate"
	}
	if err := check(files, name); err != nil {
		return err.Error()
	}
	return ""
}

// certFiles returns the ssl_certificate files in effect in a server block.
// nginx resolves a relative one against the main config's directory.
func certFiles(http *Directive, block []Directive) []string {
	var files []string
	for _, level := range [][]Directive{block, http.Block} {
		for _, d := range level {
			if d.Name != "ssl_certificate" || len(d.Args) != 1 {
				continue
			}
			file := d.Args[0]
			if !filepath.IsAbs(file) && !strings.ContainsAny(file, "$:") {
				file = filepath.Join(filepath.Dir(http.File), file)
			}
			files = append(files, file)
		}
		if len(files) > 0 {
			break
		}
	}
	return files
}

// serverNames returns the plain host names of a server block, in lower case.
func serverNames(block []Directive) []string {
	var names []string
	for _, d := range block {
		if d.Name != "server_name" {
			continue
		}
		for _, a := range d.Args {
			if name := strings.ToLower(a); hostPattern.MatchString(name) {
				names = append(names, name)
			}
		}
	}
	return names
}

// listens returns the TCP addresses a server block listens on. Without a
// listen directive nginx, run as root, listens on *:80.
func listens(block []Directive) []listenAddr {
	// "ssl on;" turns TLS on for every listen, up to nginx 1.25.0.
	all := slices.ContainsFunc(block, func(d Directive) bool { return d.Name == "ssl" && slices.Equal(d.Args, []string{"on"}) })
	var out []listenAddr
	found := false
	for _, d := range block {
		if d.Name != "listen" || len(d.Args) == 0 {
			continue
		}
		found = true
		if strings.HasPrefix(d.Args[0], "unix:") || slices.Contains(d.Args[1:], "quic") {
			continue
		}
		l := parseListen(d.Args[0])
		l.ssl = all || slices.Contains(d.Args[1:], "ssl")
		out = append(out, l)
	}
	if !found {
		out = append(out, listenAddr{host: "0.0.0.0", port: httpPort, ssl: all})
	}
	return out
}

// parseListen splits a listen address, filling in the wildcard address and
// port 80 as nginx does.
func parseListen(addr string) listenAddr {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		if strings.Trim(addr, "0123456789") == "" {
			host, port = "*", addr
		} else {
			host, port = strings.Trim(addr, "[]"), httpPort
		}
	}
	if host == "*" {
		host = "0.0.0.0"
	}
	return listenAddr{host: host, port: port}
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// answersHTTPS reports whether the block serves HTTPS on a port 443 that
// other hosts can reach.
func answersHTTPS(block []Directive, tlsSockets map[listenAddr]bool) bool {
	return slices.ContainsFunc(listens(block), func(l listenAddr) bool {
		return l.port == httpsPort && !isLoopback(l.host) && tlsSockets[listenAddr{host: l.host, port: l.port}]
	})
}

// answersHTTP reports whether the block serves plain HTTP on a port 80 that
// other hosts can reach.
func answersHTTP(block []Directive, tlsSockets map[listenAddr]bool) bool {
	return slices.ContainsFunc(listens(block), func(l listenAddr) bool {
		return l.port == httpPort && !isLoopback(l.host) && !tlsSockets[listenAddr{host: l.host, port: l.port}]
	})
}

// redirectsTo reports whether a return or rewrite anywhere in block targets a
// URL with the scheme.
func redirectsTo(block []Directive, scheme string) bool {
	found := false
	walk(block, func(d *Directive) {
		if d.Name != "return" && d.Name != "rewrite" {
			return
		}
		found = found || slices.ContainsFunc(d.Args, func(a string) bool {
			got, _, isURL := strings.Cut(a, "://")
			return isURL && got == scheme
		})
	})
	return found
}

// refuses reports whether the block answers every request with an error or
// drops it, by a return at server level.
func refuses(block []Directive) bool {
	return slices.ContainsFunc(block, func(d Directive) bool {
		return d.Name == "return" && len(d.Args) > 0 && len(d.Args[0]) == 3 && (d.Args[0][0] == '4' || d.Args[0][0] == '5')
	})
}

func rejectsHandshake(block []Directive) bool {
	return slices.ContainsFunc(block, func(d Directive) bool {
		return d.Name == "ssl_reject_handshake" && slices.Equal(d.Args, []string{"on"})
	})
}

// proxySigns lists what in the config suggests a TLS-terminating proxy in
// front of the HTTP server blocks. Each sign is listed once.
func proxySigns(config []Directive) []string {
	var signs []string
	walk(config, func(d *Directive) {
		for _, sign := range directiveSigns(d) {
			if !slices.Contains(signs, sign) {
				signs = append(signs, sign)
			}
		}
	})
	return signs
}

// directiveSigns lists the signs of a proxy that one directive holds.
func directiveSigns(d *Directive) []string {
	var signs []string
	switch d.Name {
	case "set_real_ip_from", "real_ip_header":
		signs = append(signs, d.Name+" is set")
	case "listen":
		if slices.Contains(d.Args, "proxy_protocol") {
			signs = append(signs, "a listen expects the PROXY protocol")
		}
	case "proxy_pass", "server":
		if len(d.Args) > 0 && d.Block == nil && isOwnHTTP(d.Args[0]) {
			signs = append(signs, "nginx proxies to its own port 80")
		}
	}
	if isOwnGuard(d) {
		return signs
	}
	for _, v := range []string{"http_x_forwarded_proto", "http_x_forwarded_ssl", "http_cf_visitor", "http_cloudfront_forwarded_proto"} {
		if slices.ContainsFunc(d.Args, func(a string) bool { return strings.Contains(strings.ToLower(a), v) }) {
			signs = append(signs, "$"+v+" is used")
		}
	}
	return signs
}

// isOwnGuard reports whether d is the header check themis writes itself,
// which is no sign of a proxy.
func isOwnGuard(d *Directive) bool {
	return d.Name == "if" && len(d.Block) == 1 && d.Block[0].Name == "set" &&
		len(d.Block[0].Args) > 0 && d.Block[0].Args[0] == guardVariable
}

// isOwnHTTP reports whether a proxy_pass or upstream server target is port 80
// of this host.
func isOwnHTTP(target string) bool {
	scheme, addr, isURL := strings.Cut(target, "://")
	if !isURL {
		addr = target
	} else if scheme != "http" {
		return false
	}
	addr, _, _ = strings.Cut(addr, "/")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Only proxy_pass with a scheme has a default port worth matching.
		return isURL && isLoopback(strings.Trim(addr, "[]"))
	}
	return port == httpPort && isLoopback(host)
}

// Rewrite returns content, the text of file, with a redirect added at the top
// of each reported server block in that file, and the changes made. Requests
// for other names, over HTTPS, and for ACME HTTP-01 challenges are not
// redirected. Pure — no I/O.
func (r RedirectReport) Rewrite(file, content string) (string, []Change, error) { //nolint:gocritic // value receiver, see Compliant
	var edits []edit
	next := nextMark(content)
	for i := range r.Redirects {
		s := &r.Redirects[i].Server
		if s.File != file {
			continue
		}
		at := s.Body
		if s.Start < 0 || at <= s.Start || at > len(content) || content[at-1] != '{' || !strings.HasPrefix(content[s.Start:at], "server") {
			return "", nil, staleError(file)
		}
		text := redirectBlock(r.Redirects[i].Names, next)
		next++
		if needsNewline(content, at) {
			text += "\n"
		}
		edits = append(edits, edit{text, at, at})
	}
	updated, changes := applyEdits(content, edits)
	return updated, changes, nil
}

// redirectBlock is the config text added to a server block. The server name,
// scheme and path are matched in one variable, because nginx's "if" cannot
// combine conditions. A request that a proxy marks as received over HTTPS is
// not redirected, since that would loop.
func redirectBlock(names []string, n int) string {
	var b strings.Builder
	b.WriteString("\n\t# themis: redirect HTTP to HTTPS, except ACME challenges " + mark(n))
	b.WriteString("\n\tset " + guardVariable + " \"$scheme:$host$uri\";")
	b.WriteString("\n\tif ($http_x_forwarded_proto ~* \"^https\") {\n\t\tset " + guardVariable + " \"\";\n\t}")
	for len(names) > 0 {
		var group []string
		size := 0
		for len(names) > 0 && (size == 0 || size+len(names[0]) <= maxPatternNames) {
			size += len(names[0]) + 1
			group = append(group, regexp.QuoteMeta(names[0]))
			names = names[1:]
		}
		b.WriteString("\n\tif (" + guardVariable + " ~ \"" + guardOpen + strings.Join(group, "|") + guardClose + "(?!\\.well-known/acme-challenge/)\") {")
		b.WriteString("\n\t\treturn 301 https://$host$request_uri;\n\t}")
	}
	return b.String()
}
