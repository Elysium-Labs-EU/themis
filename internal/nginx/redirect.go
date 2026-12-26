package nginx

import (
	"cmp"
	"net"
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
	// Proxy holds the signs that something in front of nginx terminates TLS
	// and connects over HTTP. A redirect would then loop.
	Proxy []string
}

// Compliant reports whether nothing needs to change.
func (r RedirectReport) Compliant() bool { return len(r.Redirects) == 0 }

// Files lists the files Rewrite changes, each once.
func (r RedirectReport) Files() []string {
	var files []string
	for i := range r.Redirects {
		files = append(files, r.Redirects[i].Server.File)
	}
	slices.Sort(files)
	return slices.Compact(files)
}

// listenAddr is one listen directive of a server block.
type listenAddr struct {
	host, port string
	ssl        bool
}

// AssessRedirect finds the server blocks that answer over plain HTTP, on
// port 80, for a name that another server block, or the same one, serves over
// HTTPS on port 443. A block that already redirects to HTTPS, or that only
// refuses requests, is left alone. Pure — no I/O.
func AssessRedirect(config []Directive) RedirectReport {
	var servers []Directive
	for _, d := range config {
		if d.Name != "http" {
			continue
		}
		for _, child := range d.Block {
			if child.Name == "server" && child.Block != nil {
				servers = append(servers, child)
			}
		}
	}

	tlsSockets := map[listenAddr]bool{}
	for i := range servers {
		for _, l := range listens(servers[i].Block) {
			if l.ssl {
				tlsSockets[listenAddr{host: l.host, port: l.port}] = true
			}
		}
	}
	secure := httpsNames(servers, tlsSockets)

	var report RedirectReport
	seen := map[position]bool{}
	for i := range servers {
		s := &servers[i]
		at := position{s.File, s.Start}
		if seen[at] || !answersHTTP(s.Block, tlsSockets) || redirectsToHTTPS(s.Block) || refuses(s.Block) {
			continue
		}
		names := slices.DeleteFunc(serverNames(s.Block), func(n string) bool { return !secure[n] })
		if len(names) == 0 {
			continue
		}
		seen[at] = true
		slices.Sort(names)
		report.Redirects = append(report.Redirects, Redirect{Server: *s, Names: slices.Compact(names)})
	}
	if len(report.Redirects) > 0 {
		report.Proxy = proxySigns(config)
	}
	return report
}

// httpsNames are the names that a reachable server block serves on port 443.
// A block that refuses requests, or sends them back to HTTP, does not count.
func httpsNames(servers []Directive, tlsSockets map[listenAddr]bool) map[string]bool {
	names := map[string]bool{}
	for i := range servers {
		block := servers[i].Block
		serves := slices.ContainsFunc(listens(block), func(l listenAddr) bool {
			return l.port == httpsPort && !isLoopback(l.host) && tlsSockets[listenAddr{host: l.host, port: l.port}]
		})
		if !serves || refuses(block) || redirectsTo(block, "http://") || rejectsHandshake(block) {
			continue
		}
		for _, n := range serverNames(block) {
			names[n] = true
		}
	}
	return names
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

// answersHTTP reports whether the block serves plain HTTP on a port 80 that
// other hosts can reach.
func answersHTTP(block []Directive, tlsSockets map[listenAddr]bool) bool {
	return slices.ContainsFunc(listens(block), func(l listenAddr) bool {
		return l.port == httpPort && !isLoopback(l.host) && !tlsSockets[listenAddr{host: l.host, port: l.port}]
	})
}

// redirectsToHTTPS reports whether the block already sends some request to
// HTTPS. A hand-written redirect is not second-guessed, whatever its
// condition.
func redirectsToHTTPS(block []Directive) bool { return redirectsTo(block, "https://") }

// redirectsTo reports whether a return or rewrite anywhere in block targets a
// URL with the scheme.
func redirectsTo(block []Directive, scheme string) bool {
	found := false
	walk(block, func(d *Directive) {
		if d.Name != "return" && d.Name != "rewrite" {
			return
		}
		found = found || slices.ContainsFunc(d.Args, func(a string) bool { return strings.HasPrefix(a, scheme) })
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
	add := func(sign string) {
		if !slices.Contains(signs, sign) {
			signs = append(signs, sign)
		}
	}
	walk(config, func(d *Directive) {
		switch d.Name {
		case "set_real_ip_from", "real_ip_header":
			add(d.Name + " is set")
		case "listen":
			if slices.Contains(d.Args, "proxy_protocol") {
				add("a listen expects the PROXY protocol")
			}
		case "proxy_pass", "server":
			if len(d.Args) > 0 && d.Block == nil && isOwnHTTP(d.Args[0]) {
				add("nginx proxies to its own port 80")
			}
		}
		for _, a := range d.Args {
			lower := strings.ToLower(a)
			for _, v := range []string{"http_x_forwarded_proto", "http_x_forwarded_ssl", "http_cf_visitor", "http_cloudfront_forwarded_proto"} {
				if strings.Contains(lower, v) {
					add("$" + v + " is used")
				}
			}
		}
	})
	return signs
}

// isOwnHTTP reports whether a proxy_pass or upstream server target is port 80
// of this host.
func isOwnHTTP(target string) bool {
	addr, scheme := strings.CutPrefix(target, "http://")
	addr, _, _ = strings.Cut(addr, "/")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		// Only proxy_pass with a scheme has a default port worth matching.
		return scheme && isLoopback(strings.Trim(addr, "[]"))
	}
	return port == httpPort && isLoopback(host)
}

// Rewrite returns content, the text of file, with a redirect added at the top
// of each reported server block in that file. Requests for other names, over
// HTTPS, and for ACME HTTP-01 challenges are not redirected. Pure — no I/O.
func (r RedirectReport) Rewrite(file, content string) (string, error) {
	var edits []edit
	for i := range r.Redirects {
		s := &r.Redirects[i].Server
		if s.File != file {
			continue
		}
		at := s.Body
		if s.Start < 0 || at <= s.Start || at > len(content) || content[at-1] != '{' || !strings.HasPrefix(content[s.Start:at], "server") {
			return "", staleError(file)
		}
		text := redirectBlock(r.Redirects[i].Names)
		if at == len(content) || content[at] != '\n' {
			text += "\n"
		}
		edits = append(edits, edit{text, at, at})
	}
	// Back to front, so earlier offsets stay valid.
	slices.SortFunc(edits, func(a, b edit) int { return cmp.Compare(b.start, a.start) })
	for _, e := range edits {
		content = content[:e.start] + e.text + content[e.end:]
	}
	return content, nil
}

// redirectBlock is the config text added to a server block. The server name,
// scheme and path are matched in one variable, because nginx's "if" cannot
// combine conditions.
func redirectBlock(names []string) string {
	var b strings.Builder
	b.WriteString("\n\t# themis: redirect HTTP to HTTPS, except ACME challenges")
	b.WriteString("\n\tset $themis_https \"$scheme:$host$uri\";")
	for len(names) > 0 {
		var group []string
		size := 0
		for len(names) > 0 && (size == 0 || size+len(names[0]) <= maxPatternNames) {
			size += len(names[0]) + 1
			group = append(group, regexp.QuoteMeta(names[0]))
			names = names[1:]
		}
		b.WriteString("\n\tif ($themis_https ~ \"^http:(?:" + strings.Join(group, "|") + ")/(?!\\.well-known/acme-challenge/)\") {")
		b.WriteString("\n\t\treturn 301 https://$host$request_uri;\n\t}")
	}
	return b.String()
}
