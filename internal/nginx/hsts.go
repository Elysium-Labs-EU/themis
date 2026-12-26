package nginx

import (
	"maps"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// HSTSMaxAge is how long, in seconds, a browser keeps the policy. It is short,
// so that a mistake expires quickly.
const HSTSMaxAge = "300"

// hstsHeader is sent through a map that gives a value only over HTTPS, for the
// listed names, and when the application did not send the header itself. So it
// can sit in any block without reaching other sites.
var hstsHeader = securityHeader{name: "Strict-Transport-Security", variable: "$themis_hsts"}

const hstsSource = `"$https:$host:$upstream_http_strict_transport_security"`

// HSTSReport says what must change for every HTTPS site that redirects plain
// HTTP to send Strict-Transport-Security.
type HSTSReport struct {
	// Skipped names each HTTPS site that cannot get the header yet, with the
	// reason. A site that already sends one is not listed.
	Skipped []string
	blocks  []headerBlock
	names   []string  // names the map does not list yet, sorted
	hsts    Directive // the map themis added earlier, zero if none
	http    Directive
}

// Compliant reports whether nothing needs to change.
func (r HSTSReport) Compliant() bool { //nolint:gocritic // value receiver: called on a returned value
	return len(r.blocks) == 0 && len(r.names) == 0
}

// Files lists the files Rewrite changes.
func (r HSTSReport) Files() []string { //nolint:gocritic // value receiver, see Compliant
	var files []string
	for i := range r.blocks {
		files = append(files, r.blocks[i].block.File)
	}
	if len(r.names) > 0 {
		files = append(files, r.mapFile())
	}
	slices.Sort(files)
	return slices.Compact(files)
}

func (r *HSTSReport) mapFile() string {
	if r.hsts.Body > 0 {
		return r.hsts.File
	}
	return r.http.File
}

// AssessHSTS finds where Strict-Transport-Security is missing. Only a name
// with a good certificate, whose plain HTTP requests are redirected to HTTPS,
// gets it: a browser holding the policy refuses HTTP and certificate errors.
// A header already set, with any value, is left alone. Pure apart from check.
func AssessHSTS(config []Directive, check CertCheck) HSTSReport {
	http, servers := httpServers(config)
	tlsSockets := socketsWithTLS(servers)
	eligible := map[string]bool{}
	report := HSTSReport{http: http}
	secure := httpsNames(&http, servers, tlsSockets, check)
	listed := listedNames(&report, &http)
	for _, name := range slices.Sorted(maps.Keys(secure)) {
		var reasons []string
		switch {
		case secure[name] != "":
			reasons = []string{"certificate: " + secure[name]}
		default:
			if bad := badCertificate(&http, servers, tlsSockets, name, check); bad != nil {
				reasons = []string{"no good certificate in the TLS server block at " + at(bad)}
				break
			}
			reasons = redirectBlockers(servers, tlsSockets, name)
		}
		switch {
		case len(reasons) == 0:
			eligible[name] = true
		case !sendsHSTS(&http, servers, tlsSockets, listed, name):
			report.Skipped = append(report.Skipped, name+": "+strings.Join(reasons, ", "))
		}
	}
	if len(eligible) == 0 {
		return report
	}

	c := headerCollector{headers: []securityHeader{hstsHeader}, seen: map[position]int{}}
	root := AddHeaders(http.Block, nil)
	rootUsed := false
	for i := range servers {
		s := &servers[i]
		if !answersHTTPS(s.Block, tlsSockets) || !slices.ContainsFunc(serverNames(s.Block), func(n string) bool { return eligible[n] }) {
			continue
		}
		rootUsed = rootUsed || AddHeaders(s.Block, nil) == nil
		c.visit(s, root)
	}
	if rootUsed {
		c.require(&report.http, root, nil)
	}
	// An operator's own policy may last far longer than ours, so it is not
	// copied into a block that dropped it.
	report.blocks = slices.DeleteFunc(c.blocks, func(b headerBlock) bool {
		return !strings.Contains(b.lines[hstsHeader.name], hstsHeader.variable)
	})
	if !usesHSTSVariable(config, report.blocks) {
		return report // every site already has a value of the operator's own
	}

	for _, name := range slices.Sorted(maps.Keys(eligible)) {
		if !listed[hstsKey(name)] {
			report.names = append(report.names, name)
		}
	}
	return report
}

func usesHSTSVariable(config []Directive, blocks []headerBlock) bool {
	used := slices.ContainsFunc(blocks, func(b headerBlock) bool {
		return strings.Contains(b.lines[hstsHeader.name], hstsHeader.variable)
	})
	walk(config, func(d *Directive) {
		used = used || (d.Name == "add_header" && slices.Contains(d.Args, hstsHeader.variable))
	})
	return used
}

// hstsKey is the map key of an HTTPS request for name that the application did
// not answer with the header. It is a regex because nginx hashes literal keys,
// and a long host name does not fit the default map_hash_bucket_size.
func hstsKey(name string) string { return "~^on:" + regexp.QuoteMeta(name) + ":$" }

// badCertificate returns a server block that can answer a TLS request for name,
// on any port or address, without a good certificate for it, or nil. The
// policy covers them all. On each socket a block naming name exactly wins
// over one matching it by wildcard. Regex names are not matched.
func badCertificate(http *Directive, servers []Directive, tlsSockets map[listenAddr]bool, name string, check CertCheck) *Directive {
	named := map[listenAddr]bool{}
	for i := range servers {
		if slices.Contains(serverNames(servers[i].Block), name) {
			for _, at := range tlsListens(servers[i].Block, tlsSockets) {
				named[at] = true
			}
		}
	}
	for i := range servers {
		block := servers[i].Block
		sockets := tlsListens(block, tlsSockets)
		answers := len(sockets) > 0 && (slices.Contains(serverNames(block), name) ||
			(matchesWildcard(block, name) && slices.ContainsFunc(sockets, func(at listenAddr) bool { return !named[at] })))
		if answers && (rejectsHandshake(block) || certProblem(certFiles(http, block), name, check) != "") {
			return &servers[i]
		}
	}
	return nil
}

// at names the place of d as file:line.
func at(d *Directive) string { return d.File + ":" + strconv.Itoa(d.Line) }

// listenFor returns the statement that makes server listen on socket: its
// listen directive, or the block itself when it has none.
func listenFor(server *Directive, socket listenAddr) *Directive {
	for i := range server.Block {
		d := &server.Block[i]
		if d.Name != "listen" || len(d.Args) == 0 {
			continue
		}
		if l := parseListen(d.Args[0]); l.host == socket.host && l.port == socket.port {
			return d
		}
	}
	return server
}

// tlsListens returns the sockets of the block that other hosts reach over TLS.
func tlsListens(block []Directive, tlsSockets map[listenAddr]bool) []listenAddr {
	var sockets []listenAddr
	for _, l := range listens(block) {
		at := listenAddr{host: l.host, port: l.port}
		if !isLoopback(l.host) && tlsSockets[at] {
			sockets = append(sockets, at)
		}
	}
	return sockets
}

// matchesWildcard reports whether a server_name of the form ".a.com",
// "*.a.com" or "a.*" covers name.
func matchesWildcard(block []Directive, name string) bool {
	return slices.ContainsFunc(block, func(d Directive) bool {
		return d.Name == "server_name" && slices.ContainsFunc(d.Args, func(pattern string) bool {
			pattern = strings.ToLower(pattern)
			switch {
			case strings.HasPrefix(pattern, "."):
				return name == pattern[1:] || strings.HasSuffix(name, pattern)
			case strings.HasPrefix(pattern, "*."):
				return strings.HasSuffix(name, pattern[1:])
			case strings.HasSuffix(pattern, ".*"):
				return strings.HasPrefix(name, pattern[:len(pattern)-1])
			default:
				return false
			}
		})
	})
}

// listedNames returns the keys of the map themis added earlier, and records
// that map in report.
func listedNames(report *HSTSReport, http *Directive) map[string]bool {
	listed := map[string]bool{}
	for _, d := range http.Block {
		if d.Name == "map" && len(d.Args) == 2 && d.Args[1] == hstsHeader.variable {
			report.hsts = d
			for _, entry := range d.Block {
				listed[entry.Name] = true
			}
		}
	}
	return listed
}

// sendsHSTS reports whether an HTTPS block naming name already sends the
// header somewhere: a value of the operator's own, or ours with name in the
// map.
func sendsHSTS(http *Directive, servers []Directive, tlsSockets map[listenAddr]bool, listed map[string]bool, name string) bool {
	ours := listed[hstsKey(name)]
	sends := func(d *Directive) bool {
		return d.Name == "add_header" && len(d.Args) > 0 && strings.EqualFold(d.Args[0], hstsHeader.name) &&
			(ours || !slices.Contains(d.Args, hstsHeader.variable))
	}
	root := AddHeaders(http.Block, nil)
	return slices.ContainsFunc(servers, func(s Directive) bool {
		if !answersHTTPS(s.Block, tlsSockets) || !slices.Contains(serverNames(s.Block), name) {
			return false
		}
		found := false
		visit := func(d *Directive) { found = found || sends(d) }
		walk(s.Block, visit)
		if AddHeaders(s.Block, nil) == nil {
			walk(root, visit)
		}
		return found
	})
}

// redirectBlockers says why plain HTTP requests for name are not all sent to
// HTTPS. They must be on every socket that other hosts can reach, port 80
// being one of them: a browser holding the policy upgrades requests to any
// port. On each socket the blocks naming name must redirect, or, when none
// does, every block there. It returns nothing when the redirect is in place.
func redirectBlockers(servers []Directive, tlsSockets map[listenAddr]bool, name string) []string {
	sockets := map[listenAddr][]Directive{}
	onHTTPPort := false
	for i := range servers {
		for _, l := range listens(servers[i].Block) {
			at := listenAddr{host: l.host, port: l.port}
			if !isLoopback(l.host) && !tlsSockets[at] {
				sockets[at] = append(sockets[at], servers[i])
				onHTTPPort = onHTTPPort || at.port == httpPort
			}
		}
	}
	if !onHTTPPort {
		return []string{"nothing redirects it from port " + httpPort}
	}
	var reasons []string
	for socket, blocks := range sockets {
		named := slices.DeleteFunc(slices.Clone(blocks), func(s Directive) bool { return !slices.Contains(serverNames(s.Block), name) })
		if len(named) > 0 {
			blocks = named
		}
		for i := range blocks {
			if !redirectsAll(blocks[i].Block, name) {
				reasons = append(reasons, "plain HTTP on "+net.JoinHostPort(socket.host, socket.port)+" is not redirected (listen at "+at(listenFor(&blocks[i], socket))+")")
			}
		}
	}
	slices.Sort(reasons)
	return slices.Compact(reasons)
}

// redirectsAll reports whether the block sends every request for name to
// HTTPS: by a statement at server level or in an "if" on the host or scheme,
// or by "location /" when every other location redirects too. ACME challenges
// may stay on HTTP.
func redirectsAll(block []Directive, name string) bool {
	for _, d := range block {
		switch {
		case d.Name == "if" && coversName(d.Args, name) && slices.ContainsFunc(d.Block, isHTTPSRedirect), isHTTPSRedirect(d):
			return true
		case servesContent(d), d.Name == "if" && slices.ContainsFunc(d.Block, servesContent):
			return false // it answers some request before any redirect does
		}
	}
	root := false
	for _, d := range block {
		if d.Name != "location" || len(d.Args) == 0 || strings.HasPrefix(d.Args[len(d.Args)-1], "/.well-known/acme-challenge") {
			continue
		}
		nested := slices.ContainsFunc(d.Block, func(c Directive) bool { return c.Name == "location" })
		if nested || !slices.ContainsFunc(d.Block, isHTTPSRedirect) {
			return false
		}
		root = root || slices.Equal(d.Args, []string{"/"})
	}
	return root
}

func isHTTPSRedirect(d Directive) bool { //nolint:gocritic // signature of slices.ContainsFunc
	switch {
	case d.Name == "return" && len(d.Args) > 0:
		return strings.HasPrefix(d.Args[len(d.Args)-1], "https://")
	case d.Name == "rewrite" && len(d.Args) > 1:
		return (d.Args[0] == "^" || d.Args[0] == "^(.*)$") && strings.HasPrefix(d.Args[1], "https://")
	default:
		return false
	}
}

// servesContent reports whether d is a return that answers with something
// other than a redirect to HTTPS or an error.
func servesContent(d Directive) bool { //nolint:gocritic // signature of slices.ContainsFunc
	if d.Name != "return" || len(d.Args) == 0 || isHTTPSRedirect(d) {
		return false
	}
	code := d.Args[0]
	return len(code) != 3 || (code[0] != '4' && code[0] != '5')
}

// coversName reports whether the condition of an "if" holds for plain HTTP
// requests for name. Only the forms certbot and themis write, and a test of
// the scheme, are understood.
func coversName(condition []string, name string) bool {
	text := strings.Trim(strings.Join(condition, " "), "()")
	switch {
	case strings.HasPrefix(text, "$host = "), strings.HasPrefix(text, "$http_host = "):
		_, host, _ := strings.Cut(text, "= ")
		return strings.EqualFold(host, name)
	case text == "$scheme = http", text == "$scheme != https":
		return true
	case strings.HasPrefix(text, guardVariable+" ~ "):
		_, names, ok := strings.Cut(text, "^http:(?:")
		names, _, closed := strings.Cut(names, ")/")
		return ok && closed && slices.Contains(strings.Split(names, "|"), regexp.QuoteMeta(name))
	default:
		return false
	}
}

// Rewrite returns content, the text of file, with the missing statements
// added, and the changes made. Pure — no I/O.
func (r HSTSReport) Rewrite(file, content string) (string, []Change, error) { //nolint:gocritic // value receiver, see Compliant
	added := map[int][]string{}
	if len(r.names) > 0 && r.mapFile() == file {
		var entries []string
		for _, name := range r.names {
			entries = append(entries, `"`+hstsKey(name)+`" "max-age=`+HSTSMaxAge+`";`)
		}
		if r.hsts.Body > 0 {
			added[r.hsts.Body] = entries
		} else {
			lines := []string{"map " + hstsSource + " " + hstsHeader.variable + " {"}
			for _, e := range entries {
				lines = append(lines, "\t"+e)
			}
			added[r.http.Body] = append(lines, "}")
		}
	}
	addBlockLines(added, r.blocks, []securityHeader{hstsHeader}, file)
	return insertAll(file, content, added)
}
