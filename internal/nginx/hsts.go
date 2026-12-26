package nginx

import (
	"maps"
	"regexp"
	"slices"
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
	blocks []headerBlock
	names  []string  // names the map does not list yet, sorted
	hsts   Directive // the map themis added earlier, zero if none
	http   Directive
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
	for name, problem := range httpsNames(&http, servers, tlsSockets, check) {
		if problem == "" && everyCertificateGood(&http, servers, tlsSockets, name, check) && redirectInPlace(servers, tlsSockets, name) {
			eligible[name] = true
		}
	}
	report := HSTSReport{http: http}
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

	listed := map[string]bool{}
	for _, d := range http.Block {
		if d.Name == "map" && len(d.Args) == 2 && d.Args[1] == hstsHeader.variable {
			report.hsts = d
			for _, entry := range d.Block {
				listed[entry.Name] = true
			}
		}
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
// not answer with the header.
func hstsKey(name string) string { return "on:" + name + ":" }

// everyCertificateGood reports whether every server block that names name and
// terminates TLS, on any port or address, has a good certificate for it. The
// policy covers them all.
func everyCertificateGood(http *Directive, servers []Directive, tlsSockets map[listenAddr]bool, name string, check CertCheck) bool {
	for i := range servers {
		block := servers[i].Block
		terminates := slices.ContainsFunc(listens(block), func(l listenAddr) bool {
			return !isLoopback(l.host) && tlsSockets[listenAddr{host: l.host, port: l.port}]
		})
		if terminates && slices.Contains(serverNames(block), name) &&
			(rejectsHandshake(block) || certProblem(certFiles(http, block), name, check) != "") {
			return false
		}
	}
	return true
}

// redirectInPlace reports whether plain HTTP requests for name are sent to
// HTTPS on every socket that other hosts can reach, port 80 being one of them.
// A browser holding the policy upgrades requests to any port. On each socket
// the blocks naming name must redirect, or, when none does, every block there.
func redirectInPlace(servers []Directive, tlsSockets map[listenAddr]bool, name string) bool {
	sockets := map[listenAddr][]Directive{}
	for i := range servers {
		for _, l := range listens(servers[i].Block) {
			at := listenAddr{host: l.host, port: l.port}
			if !isLoopback(l.host) && !tlsSockets[at] {
				sockets[at] = append(sockets[at], servers[i])
			}
		}
	}
	onHTTPPort := false
	for at, blocks := range sockets {
		onHTTPPort = onHTTPPort || at.port == httpPort
		named := slices.DeleteFunc(slices.Clone(blocks), func(s Directive) bool { return !slices.Contains(serverNames(s.Block), name) })
		if len(named) > 0 {
			blocks = named
		}
		if slices.ContainsFunc(blocks, func(s Directive) bool { return !redirectsAll(s.Block, name) }) {
			return false
		}
	}
	return onHTTPPort
}

// redirectsAll reports whether the block sends every request for name to
// HTTPS: by a statement at server level or in an "if" on the host or scheme,
// or by "location /" when every other location redirects too. ACME challenges
// may stay on HTTP.
func redirectsAll(block []Directive, name string) bool {
	if slices.ContainsFunc(block, func(d Directive) bool {
		if d.Name == "if" {
			return coversName(d.Args, name) && slices.ContainsFunc(d.Block, isHTTPSRedirect)
		}
		return isHTTPSRedirect(d)
	}) {
		return true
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
