package nginx

import (
	"maps"
	"slices"
	"strings"
)

// securityHeader is one baseline header. The fix sends it through a map on
// the upstream response, so a value set by a proxied application stays: an
// empty value makes nginx send nothing.
type securityHeader struct {
	name, upstream, variable, value string
}

var securityHeaders = [...]securityHeader{
	{"X-Content-Type-Options", "$upstream_http_x_content_type_options", "$themis_x_content_type_options", "nosniff"},
	{"X-Frame-Options", "$upstream_http_x_frame_options", "$themis_x_frame_options", "SAMEORIGIN"},
	{"Referrer-Policy", "$upstream_http_referrer_policy", "$themis_referrer_policy", "strict-origin-when-cross-origin"},
}

// headerBlock is a block that misses some of the headers.
type headerBlock struct {
	lines map[string]string // header name to the add_header statement
	block Directive
}

// HeadersReport says which blocks must get add_header statements so that
// every response of the http context carries the baseline security headers.
// A header that is already set, with any value, is left alone.
type HeadersReport struct {
	blocks []headerBlock
	maps   []securityHeader // maps the added statements need
	http   Directive
}

// Compliant reports whether nothing needs to change.
func (r HeadersReport) Compliant() bool { //nolint:gocritic // value receiver: called on a returned value
	return len(r.blocks) == 0
}

// Files lists the files Rewrite changes.
func (r HeadersReport) Files() []string { //nolint:gocritic // value receiver, see Compliant
	var files []string
	for i := range r.blocks {
		files = append(files, r.blocks[i].block.File)
	}
	if len(r.maps) > 0 {
		files = append(files, r.http.File)
	}
	slices.Sort(files)
	return slices.Compact(files)
}

// AssessHeaders inspects the add_header statements of the http context. A
// block with any add_header of its own inherits none, so each such block
// needs every header itself. It reports nothing when there is no server.
func AssessHeaders(config []Directive) HeadersReport {
	var report HeadersReport
	for _, d := range config {
		if d.Name == "http" {
			report.http = d
		}
	}

	c := headerCollector{headers: securityHeaders[:], seen: map[position]int{}}
	root := AddHeaders(report.http.Block, nil)
	rootUsed := false
	for j := range report.http.Block {
		server := &report.http.Block[j]
		if server.Name != "server" || server.Block == nil {
			continue
		}
		rootUsed = rootUsed || AddHeaders(server.Block, nil) == nil
		c.visit(server, root)
	}
	if rootUsed {
		c.require(&report.http, root, nil)
	}
	report.blocks = c.blocks
	report.maps = missingMaps(report.http.Block, c.blocks)
	return report
}

type headerCollector struct {
	seen    map[position]int // index in blocks
	headers []securityHeader // the headers each block needs
	blocks  []headerBlock
}

// visit checks a server, location or if block and those nested in it.
// enclosing holds the add_header statements of all enclosing blocks,
// outermost first, to copy an operator's value from the nearest one.
func (c *headerCollector) visit(d *Directive, enclosing []Directive) {
	own := AddHeaders(d.Block, nil)
	if own != nil {
		c.require(d, own, enclosing)
		enclosing = append(slices.Clip(enclosing), own...)
	}
	for i := range d.Block {
		child := &d.Block[i]
		if child.Block != nil && (child.Name == "location" || child.Name == "if") {
			c.visit(child, enclosing)
		}
	}
}

// require records the headers d misses, given the add_header statements in
// effect in it.
func (c *headerCollector) require(d *Directive, effective, enclosing []Directive) {
	lines := map[string]string{}
	for _, h := range c.headers {
		if headerNamed(effective, h.name) != nil {
			continue
		}
		lines[h.name] = headerLines(h, headerNamed(enclosing, h.name))
	}
	if len(lines) == 0 {
		return
	}
	at := position{d.File, d.Start}
	i, ok := c.seen[at]
	if !ok {
		c.seen[at] = len(c.blocks)
		c.blocks = append(c.blocks, headerBlock{block: *d, lines: lines})
		return
	}
	// One block reached twice through include: where the two places disagree
	// on a value, the default is the one that suits both.
	for _, h := range c.headers {
		if line, found := lines[h.name]; found && c.blocks[i].lines[h.name] != line {
			c.blocks[i].lines[h.name] = headerLines(h, nil)
		}
	}
}

// headerNamed returns the last statement in headers that sets name, or nil.
// headers is ordered outermost first, so that is the nearest one.
func headerNamed(headers []Directive, name string) *Directive {
	for _, h := range slices.Backward(headers) {
		if len(h.Args) > 0 && strings.EqualFold(h.Args[0], name) {
			return &h
		}
	}
	return nil
}

// headerLines renders the statement that sets h: a copy of the operator's
// own from an enclosing block, or the default when inherited is nil.
func headerLines(h securityHeader, inherited *Directive) string {
	if inherited == nil {
		return "add_header " + h.name + " " + h.variable + " always;"
	}
	words := []string{"add_header"}
	for _, arg := range inherited.Args {
		words = append(words, quoteArg(arg))
	}
	return strings.Join(words, " ") + ";"
}

// quoteArg writes arg as one word of an nginx statement.
func quoteArg(arg string) string {
	if arg != "" && !strings.ContainsAny(arg, " \t\r\n;{}\"'#") {
		return arg
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(arg) + `"`
}

// missingMaps returns the maps the added statements use that the http block
// does not define yet.
func missingMaps(http []Directive, blocks []headerBlock) []securityHeader {
	var maps []securityHeader
	for _, h := range securityHeaders {
		used := slices.ContainsFunc(blocks, func(b headerBlock) bool { return strings.Contains(b.lines[h.name], h.variable) })
		defined := slices.ContainsFunc(http, func(d Directive) bool {
			return d.Name == "map" && len(d.Args) == 2 && d.Args[1] == h.variable
		})
		if used && !defined {
			maps = append(maps, h)
		}
	}
	return maps
}

// Rewrite returns content, the text of file, with the missing statements
// added at the top of each block of that file, and the changes made. Pure —
// no I/O.
func (r HeadersReport) Rewrite(file, content string) (string, []Change, error) { //nolint:gocritic // value receiver, see Compliant
	return insertAll(file, content, r.additions(file))
}

// insertAll inserts the lines of added, keyed by the offset just past a "{",
// into content, the text of file.
func insertAll(file, content string, added map[int][]string) (string, []Change, error) {
	edits := make([]edit, 0, len(added))
	next := nextMark(content)
	for _, body := range slices.Sorted(maps.Keys(added)) {
		e, ok := insertion(content, body, added[body], next)
		if !ok {
			return "", nil, staleError(file)
		}
		next++
		edits = append(edits, e)
	}
	updated, changes := applyEdits(content, edits)
	return updated, changes, nil
}

// additions maps the offset just past a "{" in file to the lines to add
// there.
func (r HeadersReport) additions(file string) map[int][]string { //nolint:gocritic // value receiver, see Compliant
	added := map[int][]string{}
	if r.http.File == file {
		for _, h := range r.maps {
			added[r.http.Body] = append(added[r.http.Body], "map "+h.upstream+" "+h.variable+" { '' "+h.value+"; }")
		}
	}
	addBlockLines(added, r.blocks, securityHeaders[:], file)
	return added
}

// addBlockLines adds to added the statements of the blocks written in file,
// in the order of headers.
func addBlockLines(added map[int][]string, blocks []headerBlock, headers []securityHeader, file string) {
	for i := range blocks {
		b := &blocks[i]
		if b.block.File != file {
			continue
		}
		for _, h := range headers {
			if line, ok := b.lines[h.name]; ok {
				added[b.block.Body] = append(added[b.block.Body], line)
			}
		}
	}
}

// insertion adds lines just past the "{" before offset body, marked with n so
// that rollback finds this text and no other. ok is false when content has no
// "{" there.
func insertion(content string, body int, lines []string, n int) (e edit, ok bool) {
	if body <= 0 || body > len(content) || content[body-1] != '{' {
		return edit{}, false
	}
	added := "\n\t" + strings.Join(lines, "\n\t") + " # " + mark(n)
	if body == len(content) || content[body] != '\n' {
		added += "\n"
	}
	return edit{added, body, body}, true
}
