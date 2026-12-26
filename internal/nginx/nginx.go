// Package nginx parses the effective configuration printed by `nginx -T`.
// Everything here is pure: callers run nginx and pass in its output.
package nginx

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Directive is one configuration statement. Block holds the children of a
// `name args { ... }` statement and is nil for a `name args;` statement.
type Directive struct {
	Name  string
	File  string // the file the statement is written in
	Args  []string
	Block []Directive
	// Start and End are the byte span of the statement in File, up to and
	// including its ";" or "}". Body is the offset just past "{", or 0.
	Start, End, Body int
	Line             int // the line of File that Start is on
}

// Server is one `server` block of the `http` context.
type Server struct {
	File       string
	Names      []string    // server_name values
	Listen     []string    // listen values, each with its parameters
	Directives []Directive // the block's children, includes expanded
	Headers    []Directive // add_header statements in effect at server level
}

// maxDirectives bounds include expansion, so a config that includes the
// same large file over and over cannot exhaust memory.
const maxDirectives = 100_000

// fileMarker is the line nginx -T prints before each file it dumps.
var fileMarker = regexp.MustCompile(`(?m)^# configuration file (.+):\r?$`)

// Parse turns nginx -T output into the directive tree of the main config
// file. nginx prints every file once, in its own section, rather than
// inline at the include, so Parse expands each include in place. Lines
// before the first file marker (the syntax check result) are ignored.
func Parse(dump string) ([]Directive, error) {
	markers := fileMarker.FindAllStringSubmatchIndex(dump, -1)
	if len(markers) == 0 {
		return nil, errors.New(`no "# configuration file" line in nginx -T output`)
	}

	files := make(map[string][]Directive, len(markers))
	names := make([]string, 0, len(markers))
	for i, m := range markers {
		end := len(dump)
		if i+1 < len(markers) {
			end = markers[i+1][0]
		}
		name := dump[m[2]:m[3]]
		// The marker's newline is not part of the file, so skipping it
		// makes directive offsets match the file on disk.
		start := m[1]
		if start < end && dump[start] == '\n' {
			start++
		}
		directives, err := parseFile(name, dump[start:end])
		if err != nil {
			return nil, fmt.Errorf("parsing %s: %w", name, err)
		}
		files[name] = directives
		names = append(names, name)
	}

	// nginx resolves a relative include against the main config's directory.
	e := expander{files: files, names: names, prefix: filepath.Dir(names[0]), budget: maxDirectives}
	return e.expand(files[names[0]], []string{names[0]})
}

// Servers lists the server blocks of the http context. The stream and mail
// contexts also have server blocks, but they do not serve HTTP.
func Servers(config []Directive) []Server {
	var servers []Server
	for i := range config {
		top := &config[i]
		if top.Name != "http" {
			continue
		}
		for j := range top.Block {
			d := &top.Block[j]
			if d.Name != "server" || d.Block == nil {
				continue
			}
			s := newServer(d)
			s.Headers = AddHeaders(d.Block, AddHeaders(top.Block, nil))
			servers = append(servers, s)
		}
	}
	return servers
}

func newServer(d *Directive) Server {
	s := Server{File: d.File, Directives: d.Block}
	for _, child := range d.Block {
		switch child.Name {
		case "server_name":
			s.Names = append(s.Names, child.Args...)
		case "listen":
			s.Listen = append(s.Listen, strings.Join(child.Args, " "))
		}
	}
	return s
}

// AddHeaders returns the add_header statements in effect in block, given
// those in effect in the enclosing block. A block with any add_header of its
// own inherits none of them.
func AddHeaders(block, inherited []Directive) []Directive {
	var own []Directive
	for i := range block {
		if block[i].Name == "add_header" {
			own = append(own, block[i])
		}
	}
	if own == nil {
		return inherited
	}
	return own
}

// expander carries the state of one include expansion.
type expander struct {
	files  map[string][]Directive
	prefix string
	names  []string
	budget int
}

// expand returns directives with every include replaced by the contents of
// the dumped files matching it. stack holds the files being expanded, to
// reject include cycles.
func (e *expander) expand(directives []Directive, stack []string) ([]Directive, error) {
	out := make([]Directive, 0, len(directives))
	for _, d := range directives {
		if e.budget--; e.budget < 0 {
			return nil, fmt.Errorf("config expands to more than %d directives", maxDirectives)
		}
		if d.Name == "include" && len(d.Args) == 1 {
			included, err := e.include(d.Args[0], stack)
			if err != nil {
				return nil, err
			}
			out = append(out, included...)
			continue
		}
		if d.Block != nil {
			block, err := e.expand(d.Block, stack)
			if err != nil {
				return nil, err
			}
			d.Block = block // d is a copy; the parsed file stays unchanged
		}
		out = append(out, d)
	}
	return out, nil
}

// include expands one include pattern. A pattern that matches no file is
// valid in nginx and yields nothing.
func (e *expander) include(pattern string, stack []string) ([]Directive, error) {
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join(e.prefix, pattern)
	}
	var matched []string
	for _, name := range e.names {
		ok, err := filepath.Match(pattern, name)
		if err != nil {
			return nil, fmt.Errorf("include %q: %w", pattern, err)
		}
		if ok {
			matched = append(matched, name)
		}
	}
	slices.Sort(matched) // nginx includes glob matches in sorted order

	var out []Directive
	for _, name := range matched {
		if slices.Contains(stack, name) {
			return nil, fmt.Errorf("include cycle at %s", name)
		}
		directives, err := e.expand(e.files[name], append(slices.Clip(stack), name))
		if err != nil {
			return nil, err
		}
		out = append(out, directives...)
	}
	return out, nil
}
