package nginx

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// ModernProtocols and ModernCiphers are what a hardened server allows.
// ModernCiphers is Mozilla's "intermediate" list. TLS 1.3 suites are not
// controlled by ssl_ciphers, so they are not listed.
const (
	ModernProtocols = "TLSv1.2 TLSv1.3"
	ModernCiphers   = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:" +
		"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:" +
		"ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:" +
		"DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305"

	protocolsDirective = "ssl_protocols"
	ciphersDirective   = "ssl_ciphers"
)

// TLSReport says what must change for the http context to allow only
// modern TLS. A value that is already stricter is left alone.
type TLSReport struct {
	// Weak holds each directive allowing too much, once per place in a file.
	Weak []Directive
	// Shared holds the weak directives whose file is also used outside the
	// http context, where changing them would change another service.
	Shared []Directive
	// Missing names the directives to add to the http block, because a TLS
	// server would otherwise fall back to nginx's defaults.
	Missing []string
	// HTTP is the http block that Missing is added to.
	HTTP Directive
}

// Compliant reports whether nothing needs to change.
func (r TLSReport) Compliant() bool { //nolint:gocritic // value receiver: called on a returned value
	return len(r.Weak) == 0 && len(r.Missing) == 0
}

type position struct {
	file  string
	start int
}

// AssessTLS inspects the TLS settings of the http context. It reports
// nothing when no server there terminates TLS.
func AssessTLS(config []Directive) TLSReport {
	var report TLSReport
	var http Directive
	var others []Directive
	for _, d := range config {
		if d.Name == "http" {
			http = d
		} else {
			others = append(others, d)
		}
	}

	var servers []Directive
	for _, d := range http.Block {
		if d.Name == "server" && terminatesTLS(d.Block) {
			servers = append(servers, d)
		}
	}
	if len(servers) == 0 {
		return report
	}
	report.HTTP = http

	outside := map[position]bool{}
	walk(others, func(d *Directive) { outside[position{d.File, d.Start}] = true })

	seen := map[position]bool{}
	walk(http.Block, func(d *Directive) {
		at := position{d.File, d.Start}
		if !isTLSSetting(d.Name) || allowed(d) || seen[at] {
			return
		}
		seen[at] = true
		report.Weak = append(report.Weak, *d)
		if outside[at] {
			report.Shared = append(report.Shared, *d)
		}
	})

	for _, name := range []string{protocolsDirective, ciphersDirective} {
		if !setsModern(http.Block, name) && slices.ContainsFunc(servers, func(s Directive) bool { return !setsModern(s.Block, name) }) {
			report.Missing = append(report.Missing, name)
		}
	}
	return report
}

// RenameFiles replaces the File of every directive with name(File). Callers
// use it to give one file reached through several names a single identity.
func RenameFiles(config []Directive, name func(string) string) {
	walk(config, func(d *Directive) { d.File = name(d.File) })
}

func walk(directives []Directive, visit func(*Directive)) {
	for i := range directives {
		visit(&directives[i])
		walk(directives[i].Block, visit)
	}
}

func terminatesTLS(server []Directive) bool {
	for _, d := range server {
		if d.Name == "listen" && (slices.Contains(d.Args, "ssl") || slices.Contains(d.Args, "quic")) {
			return true
		}
		if d.Name == "ssl" && slices.Equal(d.Args, []string{"on"}) {
			return true
		}
	}
	return false
}

func isTLSSetting(name string) bool {
	return name == protocolsDirective || name == ciphersDirective
}

// setsModern reports whether block itself has a compliant name directive.
func setsModern(block []Directive, name string) bool {
	return slices.ContainsFunc(block, func(d Directive) bool { return d.Name == name && allowed(&d) })
}

// allowed reports whether a TLS setting enables nothing beyond the modern
// protocols or ciphers.
func allowed(d *Directive) bool {
	if d.Name == protocolsDirective {
		for _, p := range d.Args {
			if !slices.Contains(strings.Fields(ModernProtocols), p) {
				return false
			}
		}
		return len(d.Args) > 0
	}
	modern := strings.Split(ModernCiphers, ":")
	for _, c := range strings.FieldsFunc(strings.Join(d.Args, ":"), func(r rune) bool { return r == ':' || r == ',' || r == ' ' }) {
		// These prefixes remove, reorder or configure; they enable nothing.
		if strings.ContainsRune("!-+@", rune(c[0])) || strings.HasPrefix(c, "TLS_") {
			continue
		}
		if !slices.Contains(modern, c) {
			return false
		}
	}
	return true
}

type edit struct {
	text       string
	start, end int
}

// Rewrite returns content, the text of file, with the report's weak
// directives commented out and, if file holds the http block, the missing
// ones added at its top. Pure — no I/O.
func (r TLSReport) Rewrite(file, content string) (string, error) { //nolint:gocritic // value receiver, see Compliant
	var edits []edit
	for _, d := range r.Weak {
		if d.File != file {
			continue
		}
		e, ok := disable(&d, content)
		if !ok {
			return "", staleError(file)
		}
		edits = append(edits, e)
	}
	if len(r.Missing) > 0 && r.HTTP.File == file {
		e, ok := r.insert(content)
		if !ok {
			return "", staleError(file)
		}
		edits = append(edits, e)
	}
	// Back to front, so earlier offsets stay valid.
	slices.SortFunc(edits, func(a, b edit) int { return cmp.Compare(b.start, a.start) })
	return applyEdits(content, edits), nil
}

// applyEdits applies edits, which must be ordered back to front.
func applyEdits(content string, edits []edit) string {
	for _, e := range edits {
		content = content[:e.start] + e.text + content[e.end:]
	}
	return content
}

func staleError(file string) error {
	return fmt.Errorf("%s does not match the config nginx read", file)
}

// disable comments d out. ok is false when content does not hold d at its
// recorded place.
func disable(d *Directive, content string) (e edit, ok bool) {
	if d.Start < 0 || d.End > len(content) || d.Start >= d.End || !strings.HasPrefix(content[d.Start:d.End], d.Name) {
		return edit{}, false
	}
	old := strings.Join(strings.Fields(content[d.Start:d.End]), " ")
	return edit{"# themis disabled: " + old + "\n", d.Start, d.End}, true
}

// insert adds the missing directives just inside the http block.
func (r *TLSReport) insert(content string) (edit, bool) {
	values := map[string]string{protocolsDirective: ModernProtocols, ciphersDirective: ModernCiphers}
	lines := make([]string, 0, len(r.Missing))
	for _, name := range r.Missing {
		lines = append(lines, name+" "+values[name]+";")
	}
	return insertion(content, r.HTTP.Body, lines)
}

// insertion adds lines just past the "{" before offset body. ok is false
// when content has no "{" there.
func insertion(content string, body int, lines []string) (e edit, ok bool) {
	if body <= 0 || body > len(content) || content[body-1] != '{' {
		return edit{}, false
	}
	added := "\n\t" + strings.Join(lines, "\n\t")
	if body == len(content) || content[body] != '\n' {
		added += "\n"
	}
	return edit{added, body, body}, true
}
