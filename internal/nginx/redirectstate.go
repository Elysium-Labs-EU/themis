package nginx

import (
	"slices"
	"strings"
)

// redirectState is how much of the plain HTTP traffic for a name a server
// block sends to HTTPS. The redirect fix and the HSTS fix both decide from it.
type redirectState int

const (
	redirectNone redirectState = iota // no statement sends anything to HTTPS
	redirectSome                      // not established for every request
	redirectAll
)

// problem says what is wrong with a state other than redirectAll.
func (s redirectState) problem() string {
	if s == redirectSome {
		return "does not redirect every request to HTTPS (check it and edit it by hand)"
	}
	return "is not redirected"
}

// httpsRedirect is the state of a server block for name. Every request is
// redirected by a statement at server level or in an "if" on the host or
// scheme, or by "location /" when every other location redirects too. ACME
// challenges may stay on HTTP.
func httpsRedirect(block []Directive, name string) redirectState {
	switch {
	case reachesRedirect(block, name) || locationsRedirect(block, name):
		return redirectAll
	case redirectsTo(block, "https"):
		return redirectSome
	default:
		return redirectNone
	}
}

// reachesRedirect reports whether the statements redirect before anything else
// answers the request, with an error included.
func reachesRedirect(statements []Directive, name string) bool {
	for _, d := range statements {
		switch {
		case isHTTPSRedirect(d):
			return true
		case d.Name == "if" && coversName(d.Args, name):
			if reachesRedirect(d.Block, name) {
				return true
			}
			if slices.ContainsFunc(d.Block, answers) {
				return false
			}
		case answers(d), d.Name == "if" && slices.ContainsFunc(d.Block, preempts):
			return false
		}
	}
	return false
}

// answers reports whether d, where it runs for every request, keeps a later
// redirect from running.
func answers(d Directive) bool { //nolint:gocritic // signature of slices.ContainsFunc
	return d.Name == "return" || preempts(d)
}

// locationsRedirect reports whether "location /" and every other location
// redirect, with nothing at server level answering first.
func locationsRedirect(block []Directive, name string) bool {
	if slices.ContainsFunc(block, func(d Directive) bool {
		switch {
		case d.Name == "if" && coversName(d.Args, name):
			return slices.ContainsFunc(d.Block, answers)
		case d.Name == "if":
			return slices.ContainsFunc(d.Block, preempts)
		default:
			return answers(d)
		}
	}) {
		return false
	}
	root := false
	for _, d := range block {
		if d.Name != "location" || len(d.Args) == 0 || strings.HasPrefix(d.Args[len(d.Args)-1], "/.well-known/acme-challenge") {
			continue
		}
		nested := slices.ContainsFunc(d.Block, func(c Directive) bool { return c.Name == "location" })
		if nested || !reachesRedirect(d.Block, name) {
			return false
		}
		root = root || slices.Equal(d.Args, []string{"/"})
	}
	return root
}

// isHTTPSRedirect reports whether d redirects every request that reaches it to
// HTTPS.
func isHTTPSRedirect(d Directive) bool { //nolint:gocritic // signature of slices.ContainsFunc
	switch {
	case d.Name == "return" && len(d.Args) == 1:
		return strings.HasPrefix(d.Args[0], "https://")
	case d.Name == "return" && len(d.Args) == 2:
		return slices.Contains([]string{"301", "302", "303", "307", "308"}, d.Args[0]) && strings.HasPrefix(d.Args[1], "https://")
	case d.Name == "rewrite" && len(d.Args) > 1:
		return (d.Args[0] == "^" || d.Args[0] == "^(.*)$") && strings.HasPrefix(d.Args[1], "https://")
	default:
		return false
	}
}

// preempts reports whether d, even under a condition on some requests only,
// can serve one or stop the redirect after it without sending it to HTTPS. An
// error for those requests serves nothing.
func preempts(d Directive) bool { //nolint:gocritic // signature of slices.ContainsFunc
	switch {
	case d.Name == "break":
		return true
	case d.Name == "return" && len(d.Args) > 0:
		code := d.Args[0]
		return !isHTTPSRedirect(d) && (len(code) != 3 || (code[0] != '4' && code[0] != '5'))
	case d.Name == "rewrite" && len(d.Args) > 1:
		if strings.HasPrefix(d.Args[1], "https://") {
			return false
		}
		return strings.HasPrefix(d.Args[1], "http://") || strings.HasPrefix(d.Args[1], "$scheme") ||
			(len(d.Args) > 2 && slices.Contains([]string{"last", "break", "redirect", "permanent"}, d.Args[2]))
	default:
		return false
	}
}
