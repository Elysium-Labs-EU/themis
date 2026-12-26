package nginx

import (
	"errors"
	"strings"
)

// maxDepth bounds block nesting; real configs stay in single digits.
const maxDepth = 64

// token is a word or one of the punctuation marks ";", "{" and "}". quoted
// keeps a quoted "}" apart from the punctuation mark.
type token struct {
	text       string
	start, end int
	quoted     bool
}

// isMark reports whether t is the punctuation mark, not a quoted word.
func isMark(t token, mark string) bool {
	return !t.quoted && t.text == mark
}

// parseFile parses the text of one config file.
func parseFile(file, text string) ([]Directive, error) {
	tokens, err := tokenize(text)
	if err != nil {
		return nil, err
	}
	directives, rest, err := parseBlock(file, tokens, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, errors.New(`unexpected "}"`)
	}
	// walk visits in document order, so lines are counted once.
	line, counted := 1, 0
	walk(directives, func(d *Directive) {
		line += strings.Count(text[counted:d.Start], "\n")
		counted, d.Line = d.Start, line
	})
	return directives, nil
}

// parseBlock reads directives until the tokens end or a "}" closes the
// block, and returns the tokens from that "}" on.
func parseBlock(file string, tokens []token, depth int) ([]Directive, []token, error) {
	if depth > maxDepth {
		return nil, nil, errors.New("blocks nested too deeply")
	}
	directives := []Directive{}
	var words []string
	start := 0
	for len(tokens) > 0 {
		t := tokens[0]
		switch {
		case isMark(t, "}"):
			if len(words) > 0 {
				return nil, nil, errors.New(`missing ";" before "}"`)
			}
			return directives, tokens, nil
		case isMark(t, ";"), isMark(t, "{"):
			if len(words) == 0 {
				return nil, nil, errors.New("unexpected " + t.text)
			}
			d := Directive{Name: words[0], Args: words[1:], File: file, Start: start, End: t.end}
			words = nil
			tokens = tokens[1:]
			if isMark(t, "{") {
				d.Body = t.end
				block, rest, err := parseBlock(file, tokens, depth+1)
				if err != nil {
					return nil, nil, err
				}
				if len(rest) == 0 {
					return nil, nil, errors.New(`missing "}"`)
				}
				d.Block, d.End, tokens = block, rest[0].end, rest[1:]
			}
			directives = append(directives, d)
		default:
			if len(words) == 0 {
				start = t.start
			}
			words = append(words, t.text)
			tokens = tokens[1:]
		}
	}
	if len(words) > 0 {
		return nil, nil, errors.New(`missing ";" at end of file`)
	}
	return directives, nil, nil
}

// tokenize splits config text the way nginx does: "#" starts a comment only
// where a token could start, and "${name}" stays inside its word.
func tokenize(text string) ([]token, error) {
	var tokens []token
	for i := 0; i < len(text); {
		switch c := text[i]; c {
		case ' ', '\t', '\r', '\n':
			i++
		case '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case ';', '{', '}':
			tokens = append(tokens, token{text: string(c), start: i, end: i + 1})
			i++
		case '"', '\'':
			word, next, err := readQuoted(text, i)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, token{text: word, quoted: true, start: i, end: next})
			i = next
		default:
			word, next := readWord(text, i)
			tokens = append(tokens, token{text: word, start: i, end: next})
			i = next
		}
	}
	return tokens, nil
}

// readQuoted reads the string opening at text[start] and returns it with the
// index past the closing quote.
func readQuoted(text string, start int) (string, int, error) {
	var b strings.Builder
	quote := text[start]
	for i := start + 1; i < len(text); i++ {
		switch {
		case text[i] == '\\' && i+1 < len(text) && (text[i+1] == quote || text[i+1] == '\\'):
			i++
		case text[i] == quote:
			return b.String(), i + 1, nil
		}
		b.WriteByte(text[i])
	}
	return "", 0, errors.New("unterminated quoted string")
}

// readWord reads the unquoted word at text[start] and returns it with the
// index of the first byte after it. A backslash keeps the next byte in the
// word, as in a regex location.
func readWord(text string, start int) (string, int) {
	i := start
	for i < len(text) {
		switch text[i] {
		case ' ', '\t', '\r', '\n', ';':
			return text[start:i], i
		case '{':
			if i == start || text[i-1] != '$' {
				return text[start:i], i
			}
			end := strings.IndexByte(text[i:], '}')
			if end < 0 {
				return text[start:i], i
			}
			i += end + 1
		case '\\':
			i += 2
		default:
			i++
		}
	}
	return text[start:], len(text)
}
