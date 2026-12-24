// Package securitytxt validates a security.txt file (RFC 9116). It is pure:
// callers fetch the file and pass in its contents and the current time.
package securitytxt

import (
	"strings"
	"time"
)

const (
	signedHeader    = "-----BEGIN PGP SIGNED MESSAGE-----"
	signatureHeader = "-----BEGIN PGP SIGNATURE-----"
)

// Problems returns what is wrong with a security.txt body at time now, or
// nil when it has a Contact field and one Expires field in the future.
// Field values other than Expires are not validated.
func Problems(body string, now time.Time) []string {
	contacts := 0
	var expires []string
	for _, line := range signedContent(body) {
		name, value, ok := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		if !ok || value == "" {
			continue
		}
		switch strings.ToLower(name) {
		case "contact":
			contacts++
		case "expires":
			expires = append(expires, value)
		}
	}

	var problems []string
	if contacts == 0 {
		problems = append(problems, "no Contact field")
	}
	if p := expiresProblem(expires, now); p != "" {
		problems = append(problems, p)
	}
	return problems
}

// expiresProblem checks the Expires values, which RFC 9116 allows exactly
// once. It returns "" when they are fine.
func expiresProblem(values []string, now time.Time) string {
	switch {
	case len(values) == 0:
		return "no Expires field"
	case len(values) > 1:
		return "more than one Expires field"
	}
	// RFC 3339 allows lowercase "t" and "z", which time.Parse does not.
	at, err := time.Parse(time.RFC3339, strings.ToUpper(values[0]))
	if err != nil {
		return "Expires is not an RFC 3339 date"
	}
	if !at.After(now) {
		return "expired on " + at.UTC().Format(time.DateOnly)
	}
	return ""
}

// signedContent returns the lines that carry fields. For an OpenPGP
// cleartext signed file that is the signed text only, without the armor
// headers and the signature.
func signedContent(body string) []string {
	body = strings.TrimPrefix(body, "\ufeff")
	lines := strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")
	start := 0
	for start < len(lines) && strings.TrimSpace(lines[start]) == "" {
		start++
	}
	if start == len(lines) || strings.TrimSpace(lines[start]) != signedHeader {
		return lines
	}
	// The armor headers end at the first empty line.
	for start < len(lines) && strings.TrimSpace(lines[start]) != "" {
		start++
	}
	var content []string
	for _, line := range lines[start:] {
		if strings.TrimSpace(line) == signatureHeader {
			break
		}
		content = append(content, strings.TrimPrefix(line, "- "))
	}
	return content
}
