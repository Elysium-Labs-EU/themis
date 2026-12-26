package nginx

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Change is one edit themis made to a config file: the text it replaced, empty
// for an insertion, and the text it wrote.
type Change struct {
	Old string `json:"old"`
	New string `json:"new"`
	// Before is set while the write is pending, and identifies the content the
	// change was made to. It stays set if apply was killed, when the file may
	// still hold that content.
	Before string `json:"before,omitempty"`
}

// Stamp sets Before on changes, which were made to content. Pure.
func Stamp(changes []Change, content string) []Change {
	out := slices.Clone(changes)
	for i := range out {
		out[i].Before = digest(content)
	}
	return out
}

func digest(content string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(content)))
}

// ErrChangeNotFound means the text of a Change is no longer in the file
// exactly once, so it cannot be undone.
var ErrChangeNotFound = errors.New("the lines themis wrote were changed")

// markPattern matches the number themis puts in the text it writes, which
// keeps otherwise equal edits apart.
var markPattern = regexp.MustCompile(`\(themis#(\d+)\)`)

// nextMark returns a mark number that content does not use yet.
func nextMark(content string) int {
	next := 1
	for _, m := range markPattern.FindAllStringSubmatch(content, -1) {
		if n, err := strconv.Atoi(m[1]); err == nil && n >= next {
			next = n + 1
		}
	}
	return next
}

func mark(n int) string { return fmt.Sprintf("(themis#%d)", n) }

// NextMark returns the text of a mark that content does not use yet. Pure.
func NextMark(content string) string { return mark(nextMark(content)) }

// needsNewline reports whether text inserted at offset at must end with its own
// newline. A newline already there may belong to an earlier insertion, and
// rolling that one back would leave the rest of the line behind our comment.
func needsNewline(content string, at int) bool {
	return at == len(content) || content[at] != '\n' || markPattern.MatchString(content[at:])
}

// Undo reverses changes, latest first, and keeps the rest of content. Pure.
func Undo(content string, changes []Change) (string, error) {
	for _, c := range slices.Backward(changes) {
		if c.Before != "" && neverWritten(content, c) {
			continue
		}
		if c.New == "" || strings.Count(content, c.New) != 1 {
			return "", ErrChangeNotFound
		}
		content = strings.Replace(content, c.New, c.Old, 1)
	}
	return content, nil
}

// neverWritten reports whether content holds nothing of a pending change. Either
// the file is as it was when the change was recorded, or neither the text nor
// any of its marks is there. Pure.
func neverWritten(content string, c Change) bool {
	if c.Before == digest(content) {
		return true
	}
	marks := markPattern.FindAllString(c.New, -1)
	return len(marks) > 0 && !strings.Contains(content, c.New) &&
		!slices.ContainsFunc(marks, func(m string) bool { return strings.Contains(content, m) })
}

// applyEdits makes edits, which do not overlap, and returns the new content
// with the changes made.
func applyEdits(content string, edits []edit) (string, []Change) {
	// Back to front, so earlier offsets stay valid.
	slices.SortFunc(edits, func(a, b edit) int { return cmp.Compare(b.start, a.start) })
	changes := make([]Change, 0, len(edits))
	for _, e := range edits {
		changes = append(changes, Change{Old: content[e.start:e.end], New: e.text})
		content = content[:e.start] + e.text + content[e.end:]
	}
	return content, changes
}
