package nginx

import (
	"cmp"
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
		if c.New == "" || strings.Count(content, c.New) != 1 {
			return "", ErrChangeNotFound
		}
		content = strings.Replace(content, c.New, c.Old, 1)
	}
	return content, nil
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
