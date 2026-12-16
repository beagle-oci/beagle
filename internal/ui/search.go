package ui

import (
	"sort"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
)

// textSearch finds text in the lines of the raw view (/, n/N). It keeps the
// matches as byte offsets and paints only those near the lines shown, so
// that a letter found a hundred thousand times does not stall typing.
type textSearch struct {
	// lines are the rendered lines, plain the same without escape
	// sequences and lower those in lower case, made when first needed.
	lines, plain, lower []string
	// query is the text to find, matches where it is, in order, and
	// current the match moved to, or -1.
	query   string
	matches []textMatch
	current int
	// from is the top line when the search started; lo and hi are the
	// lines whose matches are painted.
	from, lo, hi int
}

// textMatch is where the query is: a line and byte offsets in its plain text.
type textMatch struct{ line, start, end int }

func (s *textSearch) setText(content string) {
	s.lines = strings.Split(content, "\n")
	s.plain = make([]string, len(s.lines))
	for i, l := range s.lines {
		s.plain[i] = ansi.Strip(l)
	}
	s.lower = nil
	s.find()
}

// find finds the query, not overlapping. Lower-case text matches either
// case, like smartcase in vim.
func (s *textSearch) find() {
	s.matches, s.current = s.matches[:0], -1
	if s.query == "" {
		return
	}
	hay := s.plain
	if s.query == asciiLower(s.query) {
		if s.lower == nil {
			s.lower = make([]string, len(s.plain))
			for i, l := range s.plain {
				s.lower[i] = asciiLower(l)
			}
		}
		hay = s.lower
	}
	for i, l := range hay {
		for off := 0; ; {
			j := strings.Index(l[off:], s.query)
			if j < 0 {
				break
			}
			off += j
			s.matches = append(s.matches, textMatch{line: i, start: off, end: off + len(s.query)})
			off += len(s.query)
		}
	}
}

// asciiLower lowers A-Z only, so byte offsets stay as they are.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// cells are the columns a match covers on screen.
func (s *textSearch) cells(m textMatch) (start, end int) {
	l := s.plain[m.line]
	return ansi.StringWidth(l[:m.start]), ansi.StringWidth(l[:m.end])
}

// firstFrom is the first match on line or below, else the first one.
func (s *textSearch) firstFrom(line int) int {
	i := sort.Search(len(s.matches), func(i int) bool { return s.matches[i].line >= line })
	if i == len(s.matches) {
		return 0
	}
	return i
}

// highlighted returns the content with the matches on the lines lo to hi
// painted, the current one like a selected row.
func (s *textSearch) highlighted(lo, hi int) string {
	s.lo, s.hi = lo, hi
	if len(s.matches) == 0 {
		return strings.Join(s.lines, "\n")
	}
	lines := make([]string, len(s.lines))
	copy(lines, s.lines)
	match, current := painter(styleMatch), painter(styleSelected)
	first := sort.Search(len(s.matches), func(i int) bool { return s.matches[i].line >= lo })
	last := sort.Search(len(s.matches), func(i int) bool { return s.matches[i].line >= hi })
	// Backwards, so that the cells of the matches before stay in place.
	for i := last - 1; i >= first; i-- {
		m := s.matches[i]
		paint := match
		if i == s.current {
			paint = current
		}
		start, end := s.cells(m)
		l := lines[m.line]
		lines[m.line] = ansi.Cut(l, 0, start) + paint(s.plain[m.line][m.start:m.end]) + ansi.Cut(l, end, ansi.StringWidth(l))
	}
	return strings.Join(lines, "\n")
}

// The raw view's side of the search: / sets the query as it is typed.

// count is the number of matches while searching.
func (v *rawView) count() int {
	if v.search.query == "" {
		return -1
	}
	return len(v.search.matches)
}

func (v *rawView) filter() string { return v.search.query }

// searching makes / search the text rather than filter it (searcher).
func (v *rawView) searching() {}

// setFilter searches for f from where the search started and moves to the
// first match.
func (v *rawView) setFilter(f string) {
	s := &v.search
	if f == s.query {
		return
	}
	if s.query == "" {
		s.from = v.viewport.YOffset
	}
	s.query = f
	s.find()
	if len(s.matches) == 0 {
		v.refresh()
		return
	}
	v.jump(s.firstFrom(s.from))
}

// jump makes match i the current one and scrolls to it: a match out of
// view goes to a third from the top, and the view pans to its columns.
func (v *rawView) jump(i int) {
	s := &v.search
	s.current = i
	m := s.matches[i]
	if h := v.viewport.Height; m.line < v.viewport.YOffset || m.line >= v.viewport.YOffset+h {
		v.viewport.SetYOffset(max(m.line-h/3, 0))
	}
	v.refresh()
	if start, end := s.cells(m); end <= v.viewport.Width {
		v.viewport.SetXOffset(0)
	} else {
		v.viewport.SetXOffset(start - v.viewport.Width/4)
	}
}

// step moves to the next or previous match and says whether it wrapped
// around. Without a current match it goes from the top line shown.
func (v *rawView) step(forward bool) tea.Cmd {
	s := &v.search
	n := len(s.matches)
	if n == 0 {
		if s.query == "" {
			return nil
		}
		return flash(flashWarn, "Not found: %s", s.query)
	}
	i, wrapped := s.current, ""
	switch {
	case i < 0 && forward:
		i = s.firstFrom(v.viewport.YOffset)
	case i < 0:
		i = (s.firstFrom(v.viewport.YOffset) + n - 1) % n
	case forward:
		i++
	default:
		i--
	}
	switch {
	case i >= n:
		i, wrapped = 0, ", from the top"
	case i < 0:
		i, wrapped = n-1, ", from the bottom"
	}
	v.jump(i)
	return flash(flashInfo, "Match %d of %d%s", i+1, n, wrapped)
}

// refresh shows the content with the matches painted from a screen above
// to a screen below what is shown.
func (v *rawView) refresh() {
	if !v.ready {
		return
	}
	if len(v.search.matches) == 0 {
		v.viewport.SetContent(v.content)
		return
	}
	top, h := v.viewport.YOffset, max(v.viewport.Height, 1)
	v.viewport.SetContent(v.search.highlighted(max(top-h, 0), top+2*h))
}

// scrolled paints the matches again when the view left the lines painted.
func (v *rawView) scrolled() {
	s := &v.search
	if len(s.matches) > 0 && (v.viewport.YOffset < s.lo || v.viewport.YOffset+v.viewport.Height > s.hi) {
		v.refresh()
	}
}
