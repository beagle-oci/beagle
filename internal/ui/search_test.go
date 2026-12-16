package ui

import (
	"fmt"
	"strings"
	"testing"

	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"

	"github.com/beagle-oci/beagle/internal/oci/ocitest"
)

// searchText has "port" on line 10, "Port" on lines 50, 120 and 180 (the
// last far to the right) and "line" on every line.
func searchText() string {
	var b strings.Builder
	for i := range 200 {
		fmt.Fprintf(&b, "line %03d", i)
		switch i {
		case 10:
			b.WriteString(" port=80")
		case 50, 120:
			b.WriteString(" Port=8080")
		case 180:
			b.WriteString(strings.Repeat(" ", 200) + "Port=9090")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func TestSearchText(t *testing.T) {
	r := ocitest.New()
	ocitest.PushImage(r, "demo/text", "v1", ocitest.Layer(true, file{Name: "app.conf", Body: searchText()}))
	h := newHarness(t, r, Options{})
	h.command("open demo/text:v1")
	h.key("f")
	h.expect("files", "app.conf")
	h.key("enter")
	s := h.expect("text", "raw(/app.conf)", "line 000", "<g/G>", "search")
	if strings.Contains(s, "next/previous match") {
		t.Fatalf("n/N before a search:\n%s", s)
	}

	// Lower case finds either case; the first match is on screen already.
	h.filter("port")
	h.expect("port", "raw(/app.conf)[4] </port>", "line 010 port=80", "next/previous match")
	h.key("n")
	s = h.expect("second", "Match 2 of 4", "line 050 Port=8080")
	if strings.Contains(s, "line 000") {
		t.Errorf("did not scroll to line 50:\n%s", s)
	}
	h.key("n")
	h.key("n")
	// The last match is beyond the width: the view pans to it.
	h.expect("fourth", "Match 4 of 4", "Port=9090")
	h.key("n")
	h.expect("wrapped", "Match 1 of 4, from the top", "line 010 port=80")
	h.key("N")
	h.expect("back", "Match 4 of 4, from the bottom", "Port=9090")

	// esc ends the search where it is; upper case matches exactly.
	h.key("esc")
	s = h.expect("cleared", "raw(/app.conf)", "Port=9090")
	if strings.Contains(s, "</port>") || strings.Contains(s, "next/previous match") {
		t.Errorf("search not cleared:\n%s", s)
	}
	h.key("g")
	h.key("left")
	h.filter("Port")
	h.expect("exact", "raw(/app.conf)[3] </Port>", "line 050 Port=8080")

	h.key("esc")
	h.filter("nothing")
	h.expect("none", "raw(/app.conf)[0] </nothing>")
	h.key("n")
	h.expect("not-found", "Not found: nothing")
}

func TestSearchHighlights(t *testing.T) {
	prev := lipgloss.ColorProfile()
	lipgloss.SetColorProfile(termenv.ANSI256)
	t.Cleanup(func() { lipgloss.SetColorProfile(prev) })
	buildStyles()
	t.Cleanup(buildStyles)

	data := []byte(`{"name": "hello world value", "other": "world"}`)
	v := newRawTextView("x.json", data)
	v.setSize(80, 10)
	v.update(nil, rawLoadedMsg{viewID: v.id(), gen: v.gen, data: data})
	v.setFilter("world")
	if v.count() != 2 || v.search.current != 0 {
		t.Fatalf("matches: %d, current %d", v.count(), v.search.current)
	}
	got := v.search.highlighted(0, 10)
	current, match := painter(styleSelected)("world"), painter(styleMatch)("world")
	if !strings.Contains(got, current) || !strings.Contains(got, match) {
		t.Fatalf("matches not highlighted: %q", got)
	}
	// The rest of the JSON string keeps its color after the match.
	if rest := strings.Split(got, current)[1]; !strings.Contains(rest, "\x1b[38;5;114m value") {
		t.Errorf("color lost after the match: %q", rest)
	}
	if strings.Count(got, "world") != 2 {
		t.Errorf("text changed: %q", got)
	}
	v.setFilter("")
	if v.search.highlighted(0, 10) != v.content || v.count() != -1 {
		t.Error("clearing the search keeps highlights")
	}
}

func TestAsciiLower(t *testing.T) {
	if got := asciiLower("Port İst ÄBC"); got != "port İst Äbc" {
		t.Errorf("%q", got)
	}
}
