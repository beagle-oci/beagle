package ui

import (
	"strings"
	"unicode/utf8"
)

// Registries serve content beagle does not control: names, annotations,
// documents and chart files can hold terminal control sequences that would
// move the cursor, retitle the window or write the clipboard if printed as
// they are. Tables, summaries and the raw view pass such text through
// sanitize, which makes control characters visible instead.

// sanitize replaces control characters (C0, DEL, C1) in s with visible
// symbols. keepNewlines keeps line breaks, for multi-line text.
func sanitize(s string, keepNewlines bool) string {
	if !hasControl(s, keepNewlines) {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' && keepNewlines:
			return r
		case r < 0x20:
			// The control pictures block: ␛ for ESC, ␍ for CR.
			return 0x2400 + r
		case r == 0x7f:
			return '␡'
		case r >= 0x80 && r < 0xa0:
			return utf8.RuneError
		}
		return r
	}, s)
}

// hasControl reports quickly whether s holds a control character.
func hasControl(s string, keepNewlines bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\n' && keepNewlines:
		case c < 0x20, c == 0x7f:
			return true
		case c == 0xc2 && i+1 < len(s) && s[i+1] >= 0x80 && s[i+1] < 0xa0:
			// C1 controls, U+0080 to U+009F, encoded in UTF-8.
			return true
		}
	}
	return false
}
