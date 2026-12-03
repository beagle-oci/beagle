package ui

import (
	"math/rand/v2"
	"slices"
	"testing"
)

func TestCompareByVersion(t *testing.T) {
	want := []string{
		"3",
		"v1.32.0",
		"v1.32.0-rc.1",
		"v1.32.0-rc.0",
		"v1.32.0-beta.0",
		"v1.32.0-alpha.10",
		"v1.32.0-alpha.2",
		"v1.32.0-alpha",
		"v1.31.10",
		"v1.31.2",
		"1.27",
		"1.27.0-alpine",
		"v1.3.0+build.5",
		"0.0.1",
		"latest",
		"main",
		"sha-1234567",
		"v1.2.3.4.5",
		"vnext",
	}
	got := slices.Clone(want)
	rand.Shuffle(len(got), func(i, j int) { got[i], got[j] = got[j], got[i] })
	slices.SortStableFunc(got, compareByVersion)
	if !slices.Equal(got, want) {
		t.Errorf("sorted by version:\n got %q\nwant %q", got, want)
	}
}

func TestParseTagVersion(t *testing.T) {
	for tag, ok := range map[string]bool{
		"v1.31.2":      true,
		"1.27":         true,
		"2026.12.03":   true,
		"1.0.0-":       false,
		"1..2":         false,
		"v":            false,
		"latest":       false,
		"1.2.3.4.5":    false,
		"1.-2":         false,
		"3.20-alpine":  true,
		"1.0+20261203": true,
	} {
		if _, got := parseTagVersion(tag); got != ok {
			t.Errorf("parseTagVersion(%q) ok = %v, want %v", tag, got, ok)
		}
	}
}
