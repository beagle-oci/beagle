// Package tagsort orders tags as versions: v1.32.0 before v1.31.10 before
// 1.27, and tags that are no version (latest, main) after them by name.
package tagsort

import (
	"cmp"
	"strconv"
	"strings"
)

// tagVersion is a tag read as a version: v1.31.2, 1.27, 3.20.3-alpine,
// v1.32.0-rc.1. Sorting by it needs no registry requests, unlike sorting by
// time, which only knows the tags whose details are loaded.
type tagVersion struct {
	core []int
	pre  []string
}

// parseTagVersion reads a tag as up to four dot-separated numbers with an
// optional v prefix, pre-release (after -) and build metadata (after +).
func parseTagVersion(tag string) (tagVersion, bool) {
	s := strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
	s, _, _ = strings.Cut(s, "+")
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) > 4 {
		return tagVersion{}, false
	}
	var v tagVersion
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || p == "" || p[0] == '+' {
			return tagVersion{}, false
		}
		v.core = append(v.core, n)
	}
	if hasPre {
		if pre == "" {
			return tagVersion{}, false
		}
		v.pre = strings.Split(pre, ".")
	}
	return v, true
}

// compare orders versions like semantic versioning: by the numbers, then a
// release after its pre-releases, then pre-release fields one by one.
func (v tagVersion) compare(o tagVersion) int {
	for i := range max(len(v.core), len(o.core)) {
		if c := cmp.Compare(at(v.core, i), at(o.core, i)); c != 0 {
			return c
		}
	}
	switch {
	case len(v.pre) == 0 && len(o.pre) == 0:
		return 0
	case len(v.pre) == 0:
		return 1
	case len(o.pre) == 0:
		return -1
	}
	for i := range min(len(v.pre), len(o.pre)) {
		if c := comparePreField(v.pre[i], o.pre[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(v.pre), len(o.pre))
}

func at(s []int, i int) int {
	if i < len(s) {
		return s[i]
	}
	return 0
}

// comparePreField compares numeric fields numerically and before
// alphanumeric ones, which compare as text.
func comparePreField(a, b string) int {
	na, errA := strconv.Atoi(a)
	nb, errB := strconv.Atoi(b)
	switch {
	case errA == nil && errB == nil:
		return cmp.Compare(na, nb)
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	}
	return cmp.Compare(a, b)
}

// ByVersion sorts tags with the highest version first; tags that are
// no version (latest, main, sha-…) follow by name.
func ByVersion(a, b string) int {
	va, okA := parseTagVersion(a)
	vb, okB := parseTagVersion(b)
	switch {
	case okA && okB:
		if c := vb.compare(va); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	case okA:
		return -1
	case okB:
		return 1
	}
	return cmp.Compare(a, b)
}
