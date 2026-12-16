// Package find searches the SBOMs attached to the images of a registry for
// packages, for the :find view. It has no UI code.
package find

import (
	"errors"
	"strings"
	"unicode"

	"github.com/beagle-oci/beagle/internal/content"
)

// Query is what to look for: part of a package name, or the start of a
// package URL, and optionally a version.
type Query struct {
	// Name is part of the package name, in lower case. Either Name or PURL
	// is set.
	Name string
	// PURL is the start of a package URL without its version, in lower
	// case: pkg:npm/lodash, or pkg:maven/org.apache.logging.log4j/ for a
	// whole namespace.
	PURL string
	// Version is the version or its start: 5.6 matches 5.6, 5.6.1 and
	// 5.6-r0, not 5.60.
	Version string
}

// ErrNoQuery means there is nothing to look for.
var ErrNoQuery = errors.New("name a package: :find <name>[@<version>] or :find pkg:<type>/<name>[@<version>]")

// ParseQuery reads name, name@version, pkg:type/namespace/name or a package
// URL with a version. A name may start with @, like npm scopes do.
func ParseQuery(s string) (Query, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsFunc(s, unicode.IsSpace) {
		return Query{}, ErrNoQuery
	}
	var q Query
	if strings.HasPrefix(strings.ToLower(s), "pkg:") {
		base, version, found := strings.Cut(stripPURLSuffix(s), "@")
		q.PURL, q.Version = strings.ToLower(base), version
		if len(q.PURL) <= len("pkg:") || found && version == "" {
			return Query{}, ErrNoQuery
		}
	} else {
		q.Name = s
		if i := strings.LastIndex(s, "@"); i > 0 {
			q.Name, q.Version = s[:i], s[i+1:]
			if q.Version == "" {
				return Query{}, ErrNoQuery
			}
		}
		q.Name = strings.ToLower(q.Name)
	}
	return q, nil
}

// String is the query as it can be typed.
func (q Query) String() string {
	s := q.Name
	if q.PURL != "" {
		s = q.PURL
	}
	if q.Version != "" {
		s += "@" + q.Version
	}
	return s
}

// Matches reports whether p is what q looks for.
func (q Query) Matches(p content.Package) bool {
	if q.PURL != "" {
		base := strings.ToLower(purlBase(p.PURL))
		if base == "" || !strings.HasPrefix(base, q.PURL) {
			return false
		}
	} else if !strings.Contains(strings.ToLower(p.Name), q.Name) {
		return false
	}
	if q.Version == "" {
		return true
	}
	v := p.Version
	if v == "" {
		_, v, _ = strings.Cut(stripPURLSuffix(p.PURL), "@")
	}
	return versionMatches(v, q.Version)
}

// stripPURLSuffix removes the qualifiers (?…) and subpath (#…) of a
// package URL.
func stripPURLSuffix(purl string) string {
	purl, _, _ = strings.Cut(purl, "#")
	purl, _, _ = strings.Cut(purl, "?")
	return purl
}

// purlBase is a package URL without version, qualifiers and subpath.
func purlBase(purl string) string {
	base, _, _ := strings.Cut(stripPURLSuffix(purl), "@")
	return base
}

// versionMatches reports whether v is want or starts with it up to a
// separator. An epoch (1:5.6.0) and a v prefix do not count.
func versionMatches(v, want string) bool {
	want = strings.TrimPrefix(want, "v")
	for _, c := range []string{v, withoutEpoch(v)} {
		c = strings.TrimPrefix(c, "v")
		if rest, ok := strings.CutPrefix(c, want); ok && (rest == "" || !isAlphanumeric(rest[0])) {
			return true
		}
	}
	return false
}

// withoutEpoch removes the epoch of a Debian or RPM version: 1:5.6.0.
func withoutEpoch(v string) string {
	if i := strings.Index(v, ":"); i > 0 && strings.Trim(v[:i], "0123456789") == "" {
		return v[i+1:]
	}
	return v
}

func isAlphanumeric(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}
