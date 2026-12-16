package ui

import (
	"strconv"
	"strings"
)

// sizeFilter is a filter of the files view: words like >10M, <=1.5K or
// =0 are conditions on the size, the rest is text to look for.
type sizeFilter struct {
	// text is the rest of the filter, in lower case.
	text  string
	conds []sizeCond
}

// sizeCond is a condition on a size: op is <, <=, >, >= or =.
type sizeCond struct {
	op string
	n  int64
}

// parseSizeFilter splits a filter into size conditions and text. Without
// conditions the text is the whole filter, spaces included.
func parseSizeFilter(filter string) sizeFilter {
	var f sizeFilter
	var words []string
	for w := range strings.FieldsSeq(filter) {
		if c, ok := parseSizeCond(w); ok {
			f.conds = append(f.conds, c)
		} else {
			words = append(words, w)
		}
	}
	if len(f.conds) == 0 {
		return sizeFilter{text: strings.ToLower(filter)}
	}
	f.text = strings.ToLower(strings.Join(words, " "))
	return f
}

// sizeUnits are the units of a size condition, binary like the SIZE
// column (humanSize).
var sizeUnits = map[string]int64{
	"": 1, "b": 1,
	"k": 1 << 10, "kb": 1 << 10, "kib": 1 << 10,
	"m": 1 << 20, "mb": 1 << 20, "mib": 1 << 20,
	"g": 1 << 30, "gb": 1 << 30, "gib": 1 << 30,
	"t": 1 << 40, "tb": 1 << 40, "tib": 1 << 40,
}

// parseSizeCond reads an operator, a number and an optional unit: >10M,
// <=1.5k, =0.
func parseSizeCond(w string) (sizeCond, bool) {
	var c sizeCond
	for _, op := range []string{">=", "<=", ">", "<", "="} {
		if rest, ok := strings.CutPrefix(w, op); ok {
			c.op, w = op, rest
			break
		}
	}
	if c.op == "" {
		return c, false
	}
	i := strings.IndexFunc(w, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
	if i < 0 {
		i = len(w)
	}
	n, err := strconv.ParseFloat(w[:i], 64)
	unit, ok := sizeUnits[strings.ToLower(w[i:])]
	if i == 0 || err != nil || !ok || n*float64(unit) > 1<<62 {
		return c, false
	}
	c.n = int64(n * float64(unit))
	return c, true
}

// matches reports whether size meets every condition.
func (f sizeFilter) matches(size int64) bool {
	for _, c := range f.conds {
		var ok bool
		switch c.op {
		case ">":
			ok = size > c.n
		case ">=":
			ok = size >= c.n
		case "<":
			ok = size < c.n
		case "<=":
			ok = size <= c.n
		default:
			ok = size == c.n
		}
		if !ok {
			return false
		}
	}
	return true
}
