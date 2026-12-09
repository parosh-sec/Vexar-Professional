// Package diff produces a line-oriented comparison of two texts using a
// longest-common-subsequence backtrace. It is used to compare two responses
// (e.g. successive repeater sends) so differences stand out.
package diff

import (
	"strings"
	"unicode/utf8"
)

// Op is the kind of change a line represents.
type Op string

const (
	Equal  Op = "equal"
	Insert Op = "insert" // present only in B
	Delete Op = "delete" // present only in A
)

// Line is one line of the diff, tagged with how it relates to the two inputs.
// ALine/BLine are 1-based line numbers, or 0 when the line is absent on that
// side.
type Line struct {
	Op    Op     `json:"op"`
	Text  string `json:"text"`
	ALine int    `json:"aLine"`
	BLine int    `json:"bLine"`
}

// Stats summarises a diff.
type Stats struct {
	Added   int `json:"added"`
	Removed int `json:"removed"`
}

// Result is the full diff of two texts.
type Result struct {
	Lines []Line `json:"lines"`
	Stats Stats  `json:"stats"`
}

// Bounds for Lines: the LCS table costs O(n*m) memory, so inputs are capped
// before the table is built. Diffing truncated prefixes is still useful for
// spotting response differences, and the marker line says so.
const (
	maxDiffBytes = 2 << 20 // per input
	maxDiffCells = 4_000_000
)

const truncatedMarker = "[... diff truncated: input exceeds safe comparison size ...]"

// Lines computes the line diff between a and b. Inputs are split on "\n" with
// a trailing "\r" trimmed so CRLF and LF texts compare cleanly.
func Lines(a, b string) Result {
	a = cutToLineBoundary(a, maxDiffBytes)
	b = cutToLineBoundary(b, maxDiffBytes)
	return diffTokens(splitLines(a), splitLines(b))
}

// Words computes a whitespace-delimited word diff between a and b.
func Words(a, b string) Result {
	return diffTokens(splitWords(CapInput(a, maxDiffBytes)), splitWords(CapInput(b, maxDiffBytes)))
}

// Bytes computes a byte-level hex token diff between a and b without
// snapping back to newlines (which truncates binary payloads).
func Bytes(a, b string) Result {
	return diffTokens(splitByteTokens(capBytes(a, 64<<10)), splitByteTokens(capBytes(b, 64<<10)))
}

// Compare dispatches to Lines, Words, or Bytes based on mode.
func Compare(a, b, mode string) Result {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "words", "word":
		return Words(a, b)
	case "bytes", "byte":
		return Bytes(a, b)
	default:
		return Lines(a, b)
	}
}

func diffTokens(as, bs []string) Result {
	// Trim matching prefix and suffix tokens before building the O(n*m) LCS table
	// so large binary or text inputs differing in small spans compare accurately.
	prefix := 0
	for prefix < len(as) && prefix < len(bs) && as[prefix] == bs[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(as)-prefix && suffix < len(bs)-prefix && as[len(as)-1-suffix] == bs[len(bs)-1-suffix] {
		suffix++
	}

	midA := append([]string(nil), as[prefix:len(as)-suffix]...)
	midB := append([]string(nil), bs[prefix:len(bs)-suffix]...)
	clipped := clipToCells(&midA, &midB)

	n, m := len(midA), len(midB)
	stride := m + 1
	lcs := make([]int, (n+1)*stride)
	for i := n - 1; i >= 0; i-- {
		row := i * stride
		nextRow := (i + 1) * stride
		for j := m - 1; j >= 0; j-- {
			if midA[i] == midB[j] {
				lcs[row+j] = lcs[nextRow+j+1] + 1
			} else if lcs[nextRow+j] >= lcs[row+j+1] {
				lcs[row+j] = lcs[nextRow+j]
			} else {
				lcs[row+j] = lcs[row+j+1]
			}
		}
	}

	var out []Line
	var stats Stats
	for k := range prefix {
		out = append(out, Line{Op: Equal, Text: as[k], ALine: k + 1, BLine: k + 1})
	}
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case midA[i] == midB[j]:
			out = append(out, Line{Op: Equal, Text: midA[i], ALine: prefix + i + 1, BLine: prefix + j + 1})
			i++
			j++
		case lcs[(i+1)*stride+j] >= lcs[i*stride+j+1]:
			out = append(out, Line{Op: Delete, Text: midA[i], ALine: prefix + i + 1})
			stats.Removed++
			i++
		default:
			out = append(out, Line{Op: Insert, Text: midB[j], BLine: prefix + j + 1})
			stats.Added++
			j++
		}
	}
	for ; i < n; i++ {
		out = append(out, Line{Op: Delete, Text: midA[i], ALine: prefix + i + 1})
		stats.Removed++
	}
	for ; j < m; j++ {
		out = append(out, Line{Op: Insert, Text: midB[j], BLine: prefix + j + 1})
		stats.Added++
	}
	aBase := len(as) - suffix
	bBase := len(bs) - suffix
	for k := range suffix {
		out = append(out, Line{Op: Equal, Text: as[aBase+k], ALine: aBase + k + 1, BLine: bBase + k + 1})
	}
	if clipped {
		out = append(out, Line{Op: Equal, Text: truncatedMarker})
	}
	return Result{Lines: out, Stats: stats}
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, "\n")
	for i, p := range parts {
		parts[i] = strings.TrimSuffix(p, "\r")
	}
	return parts
}

func splitWords(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Fields(s)
}

func splitByteTokens(s string) []string {
	if s == "" {
		return nil
	}
	const hexDigits = "0123456789abcdef"
	out := make([]string, len(s))
	for i := 0; i < len(s); i++ {
		b := s[i]
		ch := "."
		if b >= 32 && b <= 126 {
			ch = string(b)
		}
		out[i] = "0x" + string([]byte{hexDigits[b>>4], hexDigits[b&0x0f]}) + " (" + ch + ")"
	}
	return out
}

func capBytes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func capUTF8(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	end := max
	for end > 0 && end > max-4 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// CapInput truncates s to max bytes without splitting UTF-8 runes mid-sequence,
// preferring a nearby line boundary when one falls in the second half.
func CapInput(s string, max int) string { return cutToLineBoundary(s, max) }

// cutToLineBoundary caps s at max bytes without splitting a line near the end
// or splitting a multi-byte UTF-8 rune.
func cutToLineBoundary(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	if i := strings.LastIndex(s[:max], "\n"); i >= max/2 {
		return s[:i+1]
	}
	return capUTF8(s, max)
}

// clipToCells shrinks the longer side until len(as)*len(bs) fits maxDiffCells
// (or a side drops to 100 lines). It reports whether anything was cut.
func clipToCells(as, bs *[]string) bool {
	clipped := false
	for len(*as)*len(*bs) > maxDiffCells && (len(*as) > 100 || len(*bs) > 100) {
		if len(*as) >= len(*bs) {
			*as = (*as)[:len(*as)/2]
		} else {
			*bs = (*bs)[:len(*bs)/2]
		}
		clipped = true
	}
	return clipped
}
