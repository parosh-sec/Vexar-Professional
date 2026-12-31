package activescan

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

// cmdUIDRE matches real POSIX `id` output (`uid=33(www-data)`) without
// matching identifiers such as `uuid=` or query/JSON field names.
var cmdUIDRE = regexp.MustCompile(`\buid=\d+\([a-zA-Z0-9_.-]+\)`)

// timingMatches reports whether probe exhibits a delay consistent with a
// sleep of secs seconds relative to base, using proper time.Duration units.
func timingMatches(base, probe *ProbeResult, secs int) bool {
	if probe == nil || probe.Err != "" || secs <= 0 {
		return false
	}
	want := time.Duration(secs) * time.Second
	if probe.Duration < want-350*time.Millisecond {
		return false
	}
	if base != nil {
		if base.Duration >= want-1500*time.Millisecond {
			return false
		}
		if probe.Duration < base.Duration+want-600*time.Millisecond {
			return false
		}
	}
	return true
}

// timingPayloadSeconds extracts the requested sleep duration in seconds for
// any time-based check payload, so the runner can run a repeat confirmation
// trial before emitting a finding.
func timingPayloadSeconds(checkID, payload string) int {
	switch checkID {
	case "sqli":
		return sleepSeconds(payload)
	case "cmd_injection":
		return extractSleepSeconds(cmdSleepRE, payload)
	case "el_injection":
		return extractSleepSeconds(elSleepRE, payload)
	case "php_injection":
		return extractSleepSeconds(phpSleepRE, payload)
	case "ssjs_injection":
		return extractSleepSeconds(ssjsSleepRE, payload)
	case "python_injection":
		return extractSleepSeconds(pySleepRE, payload)
	case "ruby_injection":
		return extractSleepSeconds(rbSleepRE, payload)
	case "perl_injection":
		return extractSleepSeconds(plSleepRE, payload)
	case "code_injection_generic":
		return extractSleepSeconds(genSleepRE, payload)
	default:
		if s := sleepSeconds(payload); s > 0 {
			return s
		}
		if s := extractSleepSeconds(cmdSleepRE, payload); s > 0 {
			return s
		}
		return extractSleepSeconds(genSleepRE, payload)
	}
}

// similarMasked compares two responses while masking dynamic/volatile regions
// observed between base and base.Baseline2 (timestamps, CSRF nonces, request
// IDs). Falls back to status + 5% body-length similarity when no second
// baseline is available or the page changes too heavily between baselines.
func similarMasked(base, a, b *ProbeResult) bool {
	if a == nil || b == nil || a.Flow == nil || b.Flow == nil {
		return false
	}
	if statusOf(a) != statusOf(b) {
		return false
	}
	var b2 *ProbeResult
	if base != nil {
		b2 = base.Baseline2
	}
	if base != nil && base.Flow != nil && b2 != nil && b2.Flow != nil && statusOf(base) == statusOf(b2) {
		raw1 := bodyOf(base)
		raw2 := bodyOf(b2)
		ba := bodyOf(a)
		bb := bodyOf(b)
		if eq, handled := compareJSONMasked(raw1, raw2, ba, bb); handled {
			return eq
		}
		if eq, handled := compareLinesMasked(raw1, raw2, ba, bb); handled {
			return eq
		}
	}
	return similarLength(bodyOf(a), bodyOf(b))
}

func similarLength(ba, bb string) bool {
	la, lb := len(ba), len(bb)
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	limit := (la + lb) / 20 // 5%
	if limit < 10 {
		limit = 10
	}
	return diff <= limit
}

// compareLinesMasked strips line indices that differ between two baseline
// captures (provided fewer than half the lines are volatile). When both a and
// b share the baseline line count, all remaining stable lines must match.
func compareLinesMasked(b1, b2, a, b string) (equal, handled bool) {
	l1 := strings.Split(strings.ReplaceAll(b1, "\r\n", "\n"), "\n")
	l2 := strings.Split(strings.ReplaceAll(b2, "\r\n", "\n"), "\n")
	if len(l1) <= 1 || len(l1) != len(l2) {
		return false, false
	}
	volatile := make([]bool, len(l1))
	volCount := 0
	for i := range l1 {
		if l1[i] != l2[i] {
			volatile[i] = true
			volCount++
		}
	}
	if volCount == 0 || volCount*2 >= len(l1) {
		return false, false
	}
	la := strings.Split(strings.ReplaceAll(a, "\r\n", "\n"), "\n")
	lb := strings.Split(strings.ReplaceAll(b, "\r\n", "\n"), "\n")
	if len(la) != len(l1) || len(lb) != len(l1) {
		// One response changed structure (added/dropped lines) relative to
		// the matching baseline pair; fall back to length when both diverged.
		if len(la) != len(lb) {
			return false, true
		}
		return false, false
	}
	for i := range l1 {
		if volatile[i] {
			continue
		}
		if la[i] != lb[i] {
			return false, true
		}
	}
	return true, true
}

// compareJSONMasked compares JSON responses after stripping keys/elements
// whose scalar values drifted between two baseline captures.
func compareJSONMasked(b1, b2, a, b string) (equal, handled bool) {
	var j1, j2 any
	if json.Unmarshal([]byte(strings.TrimSpace(b1)), &j1) != nil || json.Unmarshal([]byte(strings.TrimSpace(b2)), &j2) != nil {
		return false, false
	}
	mask := jsonVolatileMask(j1, j2)
	if mask == nil || !mask.hasVolatile || !mask.hasStable {
		return false, false
	}
	var ja, jb any
	errA := json.Unmarshal([]byte(strings.TrimSpace(a)), &ja)
	errB := json.Unmarshal([]byte(strings.TrimSpace(b)), &jb)
	if (errA == nil) != (errB == nil) {
		return false, true
	}
	if errA != nil {
		return false, false
	}
	ma := applyJSONMask(ja, mask)
	mb := applyJSONMask(jb, mask)
	ea, err1 := json.Marshal(ma)
	eb, err2 := json.Marshal(mb)
	if err1 != nil || err2 != nil {
		return false, false
	}
	return string(ea) == string(eb), true
}

type jsonMaskNode struct {
	drop        bool
	hasVolatile bool
	hasStable   bool
	fields      map[string]*jsonMaskNode
	elems       []*jsonMaskNode
}

func jsonVolatileMask(v1, v2 any) *jsonMaskNode {
	switch x1 := v1.(type) {
	case map[string]any:
		x2, ok := v2.(map[string]any)
		if !ok {
			return &jsonMaskNode{drop: true, hasVolatile: true}
		}
		n := &jsonMaskNode{fields: map[string]*jsonMaskNode{}}
		for k, val1 := range x1 {
			val2, exists := x2[k]
			if !exists {
				n.fields[k] = &jsonMaskNode{drop: true, hasVolatile: true}
				n.hasVolatile = true
				continue
			}
			child := jsonVolatileMask(val1, val2)
			n.fields[k] = child
			if child.hasVolatile {
				n.hasVolatile = true
			}
			if child.hasStable {
				n.hasStable = true
			}
		}
		for k := range x2 {
			if _, exists := x1[k]; !exists {
				n.fields[k] = &jsonMaskNode{drop: true, hasVolatile: true}
				n.hasVolatile = true
			}
		}
		return n
	case []any:
		x2, ok := v2.([]any)
		if !ok || len(x1) != len(x2) {
			return &jsonMaskNode{drop: true, hasVolatile: true}
		}
		n := &jsonMaskNode{elems: make([]*jsonMaskNode, len(x1))}
		for i := range x1 {
			child := jsonVolatileMask(x1[i], x2[i])
			n.elems[i] = child
			if child.hasVolatile {
				n.hasVolatile = true
			}
			if child.hasStable {
				n.hasStable = true
			}
		}
		return n
	default:
		b1, _ := json.Marshal(v1)
		b2, _ := json.Marshal(v2)
		if string(b1) != string(b2) {
			return &jsonMaskNode{drop: true, hasVolatile: true}
		}
		return &jsonMaskNode{hasStable: true}
	}
}

func applyJSONMask(v any, m *jsonMaskNode) any {
	if m == nil {
		return v
	}
	if m.drop {
		return "__VOLATILE__"
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			child := m.fields[k]
			if child != nil && child.drop {
				continue
			}
			out[k] = applyJSONMask(val, child)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			var child *jsonMaskNode
			if i < len(m.elems) {
				child = m.elems[i]
			}
			out[i] = applyJSONMask(val, child)
		}
		return out
	default:
		return v
	}
}
