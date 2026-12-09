package history

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/vexar/vexar/internal/proxy"
)

// QueryPredicate evaluates an HTTPQL expression against a captured Flow.
type QueryPredicate func(*proxy.Flow) bool

type tokenKind int

const (
	tokWord tokenKind = iota
	tokLParen
	tokRParen
	tokNot
	tokAnd
	tokOr
)

type queryToken struct {
	kind tokenKind
	text string
}

// ParseQuery compiles a boolean HTTPQL expression (with AND/OR/NOT/parentheses)
// into a fast predicate evaluated against captured flows.
func ParseQuery(input string) (QueryPredicate, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, nil
	}
	tokens, err := tokenizeQuery(trimmed)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return nil, nil
	}
	p := &queryParser{tokens: tokens}
	pred, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.tokens) {
		return nil, fmt.Errorf("unexpected token %q", p.tokens[p.pos].text)
	}
	return pred, nil
}

func tokenizeQuery(s string) ([]queryToken, error) {
	var out []queryToken
	i := 0
	for i < len(s) {
		r, size := utf8.DecodeRuneInString(s[i:])
		if unicode.IsSpace(r) {
			i += size
			continue
		}
		switch s[i] {
		case '(':
			out = append(out, queryToken{kind: tokLParen, text: "("})
			i++
			continue
		case ')':
			out = append(out, queryToken{kind: tokRParen, text: ")"})
			i++
			continue
		case '!':
			out = append(out, queryToken{kind: tokNot, text: "!"})
			i++
			continue
		}

		// Read one logical term (handling quoted segments and full UTF-8 runes inline).
		var buf strings.Builder
		inQuote := byte(0)
		escaped := false
		for i < len(s) {
			r, size = utf8.DecodeRuneInString(s[i:])
			ch := s[i]
			if escaped {
				buf.WriteString(s[i : i+size])
				escaped = false
				i += size
				continue
			}
			if inQuote != 0 {
				if ch == '\\' {
					escaped = true
					i++
					continue
				}
				if ch == inQuote {
					inQuote = 0
					i++
					continue
				}
				buf.WriteString(s[i : i+size])
				i += size
				continue
			}
			if ch == '"' || ch == '\'' {
				inQuote = ch
				i++
				continue
			}
			if unicode.IsSpace(r) || ch == '(' || ch == ')' {
				break
			}
			buf.WriteString(s[i : i+size])
			i += size
		}
		if inQuote != 0 {
			return nil, fmt.Errorf("unterminated quote in query")
		}
		word := buf.String()
		upper := strings.ToUpper(word)
		switch upper {
		case "AND", "&&":
			out = append(out, queryToken{kind: tokAnd, text: word})
		case "OR", "||":
			out = append(out, queryToken{kind: tokOr, text: word})
		case "NOT":
			out = append(out, queryToken{kind: tokNot, text: word})
		default:
			out = append(out, queryToken{kind: tokWord, text: word})
		}
	}
	return out, nil
}

type queryParser struct {
	tokens []queryToken
	pos    int
}

func (p *queryParser) peek() (queryToken, bool) {
	if p.pos >= len(p.tokens) {
		return queryToken{}, false
	}
	return p.tokens[p.pos], true
}

func (p *queryParser) parseOr() (QueryPredicate, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind != tokOr {
			break
		}
		p.pos++
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(f *proxy.Flow) bool { return l(f) || r(f) }
	}
	return left, nil
}

func (p *queryParser) parseAnd() (QueryPredicate, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for {
		t, ok := p.peek()
		if !ok || t.kind == tokOr || t.kind == tokRParen {
			break
		}
		if t.kind == tokAnd {
			p.pos++
		}
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		l, r := left, right
		left = func(f *proxy.Flow) bool { return l(f) && r(f) }
	}
	return left, nil
}

func (p *queryParser) parseNot() (QueryPredicate, error) {
	t, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("unexpected end of query")
	}
	if t.kind == tokNot {
		p.pos++
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return func(f *proxy.Flow) bool { return !inner(f) }, nil
	}
	return p.parsePrimary()
}

func (p *queryParser) parsePrimary() (QueryPredicate, error) {
	t, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("unexpected end of query")
	}
	if t.kind == tokLParen {
		p.pos++
		inner, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		closeTok, ok := p.peek()
		if !ok || closeTok.kind != tokRParen {
			return nil, fmt.Errorf("missing closing ')'")
		}
		p.pos++
		return inner, nil
	}
	if t.kind != tokWord {
		return nil, fmt.Errorf("unexpected operator %q", t.text)
	}
	p.pos++
	return compileClause(t.text)
}

func compileClause(clause string) (QueryPredicate, error) {
	if strings.HasPrefix(clause, "-") && len(clause) > 1 {
		inner, err := compileClause(clause[1:])
		if err != nil {
			return nil, err
		}
		return func(f *proxy.Flow) bool { return !inner(f) }, nil
	}

	field, op, val, hasClause := splitClause(clause)
	if !hasClause {
		needle := strings.ToLower(clause)
		return func(f *proxy.Flow) bool {
			return strings.Contains(strings.ToLower(f.Method+" "+f.Host+" "+f.Path), needle) ||
				bytesContainsFold(f.Request.Body, needle) ||
				bytesContainsFold(f.Response.DecodedBody(), needle)
		}, nil
	}

	field = strings.ToLower(field)
	// Support field.op:val shorthand (e.g. req.path.cont:/api, resp.code.gte:400)
	if idx := strings.LastIndexByte(field, '.'); idx > 0 {
		suffix := field[idx+1:]
		switch suffix {
		case "eq", "ne", "cont", "ncont", "regex", "gt", "gte", "lt", "lte":
			op = suffix
			field = field[:idx]
		}
	}

	switch field {
	case "req.method", "method":
		return stringPred(func(f *proxy.Flow) string { return f.Method }, op, val, true)
	case "req.host", "host":
		return stringPred(func(f *proxy.Flow) string { return f.Host }, op, val, false)
	case "req.path", "path":
		return stringPred(func(f *proxy.Flow) string { return f.Path }, op, val, false)
	case "req.url", "url":
		return stringPred(func(f *proxy.Flow) string { return f.URL }, op, val, false)
	case "req.ext", "ext":
		want := "." + strings.TrimPrefix(strings.ToLower(val), ".")
		return stringPred(func(f *proxy.Flow) string {
			p := f.Path
			if q := strings.IndexByte(p, '?'); q >= 0 {
				p = p[:q]
			}
			if dot := strings.LastIndexByte(p, '.'); dot >= 0 {
				return strings.ToLower(p[dot:])
			}
			return ""
		}, op, want, true)
	case "req.query", "query":
		return stringPred(func(f *proxy.Flow) string {
			if q := strings.IndexByte(f.Path, '?'); q >= 0 {
				return f.Path[q+1:]
			}
			return ""
		}, op, val, false)
	case "req.headers", "req.header":
		return stringPred(func(f *proxy.Flow) string { return flattenHeaders(f.Request.Headers) }, op, val, false)
	case "req.body":
		return stringPred(func(f *proxy.Flow) string { return string(f.Request.Body) }, op, val, false)
	case "req.raw":
		return stringPred(func(f *proxy.Flow) string { return string(f.Request.Raw) }, op, val, false)
	case "resp.code", "resp.status", "status":
		return intPred(func(f *proxy.Flow) int64 { return int64(f.StatusCode) }, op, val)
	case "resp.len", "resp.length", "length":
		return intPred(func(f *proxy.Flow) int64 { return int64(len(f.Response.Body)) }, op, val)
	case "resp.time", "duration":
		return intPred(func(f *proxy.Flow) int64 { return f.Duration }, op, val)
	case "resp.mime", "mime":
		return stringPred(mimeOf, op, val, false)
	case "resp.headers", "resp.header":
		return stringPred(func(f *proxy.Flow) string { return flattenHeaders(f.Response.Headers) }, op, val, false)
	case "resp.body":
		return stringPred(func(f *proxy.Flow) string { return string(f.Response.DecodedBody()) }, op, val, false)
	case "resp.raw":
		return stringPred(func(f *proxy.Flow) string { return string(f.Response.Raw) }, op, val, false)
	case "flow.edited", "edited":
		want := strings.EqualFold(val, "true") || val == "1"
		return func(f *proxy.Flow) bool { return f.Edited == want }, nil
	case "flow.annotated", "annotated":
		want := strings.EqualFold(val, "true") || val == "1"
		return func(f *proxy.Flow) bool { return (f.Comment != "" || f.Highlight != "") == want }, nil
	case "flow.tag", "tag", "comment":
		return stringPred(func(f *proxy.Flow) string { return f.Comment + " " + f.Highlight }, op, val, false)
	default:
		return nil, fmt.Errorf("unknown HTTPQL field %q", field)
	}
}

func splitClause(s string) (field, op, val string, ok bool) {
	bestIdx := -1
	bestSymLen := 0
	bestOp := ""
	for _, sep := range []struct {
		sym string
		op  string
	}{
		{"!=", "ne"},
		{">=", "gte"},
		{"<=", "lte"},
		{"!~", "nregex"},
		{"~", "regex"},
		{">", "gt"},
		{"<", "lt"},
		{"=", "eq"},
		{":", ""},
	} {
		if idx := strings.Index(s, sep.sym); idx > 0 {
			if bestIdx == -1 || idx < bestIdx {
				bestIdx = idx
				bestSymLen = len(sep.sym)
				bestOp = sep.op
			}
		}
	}
	if bestIdx <= 0 {
		return "", "", "", false
	}
	f := s[:bestIdx]
	v := s[bestIdx+bestSymLen:]
	if bestOp == "" {
		return f, "default", v, true
	}
	return f, bestOp, v, true
}

func stringPred(extract func(*proxy.Flow) string, op, val string, exactDefault bool) (QueryPredicate, error) {
	if op == "default" {
		if exactDefault {
			op = "eq"
		} else {
			op = "cont"
		}
	}
	lowVal := strings.ToLower(val)
	switch op {
	case "eq":
		return func(f *proxy.Flow) bool { return strings.EqualFold(extract(f), val) }, nil
	case "ne":
		return func(f *proxy.Flow) bool { return !strings.EqualFold(extract(f), val) }, nil
	case "cont":
		return func(f *proxy.Flow) bool { return strings.Contains(strings.ToLower(extract(f)), lowVal) }, nil
	case "ncont":
		return func(f *proxy.Flow) bool { return !strings.Contains(strings.ToLower(extract(f)), lowVal) }, nil
	case "regex", "nregex":
		re, err := regexp.Compile("(?i)" + val)
		if err != nil {
			return nil, fmt.Errorf("invalid regex %q: %w", val, err)
		}
		neg := op == "nregex"
		return func(f *proxy.Flow) bool {
			m := re.MatchString(extract(f))
			if neg {
				return !m
			}
			return m
		}, nil
	default:
		return nil, fmt.Errorf("unsupported string operator %q", op)
	}
}

func intPred(extract func(*proxy.Flow) int64, op, val string) (QueryPredicate, error) {
	if op == "default" {
		op = "eq"
	}
	n, err := strconv.ParseInt(val, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("expected integer for numeric filter, got %q", val)
	}
	switch op {
	case "eq":
		return func(f *proxy.Flow) bool { return extract(f) == n }, nil
	case "ne":
		return func(f *proxy.Flow) bool { return extract(f) != n }, nil
	case "gt":
		return func(f *proxy.Flow) bool { return extract(f) > n }, nil
	case "gte":
		return func(f *proxy.Flow) bool { return extract(f) >= n }, nil
	case "lt":
		return func(f *proxy.Flow) bool { return extract(f) < n }, nil
	case "lte":
		return func(f *proxy.Flow) bool { return extract(f) <= n }, nil
	default:
		return nil, fmt.Errorf("unsupported numeric operator %q", op)
	}
}

func flattenHeaders(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	var b strings.Builder
	for k, vals := range h {
		for _, v := range vals {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(v)
			b.WriteByte('\n')
		}
	}
	return b.String()
}
