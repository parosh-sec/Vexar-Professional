package apischema

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// parseYAMLOrJSON parses a JSON object or YAML mapping document into map[string]any.
func parseYAMLOrJSON(raw string) (map[string]any, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "\uFEFF"))
	if trimmed == "" {
		return nil, errors.New("empty schema input")
	}
	if strings.HasPrefix(trimmed, "{") {
		var doc map[string]any
		if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
			return nil, fmt.Errorf("invalid JSON: %w", err)
		}
		return doc, nil
	}
	val, err := parseYAMLDoc(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	m, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("YAML root must be a mapping object")
	}
	return m, nil
}

type yamlLine struct {
	indent int
	text   string
}

func parseYAMLDoc(src string) (any, error) {
	rawLines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	lines := make([]yamlLine, 0, len(rawLines))
	for _, l := range rawLines {
		stripped := stripYAMLComment(l)
		t := strings.TrimSpace(stripped)
		if t == "" || t == "---" || t == "..." {
			continue
		}
		indent := 0
		for indent < len(stripped) && stripped[indent] == ' ' {
			indent++
		}
		lines = append(lines, yamlLine{indent: indent, text: strings.TrimSpace(stripped[indent:])})
	}
	if len(lines) == 0 {
		return nil, errors.New("empty YAML document")
	}
	val, _, err := parseYAMLNode(lines, 0, lines[0].indent)
	return val, err
}

func stripYAMLComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && inDouble && i+1 < len(line) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func parseYAMLNode(lines []yamlLine, idx, minIndent int) (any, int, error) {
	if idx >= len(lines) {
		return nil, idx, nil
	}
	cur := lines[idx]
	if cur.text == "-" || strings.HasPrefix(cur.text, "- ") {
		return parseYAMLSeq(lines, idx, cur.indent)
	}
	if strings.HasPrefix(cur.text, "{") || strings.HasPrefix(cur.text, "[") {
		var out any
		if err := json.Unmarshal([]byte(cur.text), &out); err == nil {
			return out, idx + 1, nil
		}
	}
	if _, _, ok := splitYAMLKeyVal(cur.text); ok {
		return parseYAMLMap(lines, idx, cur.indent)
	}
	return parseYAMLScalar(cur.text), idx + 1, nil
}

func parseYAMLSeq(lines []yamlLine, idx, seqIndent int) ([]any, int, error) {
	var out []any
	for idx < len(lines) {
		cur := lines[idx]
		if cur.indent < seqIndent {
			break
		}
		if cur.indent > seqIndent {
			return nil, idx, fmt.Errorf("unexpected indentation in YAML sequence near %q", cur.text)
		}
		if cur.text != "-" && !strings.HasPrefix(cur.text, "- ") {
			break
		}
		rest := strings.TrimSpace(strings.TrimPrefix(cur.text, "-"))
		if rest == "" {
			idx++
			if idx >= len(lines) || lines[idx].indent <= seqIndent {
				out = append(out, nil)
				continue
			}
			v, nextIdx, err := parseYAMLNode(lines, idx, lines[idx].indent)
			if err != nil {
				return nil, nextIdx, err
			}
			out = append(out, v)
			idx = nextIdx
			continue
		}
		if k, v, ok := splitYAMLKeyVal(rest); ok {
			itemIndent := seqIndent + 2
			// Synthesize an inline map entry plus any subsequent indented keys.
			synth := append([]yamlLine{{indent: itemIndent, text: k + ": " + v}}, lines[idx+1:]...)
			m, consumed, err := parseYAMLMap(synth, 0, itemIndent)
			if err != nil {
				return nil, idx, err
			}
			out = append(out, m)
			idx = idx + consumed
			continue
		}
		if strings.HasPrefix(rest, "{") || strings.HasPrefix(rest, "[") {
			var v any
			if err := json.Unmarshal([]byte(rest), &v); err == nil {
				out = append(out, v)
				idx++
				continue
			}
		}
		out = append(out, parseYAMLScalar(rest))
		idx++
	}
	return out, idx, nil
}

func parseYAMLMap(lines []yamlLine, idx, mapIndent int) (map[string]any, int, error) {
	out := make(map[string]any)
	for idx < len(lines) {
		cur := lines[idx]
		if cur.indent < mapIndent {
			break
		}
		if cur.indent > mapIndent {
			return nil, idx, fmt.Errorf("unexpected indentation in YAML mapping near %q", cur.text)
		}
		if cur.text == "-" || strings.HasPrefix(cur.text, "- ") {
			break
		}
		k, v, ok := splitYAMLKeyVal(cur.text)
		if !ok {
			return nil, idx, fmt.Errorf("expected key: value near %q", cur.text)
		}
		key := unquoteYAMLKey(k)
		idx++
		if v == "|" || v == "|-" || v == ">" || v == ">-" {
			var block []string
			blockIndent := -1
			for idx < len(lines) && lines[idx].indent > mapIndent {
				if blockIndent < 0 {
					blockIndent = lines[idx].indent
				}
				block = append(block, lines[idx].text)
				idx++
			}
			sep := "\n"
			if strings.HasPrefix(v, ">") {
				sep = " "
			}
			out[key] = strings.Join(block, sep)
			continue
		}
		if v == "" {
			if idx >= len(lines) || lines[idx].indent <= mapIndent {
				out[key] = nil
				continue
			}
			// Sequence indented at same column as parent map is valid in YAML.
			if lines[idx].indent == mapIndent && (lines[idx].text == "-" || strings.HasPrefix(lines[idx].text, "- ")) {
				seq, nextIdx, err := parseYAMLSeq(lines, idx, lines[idx].indent)
				if err != nil {
					return nil, nextIdx, err
				}
				out[key] = seq
				idx = nextIdx
				continue
			}
			child, nextIdx, err := parseYAMLNode(lines, idx, lines[idx].indent)
			if err != nil {
				return nil, nextIdx, err
			}
			out[key] = child
			idx = nextIdx
			continue
		}
		if strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[") {
			if parsed, err := parseYAMLFlow(v); err == nil {
				out[key] = parsed
				continue
			}
		}
		out[key] = parseYAMLScalar(v)
	}
	return out, idx, nil
}

func parseYAMLFlow(v string) (any, error) {
	var out any
	if err := json.Unmarshal([]byte(v), &out); err == nil {
		return out, nil
	}
	// Handle simple unquoted YAML flow arrays like [http, https]
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		inner := strings.TrimSpace(v[1 : len(v)-1])
		if inner == "" {
			return []any{}, nil
		}
		parts := strings.Split(inner, ",")
		arr := make([]any, 0, len(parts))
		for _, p := range parts {
			arr = append(arr, parseYAMLScalar(strings.TrimSpace(p)))
		}
		return arr, nil
	}
	return nil, errors.New("not flow")
}

func splitYAMLKeyVal(s string) (string, string, bool) {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && inDouble && i+1 < len(s) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == ':' && !inSingle && !inDouble {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
			}
		}
	}
	return "", "", false
}

func unquoteYAMLKey(k string) string {
	k = strings.TrimSpace(k)
	if len(k) >= 2 && ((k[0] == '"' && k[len(k)-1] == '"') || (k[0] == '\'' && k[len(k)-1] == '\'')) {
		return k[1 : len(k)-1]
	}
	return k
}

func parseYAMLScalar(s string) any {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" || s == "~" {
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var u string
		if json.Unmarshal([]byte(s), &u) == nil {
			return u
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	switch s {
	case "true", "True", "TRUE":
		return true
	case "false", "False", "FALSE":
		return false
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return float64(i)
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	return s
}
