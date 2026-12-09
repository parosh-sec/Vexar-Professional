package activescan

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/scanner"
)

// BCheckControl defines an optional explicit negative-control probe to suppress false positives.
type BCheckControl struct {
	Method      string `json:"method,omitempty"`
	PathSuffix  string `json:"pathSuffix,omitempty"`
	QueryParam  string `json:"queryParam,omitempty"`
	QueryValue  string `json:"queryValue,omitempty"`
	MatchStatus int    `json:"matchStatus,omitempty"`
	MatchRegex  string `json:"matchRegex,omitempty"`
	compiled    *regexp.Regexp
}

// BCheck describes a declarative active scan template rule (YAML or JSON).
type BCheck struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Enabled     bool              `json:"enabled"`
	Severity    scanner.Severity  `json:"severity"`
	Detail      string            `json:"detail"`
	Method      string            `json:"method,omitempty"`
	PathSuffix  string            `json:"pathSuffix,omitempty"`
	AddHeaders  map[string]string `json:"addHeaders,omitempty"`
	QueryParam  string            `json:"queryParam,omitempty"`
	QueryValue  string            `json:"queryValue,omitempty"`
	Body        string            `json:"body,omitempty"`
	MatchStatus int               `json:"matchStatus,omitempty"`
	MatchRegex  string            `json:"matchRegex,omitempty"`
	MatchTimeMs int64             `json:"matchTimeMs,omitempty"`
	Control     *BCheckControl    `json:"control,omitempty"`
	compiled    *regexp.Regexp
}

type bcheckRegistry struct {
	mu    sync.RWMutex
	rules []BCheck
}

var defaultBChecks = &bcheckRegistry{}

// ParseBCheckYAML parses a single BCheck or list of BChecks from JSON or simple YAML key-value format.
func ParseBCheckYAML(src string) ([]BCheck, error) {
	trimmed := strings.TrimSpace(src)
	if trimmed == "" {
		return nil, fmt.Errorf("bchecks: empty template")
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []BCheck
		if err := json.Unmarshal([]byte(trimmed), &list); err != nil {
			return nil, fmt.Errorf("bchecks: JSON parse error: %w", err)
		}
		return validateBChecks(list)
	}
	if strings.HasPrefix(trimmed, "{") {
		var single BCheck
		if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
			return nil, fmt.Errorf("bchecks: JSON parse error: %w", err)
		}
		return validateBChecks([]BCheck{single})
	}

	// Clean zero-dependency YAML subset parser supporting document separators (---), lists (- id: ...), and indented addHeaders maps.
	var list []BCheck
	var cur *BCheck
	inHeaders := false
	inControl := false
	flush := func() {
		if cur != nil && (cur.Name != "" || cur.ID != "" || cur.MatchRegex != "" || cur.MatchStatus > 0) {
			list = append(list, *cur)
		}
		cur = nil
		inHeaders = false
		inControl = false
	}
	for rawLine := range strings.SplitSeq(trimmed, "\n") {
		if idx := strings.IndexByte(rawLine, '#'); idx >= 0 {
			// strip comment only when preceded by start or whitespace
			if idx == 0 || rawLine[idx-1] == ' ' || rawLine[idx-1] == '\t' {
				rawLine = rawLine[:idx]
			}
		}
		line := strings.TrimRight(rawLine, " \t\r")
		if strings.TrimSpace(line) == "" || strings.TrimSpace(line) == "---" {
			if strings.TrimSpace(line) == "---" {
				flush()
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "- ") && !strings.HasPrefix(line, "  ") {
			flush()
			cur = &BCheck{Enabled: true}
			line = strings.TrimPrefix(strings.TrimSpace(line), "- ")
		}
		if cur == nil {
			cur = &BCheck{Enabled: true}
		}
		if inHeaders && (strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "\t")) {
			hk, hv, ok := strings.Cut(strings.TrimSpace(line), ":")
			if ok {
				if cur.AddHeaders == nil {
					cur.AddHeaders = make(map[string]string)
				}
				cur.AddHeaders[strings.TrimSpace(hk)] = unquoteYAML(hv)
				continue
			}
		}
		if inControl && (strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "\t")) {
			ck, cv, ok := strings.Cut(strings.TrimSpace(line), ":")
			if ok {
				if cur.Control == nil {
					cur.Control = &BCheckControl{}
				}
				val := unquoteYAML(cv)
				switch strings.TrimSpace(ck) {
				case "method":
					cur.Control.Method = val
				case "pathSuffix":
					cur.Control.PathSuffix = val
				case "queryParam":
					cur.Control.QueryParam = val
				case "queryValue":
					cur.Control.QueryValue = val
				case "matchStatus":
					if n, err := strconv.Atoi(val); err == nil {
						cur.Control.MatchStatus = n
					}
				case "matchRegex":
					cur.Control.MatchRegex = val
				}
				continue
			}
		}
		inHeaders = false
		inControl = false
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := unquoteYAML(v)
		switch key {
		case "id":
			cur.ID = val
		case "name":
			cur.Name = val
		case "enabled":
			cur.Enabled = strings.EqualFold(val, "true") || val == "1"
		case "severity":
			cur.Severity = scanner.Severity(strings.ToLower(val))
		case "detail":
			cur.Detail = val
		case "method":
			cur.Method = val
		case "pathSuffix":
			cur.PathSuffix = val
		case "addHeaders":
			inHeaders = true
		case "control":
			inControl = true
			if cur.Control == nil {
				cur.Control = &BCheckControl{}
			}
		case "queryParam":
			cur.QueryParam = val
		case "queryValue":
			cur.QueryValue = val
		case "body":
			cur.Body = val
		case "matchStatus":
			if n, err := strconv.Atoi(val); err == nil {
				cur.MatchStatus = n
			}
		case "matchRegex":
			cur.MatchRegex = val
		case "matchTimeMs":
			if n, err := strconv.ParseInt(val, 10, 64); err == nil {
				cur.MatchTimeMs = n
			}
		}
	}
	flush()
	if len(list) == 0 {
		return nil, fmt.Errorf("bchecks: no rules parsed")
	}
	return validateBChecks(list)
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func validateBChecks(in []BCheck) ([]BCheck, error) {
	out := make([]BCheck, len(in))
	for i, c := range in {
		if strings.TrimSpace(c.Name) == "" {
			return nil, fmt.Errorf("bchecks: rule #%d requires a name", i+1)
		}
		if c.ID == "" {
			c.ID = fmt.Sprintf("bcheck-%d", i+1)
		}
		if c.Severity == "" {
			c.Severity = scanner.Medium
		}
		if c.MatchRegex != "" {
			re, err := regexp.Compile("(?i)" + c.MatchRegex)
			if err != nil {
				return nil, fmt.Errorf("bchecks %q regex: %w", c.Name, err)
			}
			c.compiled = re
		}
		if c.Control != nil && c.Control.MatchRegex != "" {
			re, err := regexp.Compile("(?i)" + c.Control.MatchRegex)
			if err != nil {
				return nil, fmt.Errorf("bchecks %q control regex: %w", c.Name, err)
			}
			c.Control.compiled = re
		}
		out[i] = c
	}
	return out, nil
}

// SetBChecks validates and registers global active BCheck rules.
func SetBChecks(rules []BCheck) error {
	compiled, err := validateBChecks(rules)
	if err != nil {
		return err
	}
	defaultBChecks.mu.Lock()
	defaultBChecks.rules = compiled
	defaultBChecks.mu.Unlock()
	return nil
}

// GetBChecks returns a snapshot of registered active BChecks.
func GetBChecks() []BCheck {
	defaultBChecks.mu.RLock()
	defer defaultBChecks.mu.RUnlock()
	out := make([]BCheck, len(defaultBChecks.rules))
	for i, r := range defaultBChecks.rules {
		r.compiled = nil
		out[i] = r
	}
	return out
}

func snapshotCompiledBChecks() []BCheck {
	defaultBChecks.mu.RLock()
	defer defaultBChecks.mu.RUnlock()
	var out []BCheck
	for _, r := range defaultBChecks.rules {
		if r.Enabled {
			out = append(out, r)
		}
	}
	return out
}

func (r *runner) runBChecks() {
	checks := r.cfg.BChecks
	if len(checks) == 0 {
		checks = snapshotCompiledBChecks()
	}
	for _, bc := range checks {
		if !bc.Enabled {
			continue
		}
		if bc.compiled == nil && bc.MatchRegex != "" {
			re, err := regexp.Compile("(?i)" + bc.MatchRegex)
			if err != nil {
				continue
			}
			bc.compiled = re
		}
		req := r.req.Clone(context.Background())
		body := append([]byte(nil), r.reqBody...)
		if bc.Method != "" {
			req.Method = strings.ToUpper(strings.TrimSpace(bc.Method))
		}
		if bc.PathSuffix != "" {
			req.URL.Path = strings.TrimRight(req.URL.Path, "/") + "/" + strings.TrimLeft(bc.PathSuffix, "/")
		}
		if bc.QueryParam != "" {
			q := req.URL.Query()
			q.Set(bc.QueryParam, bc.QueryValue)
			req.URL.RawQuery = q.Encode()
		}
		for k, v := range bc.AddHeaders {
			req.Header.Set(k, v)
		}
		if bc.Body != "" {
			body = []byte(bc.Body)
		}
		raw := proxy.SerializeRequest(req, body)
		*r.checkLabel = "BCheck: " + bc.Name
		if r.cfg.BeforeSend != nil && !r.cfg.BeforeSend() {
			return
		}
		f := r.sender.SendWithOptions(r.ctx, raw, r.cfg.Scheme, r.cfg.Host, proxy.SendOptions{Tool: "scanner"})
		var evID int64
		if r.cfg.OnExchange != nil {
			evID = r.cfg.OnExchange("BCheck: "+bc.Name, raw, f)
		}
		if f == nil || f.Error != "" {
			continue
		}
		matched := false
		if bc.MatchStatus > 0 && f.StatusCode == bc.MatchStatus {
			matched = true
		}
		if bc.compiled != nil && (bc.compiled.MatchString(f.Response.DecodedBodyString()) || bc.compiled.Match(f.Response.Raw)) {
			matched = true
		}
		if bc.MatchTimeMs > 0 && f.Duration >= bc.MatchTimeMs {
			matched = true
		}
		if !matched {
			continue
		}
		// Explicit negative control block (when specified in YAML/JSON) suppresses matching baseline/benign control.
		if bc.Control != nil {
			ctrlReq := r.req.Clone(context.Background())
			if bc.Control.Method != "" {
				ctrlReq.Method = strings.ToUpper(strings.TrimSpace(bc.Control.Method))
			}
			if bc.Control.PathSuffix != "" {
				ctrlReq.URL.Path = strings.TrimRight(ctrlReq.URL.Path, "/") + "/" + strings.TrimLeft(bc.Control.PathSuffix, "/")
			}
			if bc.Control.QueryParam != "" {
				q := ctrlReq.URL.Query()
				q.Set(bc.Control.QueryParam, bc.Control.QueryValue)
				ctrlReq.URL.RawQuery = q.Encode()
			}
			if cf := r.dispatch(proxy.SerializeRequest(ctrlReq, r.reqBody), false); cf != nil {
				ctrlRe := bc.Control.compiled
				if ctrlRe == nil && bc.Control.MatchRegex != "" {
					ctrlRe, _ = regexp.Compile("(?i)" + bc.Control.MatchRegex)
				}
				statusHit := bc.Control.MatchStatus > 0 && cf.StatusCode == bc.Control.MatchStatus
				regexHit := ctrlRe != nil && (ctrlRe.MatchString(cf.Response.DecodedBodyString()) || ctrlRe.Match(cf.Response.Raw))
				if statusHit || regexHit || (bc.Control.MatchStatus == 0 && ctrlRe == nil && similarNormalized(f.Response.DecodedBodyString(), cf.Response.DecodedBodyString())) {
					continue
				}
			}
		}
		// Negative control: suppress catch-all / SPA 200 matches or static baseline regex hits.
		if bc.PathSuffix != "" && bc.MatchTimeMs == 0 {
			ctrlReq := r.req.Clone(context.Background())
			ctrlReq.URL.Path = strings.TrimRight(r.req.URL.Path, "/") + "/vexar-neg-404-control-991"
			if cf := r.dispatch(proxy.SerializeRequest(ctrlReq, r.reqBody), false); cf != nil {
				cfStatusMatch := bc.MatchStatus > 0 && cf.StatusCode == bc.MatchStatus
				cfRegexMatch := bc.compiled != nil && bc.compiled.MatchString(cf.Response.DecodedBodyString())
				if (bc.MatchStatus > 0 && cfStatusMatch && (bc.compiled == nil || cfRegexMatch) && similarNormalized(f.Response.DecodedBodyString(), cf.Response.DecodedBodyString())) ||
					(bc.compiled != nil && cfRegexMatch && bc.MatchStatus == 0) {
					continue
				}
			}
		}
		if bc.PathSuffix == "" && bc.QueryParam == "" && bc.compiled != nil && bc.compiled.MatchString(r.baseBody) {
			continue
		}
		detail := bc.Detail
		if detail == "" {
			detail = fmt.Sprintf("BCheck rule %q matched status %d (%dms).", bc.Name, f.StatusCode, f.Duration)
		}
		*r.evidenceID = evID
		r.add(bc.Severity, "BCheck: "+bc.Name, detail)
		r.confirm(detail, r.baselineID, evID)
	}
}
