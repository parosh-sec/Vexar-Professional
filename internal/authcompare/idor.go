package authcompare

import (
	"context"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
)

var (
	numericSegmentRe = regexp.MustCompile(`^\d+$`)
	uuidSegmentRe    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func perturbUUID(u string) string {
	if !uuidSegmentRe.MatchString(u) {
		return ""
	}
	last := u[len(u)-1]
	repl := byte('1')
	if last == '1' || last == 'a' || last == 'A' {
		repl = '2'
	}
	return u[:len(u)-1] + string(repl)
}

// PerturbNumericIDs generates candidate requests where numeric path/query/JSON
// identifiers are shifted by +1/-1 to probe horizontal access control (IDOR/BOLA).
func PerturbNumericIDs(raw []byte, scheme, host string) [][]byte {
	req, err := proxy.ParseRawRequest(raw, scheme, host)
	if err != nil {
		return nil
	}
	var body []byte
	if req.Body != nil {
		var tmp strings.Builder
		buf := make([]byte, 4096)
		for {
			n, rerr := req.Body.Read(buf)
			if n > 0 {
				tmp.Write(buf[:n])
			}
			if rerr != nil {
				break
			}
		}
		body = []byte(tmp.String())
	}

	var probes [][]byte
	seen := make(map[string]bool)
	addProbe := func(b []byte) {
		s := string(b)
		if len(b) > 0 && !seen[s] {
			seen[s] = true
			probes = append(probes, b)
		}
	}

	// Path segments with integers or UUIDs (e.g. /api/users/42/orders or /api/orders/<uuid>)
	segs := strings.Split(strings.Trim(req.URL.Path, "/"), "/")
	for i, seg := range segs {
		if alt := perturbUUID(seg); alt != "" {
			dup := append([]string(nil), segs...)
			dup[i] = alt
			c := req.Clone(context.Background())
			c.URL.Path = "/" + strings.Join(dup, "/")
			addProbe(proxy.SerializeRequest(c, body))
			continue
		}
		if !numericSegmentRe.MatchString(seg) {
			continue
		}
		n, err := strconv.ParseInt(seg, 10, 64)
		if err != nil {
			continue
		}
		for _, delta := range []int64{1, -1} {
			cand := n + delta
			if cand < 0 {
				continue
			}
			dup := append([]string(nil), segs...)
			dup[i] = strconv.FormatInt(cand, 10)
			c := req.Clone(context.Background())
			c.URL.Path = "/" + strings.Join(dup, "/")
			addProbe(proxy.SerializeRequest(c, body))
		}
	}

	// Query string numeric or UUID params
	q := req.URL.Query()
	for k, vals := range q {
		if len(vals) == 0 {
			continue
		}
		if alt := perturbUUID(vals[0]); alt != "" {
			nq, _ := url.ParseQuery(req.URL.RawQuery)
			nq.Set(k, alt)
			c := req.Clone(context.Background())
			c.URL.RawQuery = nq.Encode()
			addProbe(proxy.SerializeRequest(c, body))
			continue
		}
		if !numericSegmentRe.MatchString(vals[0]) {
			continue
		}
		n, err := strconv.ParseInt(vals[0], 10, 64)
		if err != nil {
			continue
		}
		for _, delta := range []int64{1, -1} {
			cand := n + delta
			if cand < 0 {
				continue
			}
			nq, _ := url.ParseQuery(req.URL.RawQuery)
			nq.Set(k, strconv.FormatInt(cand, 10))
			c := req.Clone(context.Background())
			c.URL.RawQuery = nq.Encode()
			addProbe(proxy.SerializeRequest(c, body))
		}
	}

	// Top-level JSON integer ID fields (*id / id)
	var obj map[string]any
	if strings.Contains(strings.ToLower(req.Header.Get("Content-Type")), "json") && len(body) > 0 && json.Unmarshal(body, &obj) == nil {
		for k, v := range obj {
			lk := strings.ToLower(k)
			if lk != "id" && !strings.HasSuffix(lk, "_id") && !strings.HasSuffix(lk, "id") {
				continue
			}
			if strVal, ok := v.(string); ok {
				if alt := perturbUUID(strVal); alt != "" {
					cloneObj := make(map[string]any, len(obj))
					maps.Copy(cloneObj, obj)
					cloneObj[k] = alt
					if nb, merr := json.Marshal(cloneObj); merr == nil {
						addProbe(proxy.SerializeRequest(req.Clone(context.Background()), nb))
					}
				}
			}
			if num, ok := v.(float64); ok && num == float64(int64(num)) {
				n := int64(num)
				for _, delta := range []int64{1, -1} {
					if n+delta < 0 {
						continue
					}
					cloneObj := make(map[string]any, len(obj))
					maps.Copy(cloneObj, obj)
					cloneObj[k] = n + delta
					nb, merr := json.Marshal(cloneObj)
					if merr == nil {
						addProbe(proxy.SerializeRequest(req.Clone(context.Background()), nb))
					}
				}
			}
		}
	}
	return probes
}

// IDORLead describes a suspected horizontal/vertical authorization flaw ready for Finding promotion.
type IDORLead struct {
	FlowID int64
	Host   string
	URL    string
	Title  string
	Detail string
	Reason string
}

// RowsToLeads translates broken access control replay rows into scanner-promotable findings.
func RowsToLeads(rows []Row, hostLookup func(int64) string) []IDORLead {
	var leads []IDORLead
	for _, r := range rows {
		if r.BaselineStatus < 200 || r.BaselineStatus >= 300 {
			continue
		}
		host := ""
		if hostLookup != nil {
			host = hostLookup(r.FlowID)
		}
		for _, o := range r.Outcomes {
			if o.Verdict == "SAME_ACCESS" {
				leads = append(leads, IDORLead{
					FlowID: r.FlowID,
					Host:   host,
					URL:    r.URL,
					Title:  "Broken Access Control / BOLA across role " + o.RoleName,
					Detail: "Replaying " + r.Method + " " + r.URL + " as role '" + o.RoleName + "' achieved " + o.Reason + ".",
					Reason: "Role '" + o.RoleName + "' received equivalent access (" + o.Reason + ") to privileged baseline.",
				})
			}
		}
	}
	return leads
}

// DetectIDOR replays flows with adjacent object IDs to flag unauthorized cross-object data exposure.
func DetectIDOR(ctx context.Context, opts Options, flowIDs []int64) ([]IDORLead, error) {
	if opts.LookupFlow == nil {
		return nil, nil
	}
	if opts.Sender == nil {
		opts.Sender = proxy.NewSender(proxy.SenderConfig{InsecureUpstream: true})
	}
	var out []IDORLead
	for _, id := range flowIDs {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		f, ok := opts.LookupFlow(id)
		if !ok || f == nil || f.StatusCode < 200 || f.StatusCode >= 300 {
			continue
		}
		if opts.CheckTarget != nil {
			if err := opts.CheckTarget(f.Host); err != nil {
				return out, err
			}
		}
		probes := PerturbNumericIDs(f.Request.Raw, f.Scheme, f.Host)
		baseDec := f.Response.DecodedBody()
		for _, rawProbe := range probes {
			pf := opts.Sender.Send(ctx, rawProbe, f.Scheme, f.Host)
			if pf == nil || pf.Error != "" {
				continue
			}
			verdict, reason := ClassifyOutcome(f.StatusCode, baseDec, pf.StatusCode, pf.Response.DecodedBody())
			if verdict == "SAME_ACCESS" && string(pf.Response.DecodedBody()) != string(baseDec) {
				out = append(out, IDORLead{
					FlowID: f.ID,
					Host:   f.Host,
					URL:    f.URL,
					Title:  "Possible IDOR / BOLA via numeric identifier perturbation",
					Detail: "Perturbing numeric identifier on " + f.Method + " " + f.URL + " returned a distinct object with equivalent schema (" + reason + ").",
					Reason: reason,
				})
				break
			}
		}
	}
	return out, nil
}
