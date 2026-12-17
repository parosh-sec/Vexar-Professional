package activescan

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

// prototypePollutionCheck is the Phase-19 slice: merge-based pollution
// attempts (__proto__ / constructor.prototype via JSON body merge, root
// object replacement, and bracket query params), confirmed only when a
// clean victim request then observes the unique polluted key.
var prototypePollutionCheck = Check{
	ID:             "prototype_pollution",
	Title:          "Client-side prototype pollution",
	VulnClass:      "prototype-pollution",
	Severity:       scanner.Medium,
	ProtoPollution: true,
	Contexts:       []intruder.PayloadContext{intruder.CtxRaw},
	Groups: []ProbeGroup{
		{Level: 1, Role: "pp", Payloads: []string{"json-merge-proto", "query-proto"}},
		{Level: 2, Role: "pp", Payloads: []string{"json-merge-ctor", "json-root-proto", "query-ctor"}},
	},
	Analyze: nil,
}

// jsonMergeInject inserts a pollution object into a JSON object body text.
func jsonMergeInject(raw []byte, key, val, kind string) []byte {
	head, body, _ := strings.Cut(string(raw), "\r\n\r\n")
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") || !strings.HasSuffix(trimmed, "}") {
		return nil
	}
	var frag string
	if kind == "ctor" {
		frag = fmt.Sprintf(`,"constructor":{"prototype":{%q:%q}}`, key, val)
	} else {
		frag = fmt.Sprintf(`,"__proto__":{%q:%q}`, key, val)
	}
	inner := trimmed[:len(trimmed)-1]
	if inner == "{" {
		frag = strings.TrimPrefix(frag, ",")
	}
	newBody := inner + frag + "}"
	return []byte(head + "\r\n\r\n" + newBody)
}

// jsonRootReplace replaces the whole JSON body with a pollution object.
func jsonRootReplace(raw []byte, key, val, kind string) []byte {
	head, _, _ := strings.Cut(string(raw), "\r\n\r\n")
	var body string
	if kind == "ctor" {
		body = fmt.Sprintf(`{"constructor":{"prototype":{%q:%q}}}`, key, val)
	} else {
		body = fmt.Sprintf(`{"__proto__":{%q:%q}}`, key, val)
	}
	// Fix Content-Length if present so the request stays well-formed.
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if k, _, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			lines[i] = fmt.Sprintf("Content-Length: %d", len(body))
		}
	}
	return []byte(strings.Join(lines, "\r\n") + "\r\n\r\n" + body)
}

// queryAppendPollution appends a bracket-notation pollution pair to the
// request target query.
func queryAppendPollution(raw []byte, key, val, kind string) []byte {
	s := string(raw)
	parts := strings.SplitN(s, "\n", 2)
	if len(parts) < 2 {
		return nil
	}
	line := strings.TrimRight(parts[0], "\r")
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil
	}
	target := fields[1]
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	var pair string
	if kind == "ctor" {
		pair = fmt.Sprintf("constructor[prototype][%s]=%s", key, val)
	} else {
		pair = fmt.Sprintf("__proto__[%s]=%s", key, val)
	}
	fields[1] = target + sep + pair
	return []byte(strings.Join(fields, " ") + "\r\n" + parts[1])
}

func (r *Runner) runPrototypePollutionCheck(ctx context.Context, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int) {
	tokenKey := randToken("vxpl")
	tokenVal := randToken("vxval")
	pt := InsertionPoint{Location: "request", Name: "request", Context: intruder.CtxRaw}
	if plan.base == nil || plan.base.Flow == nil {
		return
	}
	if strings.Contains(bodyOf(plan.base), tokenKey) {
		return // random token collision guard (paranoia)
	}
	var tentative string
	attempts := func() []struct {
		id  string
		raw []byte
	} {
		var list []struct {
			id  string
			raw []byte
		}
		add := func(id string, raw []byte) {
			if raw != nil {
				list = append(list, struct {
					id  string
					raw []byte
				}{id, raw})
			}
		}
		for _, g := range chk.Groups {
			if g.Level > maxLevel {
				continue
			}
			for _, id := range g.Payloads {
				switch id {
				case "json-merge-proto":
					add(id, jsonMergeInject(plan.seed.Raw, tokenKey, tokenVal, "proto"))
				case "json-merge-ctor":
					add(id, jsonMergeInject(plan.seed.Raw, tokenKey, tokenVal, "ctor"))
				case "json-root-proto":
					add(id, jsonRootReplace(plan.seed.Raw, tokenKey, tokenVal, "proto"))
				case "query-proto":
					add(id, queryAppendPollution(plan.seed.Raw, tokenKey, tokenVal, "proto"))
				case "query-ctor":
					add(id, queryAppendPollution(plan.seed.Raw, tokenKey, tokenVal, "ctor"))
				}
			}
		}
		return list
	}()
	for _, att := range attempts {
		if ctx.Err() != nil {
			return
		}
		res := r.send(ctx, limiter, plan.seed, att.raw, att.id)
		mu.Lock()
		task.Done++
		mu.Unlock()
		r.progress(task)
		if res == nil || res.Flow == nil {
			continue
		}
		if tentative == "" && strings.Contains(bodyOf(res), tokenKey) {
			tentative = "Possible prototype pollution via " + att.id + ": token key " + strconv.Quote(tokenKey) + " reflected in the merge response (pollution not confirmed on a clean request)."
		}
		// Victim: clean seed request must now observe the polluted key.
		victim := r.send(ctx, limiter, plan.seed, plan.seed.Raw, "")
		if victim != nil && victim.Flow != nil && strings.Contains(bodyOf(victim), tokenKey) {
			r.emitConfidence(task, mu, plan, pt, chk,
				"Prototype pollution confirmed via "+att.id+": polluted property "+strconv.Quote(tokenKey)+" (value "+strconv.Quote(tokenVal)+") served to a subsequent clean request.", "certain")
			return
		}
	}
	if tentative != "" {
		r.emitConfidence(task, mu, plan, pt, chk, tentative, "tentative")
	}
}
