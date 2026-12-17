package activescan

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/pool"
	"github.com/vexar/vexar/internal/scanner"
)

// requestSmugglingCheck is the Phase-10c slice. Detection uses pipelined
// raw exchanges on one connection: a clean control exchange (seed +
// follow-up) establishes the expected response queue, then ambiguous
// CL/TE variants are tried. A poisoned follow-up response is certain
// evidence; an extra response (smuggled request executed by the origin)
// is firm. A first response ≥400 means the ambiguous request was rejected
// outright — no finding.
var requestSmugglingCheck = Check{
	ID:        "request_smuggling",
	Title:     "HTTP request smuggling",
	VulnClass: "request-smuggling",
	Severity:  scanner.High,
	Smuggling: true,
	Contexts:  []intruder.PayloadContext{intruder.CtxRaw},
	Groups: []ProbeGroup{
		{Level: 1, Role: "smuggle", Payloads: []string{"cl.te", "te.cl"}},
		{Level: 2, Role: "smuggle", Payloads: []string{"cl.te-space", "te.cl-xchunked", "cl.te-dup"}},
	},
	Analyze: nil,
}

type respSummary struct {
	Status int
	Body   string
}

func randToken(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// smuggleDialAddr resolves the dial address for a seed.
func smuggleDialAddr(seed SeedRequest) string {
	if strings.Contains(seed.Host, ":") {
		return seed.Host
	}
	if seed.Scheme == "http" {
		return seed.Host + ":80"
	}
	return seed.Host + ":443"
}

func (r *Runner) smuggleExchange(ctx context.Context, seed SeedRequest, writes [][]byte, limiter *pool.Limiter) []respSummary {
	if !r.waitPaused(ctx) {
		return nil
	}
	if !limiter.Acquire(ctx) {
		return nil
	}
	defer limiter.Release()
	dialer := net.Dialer{Timeout: 4 * time.Second}
	addr := smuggleDialAddr(seed)
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if seed.Scheme == "https" || seed.Scheme == "" {
		host := seed.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		tconn := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: host}) //nolint:gosec // scanner probes lab targets; cert verification is the operator's browser job
		if err := tconn.HandshakeContext(ctx); err != nil {
			return nil
		}
		conn = tconn
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	for _, w := range writes {
		if _, err := conn.Write(w); err != nil {
			return nil
		}
	}
	br := bufio.NewReader(conn)
	var out []respSummary
	for {
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			break
		}
		bodyBytes, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if rerr != nil && len(bodyBytes) == 0 {
			break
		}
		out = append(out, respSummary{Status: resp.StatusCode, Body: string(bodyBytes)})
		if len(out) >= 6 {
			break
		}
	}
	return out
}

// buildSmuggleRequest rewrites the seed request into a CL/TE-ambiguous
// request carrying a smuggled request for token.
func buildSmuggleRequest(seed SeedRequest, variant, token string) []byte {
	raw := string(seed.Raw)
	head, _, _ := strings.Cut(raw, "\r\n\r\n")
	if head == raw {
		head, _, _ = strings.Cut(raw, "\n\n")
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	smuggled := fmt.Sprintf("GET /%s HTTP/1.1\r\nHost: %s\r\n\r\n", token, seed.Host)

	var body string
	var injected []string
	switch variant {
	case "cl.te", "cl.te-space", "cl.te-dup":
		body = "0\r\n\r\n" + smuggled
		injected = append(injected, fmt.Sprintf("Content-Length: %d", len(body)))
		switch variant {
		case "cl.te":
			injected = append(injected, "Transfer-Encoding: chunked")
		case "cl.te-space":
			injected = append(injected, "Transfer-Encoding : chunked")
		case "cl.te-dup":
			injected = append(injected, "Transfer-Encoding: chunked", "Transfer-Encoding: identity")
		}
	case "te.cl", "te.cl-xchunked":
		chunkHeader := fmt.Sprintf("%x\r\n", len(smuggled))
		body = chunkHeader + smuggled + "\r\n0\r\n\r\n"
		injected = append(injected, fmt.Sprintf("Content-Length: %d", len(chunkHeader)))
		if variant == "te.cl-xchunked" {
			injected = append(injected, "Transfer-Encoding: xchunked")
		} else {
			injected = append(injected, "Transfer-Encoding: chunked")
		}
	default:
		return nil
	}

	kept := lines[:1]
	for _, line := range lines[1:] {
		key, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		if k == "content-length" || k == "transfer-encoding" || k == "connection" {
			continue
		}
		kept = append(kept, line)
	}
	kept = append(kept, injected...)
	return []byte(strings.Join(kept, "\r\n") + "\r\n\r\n" + body)
}

func followupRequest(seed SeedRequest, token string) []byte {
	return fmt.Appendf(nil, "GET /%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", token, seed.Host)
}

func similarSummaries(a, b respSummary) bool {
	if a.Status != b.Status {
		return false
	}
	diff := len(a.Body) - len(b.Body)
	if diff < 0 {
		diff = -diff
	}
	limit := (len(a.Body) + len(b.Body)) / 20
	if limit < 10 {
		limit = 10
	}
	return diff <= limit
}

// evaluateSmuggle applies the decision rules to one probe exchange.
func evaluateSmuggle(control []respSummary, resps []respSummary, variant, token string) (confidence, detail string, found bool) {
	if len(control) == 0 || len(resps) == 0 {
		return "", "", false
	}
	if resps[0].Status >= 400 {
		return "", "", false // ambiguous request rejected outright: safe handling
	}
	controlLast := control[len(control)-1]
	last := resps[len(resps)-1]
	if !similarSummaries(last, controlLast) {
		return "certain", fmt.Sprintf("Request smuggling (%s): follow-up response poisoned (status %d→%d, body differs from control) after ambiguous CL/TE request carrying smuggled /%s — front/back desync.", variant, controlLast.Status, last.Status, token), true
	}
	if len(resps) > len(control) {
		// Extra-response evidence alone is tentative: a single
		// TE-preferring origin (no hop pair) executes the smuggled
		// request as a legitimate next request and looks identical on
		// the wire. Certain requires a poisoned follow-up (above).
		return "tentative", fmt.Sprintf("Possible request smuggling (%s): smuggled request /%s executed by origin (extra response: %d vs control %d) after ambiguous CL/TE request — verify a front/back pair actually desyncs (single TE-preferring server looks identical).", variant, token, len(resps), len(control)), true
	}
	return "", "", false
}

// stripConnectionHeader removes any Connection header so pipelined
// exchanges are not torn down after the first response.
func stripConnectionHeader(raw []byte) []byte {
	head, rest, found := strings.Cut(string(raw), "\r\n\r\n")
	sep := "\r\n\r\n"
	if !found {
		head, rest, found = strings.Cut(string(raw), "\n\n")
		sep = "\n\n"
		if !found {
			return raw
		}
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	kept := lines[:0]
	for _, line := range lines {
		if key, _, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(key), "connection") {
			continue
		}
		kept = append(kept, line)
	}
	return []byte(strings.Join(kept, "\r\n") + sep + rest)
}

// seedHasBody reports whether the seed request carries a body worth
// making ambiguous (method with bodies, or an explicit length/TE header).
// Body-less GET seeds made CL/TE probes pure false-positive noise against
// ordinary TE-preferring servers.
func seedHasBody(raw []byte) bool {
	head, _, _ := strings.Cut(string(raw), "\r\n\r\n")
	for i, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		if i == 0 {
			method := strings.Fields(line)
			if len(method) > 0 {
				switch strings.ToUpper(method[0]) {
				case "POST", "PUT", "PATCH", "DELETE":
					return true
				}
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		if k == "transfer-encoding" {
			return true
		}
		if k == "content-length" {
			if n, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && n > 0 {
				return true
			}
		}
	}
	return false
}

func (r *Runner) runSmugglingCheck(ctx context.Context, limiter *pool.Limiter, task *Task, mu *sync.Mutex, plan seedPlan, chk Check, maxLevel int) {
	if !seedHasBody(plan.seed.Raw) {
		return
	}
	followToken := randToken("followup-")
	followup := followupRequest(plan.seed, followToken)
	control := r.smuggleExchange(ctx, plan.seed, [][]byte{stripConnectionHeader(plan.seed.Raw), followup}, limiter)
	if len(control) == 0 {
		return
	}
	pt := InsertionPoint{Location: "request", Name: "request", Context: intruder.CtxRaw}
	for _, g := range chk.Groups {
		if g.Level > maxLevel {
			continue
		}
		for _, variant := range g.Payloads {
			if ctx.Err() != nil {
				return
			}
			token := randToken("smuggled-")
			req1 := buildSmuggleRequest(plan.seed, variant, token)
			if req1 == nil {
				continue
			}
			resps := r.smuggleExchange(ctx, plan.seed, [][]byte{req1, followup}, limiter)
			mu.Lock()
			task.Done++
			mu.Unlock()
			r.progress(task)
			if conf, detail, found := evaluateSmuggle(control, resps, variant, token); found {
				r.emitConfidence(task, mu, plan, pt, chk, detail+" Probe variant "+strconv.Quote(variant)+".", conf)
				return
			}
		}
	}
}
