package activescan

import (
	"sync"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestDiscoverPointsLeavesAllNonNoiseSelectableAndForSeedFilters(t *testing.T) {
	raw := []byte("POST /my-account/change-email HTTP/1.1\r\n" +
		"Host: lab.test\r\n" +
		"Cookie: session=abc123; theme=dark\r\n" +
		"X-CSRF-Token: hdrtok\r\n" +
		"Content-Type: application/x-www-form-urlencoded\r\n" +
		"Content-Length: 31\r\n\r\n" +
		"email=a%40b.com&csrf=tok1234567")

	// DiscoverPoints itself stays pure and truthful: CSRF/session remain selectable/mutable.
	rawPts := DiscoverPoints(raw)
	rawByKey := map[string]InsertionPoint{}
	for _, p := range rawPts {
		rawByKey[p.Location+":"+p.Name] = p
	}
	for _, key := range []string{"cookie:session", "header:X-CSRF-Token", "form:csrf", "cookie:theme", "form:email"} {
		pt, ok := rawByKey[key]
		if !ok {
			t.Fatalf("expected %q in raw DiscoverPoints, got %+v", key, rawByKey)
		}
		if !pt.Selected || !pt.Mutable {
			t.Errorf("expected raw DiscoverPoints %q to remain selected/mutable, got selected=%v mutable=%v", key, pt.Selected, pt.Mutable)
		}
	}

	// Default Config skips anti-CSRF & session tokens/cookies.
	defPts := DiscoverPointsForSeed(raw, 0, Config{})
	defByKey := map[string]InsertionPoint{}
	for _, p := range defPts {
		defByKey[p.Location+":"+p.Name] = p
	}
	for _, skipKey := range []string{"cookie:session", "header:X-CSRF-Token", "form:csrf"} {
		pt := defByKey[skipKey]
		if pt.Selected || pt.Mutable {
			t.Errorf("expected default Config to skip %q, got selected=%v mutable=%v", skipKey, pt.Selected, pt.Mutable)
		}
	}
	for _, keepKey := range []string{"cookie:theme", "form:email"} {
		pt := defByKey[keepKey]
		if !pt.Selected || !pt.Mutable {
			t.Errorf("expected default Config to keep %q, got selected=%v mutable=%v", keepKey, pt.Selected, pt.Mutable)
		}
	}

	// IncludeStateTokens=true opts back into fuzzing CSRF/session parameters.
	optInPts := DiscoverPointsForSeed(raw, 0, Config{IncludeStateTokens: true})
	optInByKey := map[string]InsertionPoint{}
	for _, p := range optInPts {
		optInByKey[p.Location+":"+p.Name] = p
	}
	for _, key := range []string{"cookie:session", "header:X-CSRF-Token", "form:csrf"} {
		pt := optInByKey[key]
		if !pt.Selected || !pt.Mutable {
			t.Errorf("expected IncludeStateTokens=true to keep %q, got selected=%v mutable=%v", key, pt.Selected, pt.Mutable)
		}
	}

	// IncludePointTypes does not bypass default state-token skip unless IncludeStateTokens=true.
	cookieOnly := DiscoverPointsForSeed(raw, 0, Config{IncludePointTypes: []string{"cookie"}})
	for _, p := range cookieOnly {
		if p.Location == "cookie" && p.Name == "session" && (p.Selected || p.Mutable) {
			t.Errorf("expected cookie:session to remain skipped with IncludePointTypes=[cookie] alone")
		}
		if p.Location == "cookie" && p.Name == "theme" && !p.Selected {
			t.Errorf("expected cookie:theme to be selected with IncludePointTypes=[cookie]")
		}
	}

	// ExcludeParams still skips matching parameter names even with IncludeStateTokens=true.
	excluded := DiscoverPointsForSeed(raw, 0, Config{IncludeStateTokens: true, ExcludeParams: []string{"EMAIL"}})
	for _, p := range excluded {
		if p.Name == "email" && p.Selected {
			t.Errorf("expected ExcludeParams to skip email (case-insensitive)")
		}
	}

	// Explicit SelectedPoints still overrides the default skip.
	csrfPt := rawByKey["form:csrf"]
	forced := DiscoverPointsForSeed(raw, 0, Config{
		SelectedPoints: []PointSelector{{Start: csrfPt.Start, End: csrfPt.End, Location: csrfPt.Location, Name: csrfPt.Name}},
	})
	if len(forced) != 1 || forced[0].Name != "csrf" || !forced[0].Selected {
		t.Fatalf("expected explicit SelectedPoints to force csrf, got %+v", forced)
	}
}

func TestCSRFInvalidationWarningFiresOnce(t *testing.T) {
	var mu sync.Mutex
	r := &Runner{}
	task := &Task{ID: "scan-csrf-warn"}
	r.activeMu = &mu
	r.activeTask = task

	var events []ScanEvent
	r.OnEvent = func(ev ScanEvent) {
		events = append(events, ev)
	}

	badFlow := &proxy.Flow{
		StatusCode: 400,
		Response: proxy.Message{
			Body: []byte("<html><body>Invalid CSRF token</body></html>"),
		},
	}

	for i := 0; i < 4; i++ {
		r.recordWAFResponseForCheck("sqli", badFlow)
	}
	mu.Lock()
	if len(task.Warnings) != 0 {
		mu.Unlock()
		t.Fatalf("expected no warning before threshold, got %v", task.Warnings)
	}
	mu.Unlock()

	// 5th matching response triggers warning once.
	r.recordWAFResponseForCheck("sqli", badFlow)
	// Further responses must not duplicate it.
	r.recordWAFResponseForCheck("xss", badFlow)

	mu.Lock()
	defer mu.Unlock()
	if len(task.Warnings) != 1 {
		t.Fatalf("expected exactly 1 CSRF warning, got %d: %v", len(task.Warnings), task.Warnings)
	}
	csrfEvents := 0
	for _, ev := range events {
		if ev.Kind == "csrf_session_invalid" {
			csrfEvents++
		}
	}
	if csrfEvents != 1 {
		t.Fatalf("expected exactly 1 csrf_session_invalid event, got %d", csrfEvents)
	}
}
