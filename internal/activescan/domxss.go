package activescan

import (
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// domXSSCheck is the Phase-10b DOM slice. It requires a BrowserVerifier on
// the Runner; without one the runner skips the check entirely. Confirmation
// is browser execution (dialog or instrumented DOM taint finding), gated by
// a clean-URL control verification per seed.
var domXSSCheck = Check{
	ID:        "xss_dom",
	Title:     "Cross-site scripting (DOM-based)",
	VulnClass: "cross-site-scripting",
	Severity:  scanner.High,
	Browser:   true,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxPath, intruder.CtxRaw, intruder.CtxAny,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "domxss", Payloads: []string{
			`<img src=x onerror=alert(1)>`,
			`<svg onload=alert(1)>`,
			`javascript:alert(1)`,
			`"><svg onload=alert(1)>`,
		}},
		{Level: 2, Role: "domxss", Payloads: firstN(intruder.GetPresetWordlist("xss_dom"), 6)},
	},
	// Analyze is unused for browser checks; the runner derives findings
	// directly from verifier results. Kept nil intentionally.
	Analyze: nil,
}
