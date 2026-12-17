package activescan

import (
	"regexp"
	"strconv"
	"time"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// sqlErrRE mirrors the signatures used by the Intruder analyzer so a scan
// finding and an Intruder signal agree on what "SQL error" means.
var sqlErrRE = regexp.MustCompile(`(?i)(SQL syntax.*MySQL|Warning.*mysqli|valid MySQL result|MySqlClient\.|ORA-[0-9]{5}|PostgreSQL.*ERROR|Warning.*\bpg_|SQLite/JDBCDriver|SQLite.Exception|Unclosed quotation mark after the character string|Microsoft OLE DB Provider for ODBC Drivers|Incorrect syntax near|JDBC|SQLServerException|syntax error at or near|unterminated quoted string)`)

var sleepRE = regexp.MustCompile(`(?i)SLEEP\((\d+)\)|WAITFOR DELAY '0:0:(\d+)'|pg_sleep\((\d+)\)`)

// sqliCheck is the Phase-1 vertical slice: error-based detection, boolean
// pair differential (string and numeric contexts), and time-based
// confirmation at the Deep level.
var sqliCheck = Check{
	ID:        "sqli",
	Title:     "SQL injection",
	VulnClass: "sql-injection",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxPath, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "error", Payloads: []string{`'`, `"`, `')`, `")`, `1'`, `''`, `1''`}},
		{Level: 1, Role: "boolPair", Append: true, Payloads: []string{`' AND '1'='1`, `' AND '1'='2`}},
		{Level: 1, Role: "boolPair", Append: true, Payloads: []string{` AND 1=1`, ` AND 1=2`}},
		{Level: 2, Role: "error", Payloads: firstN(intruder.GetPresetWordlist("sqli_error_based"), 6)},
		{Level: 2, Role: "error", Payloads: sqlVariants()},
		{Level: 3, Role: "time", Append: true, Payloads: []string{
			`' AND SLEEP(5)-- -`,
			`' AND (SELECT pg_sleep(5))-- -`,
			`'; WAITFOR DELAY '0:0:5'-- -`,
		}},
	},
	Analyze: analyzeSQLi,
}

func firstN(in []string, n int) []string {
	if len(in) > n {
		return in[:n]
	}
	return in
}

func bodyOf(r *ProbeResult) string {
	if r == nil || r.Flow == nil {
		return ""
	}
	return r.Flow.Response.DecodedBodyString()
}

func statusOf(r *ProbeResult) int {
	if r == nil || r.Flow == nil {
		return 0
	}
	return r.Flow.StatusCode
}

func similar(a, b *ProbeResult) bool {
	if a == nil || b == nil || a.Flow == nil || b.Flow == nil {
		return false
	}
	if statusOf(a) != statusOf(b) {
		return false
	}
	la, lb := len(bodyOf(a)), len(bodyOf(b))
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

func analyzeSQLi(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	idxOf := func(g, i int) int {
		n := 0
		for x := 0; x < g && x < len(groups); x++ {
			n += len(groups[x])
		}
		return n + i
	}

	baseErr := sqlErrRE.FindString(bodyOf(base)) != ""

	// Error-based groups (role "error", any level).
	for g, grp := range defs {
		if grp.Role != "error" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" {
				continue
			}
			if m := sqlErrRE.FindString(bodyOf(r)); m != "" && !baseErr {
				conf := "firm"
				if grp.Level >= 2 {
					conf = "certain"
				}
				return &Analysis{Found: true, Confidence: conf, Evidence: idxOf(g, i),
					Detail: "Database error signature " + strconv.Quote(m) + " elicited by probe " + strconv.Quote(r.Payload) + " at " + pt.Location + " parameter '" + pt.Name + "'."}
			}
		}
	}

	// Boolean pair groups (role "boolPair"): payloads are [true, false].
	for g, grp := range defs {
		if grp.Role != "boolPair" || g >= len(groups) || len(groups[g]) < 2 {
			continue
		}
		tr, fa := groups[g][0], groups[g][1]
		if tr == nil || fa == nil || tr.Err != "" || fa.Err != "" {
			continue
		}
		// Both probes erroring identically is a WAF/500 wall, not boolean SQLi.
		if statusOf(tr) >= 500 && statusOf(fa) >= 500 && similar(tr, fa) {
			continue
		}
		if similar(tr, base) && !similar(fa, tr) {
			return &Analysis{Found: true, Confidence: "firm", Evidence: idxOf(g, 0),
				Detail: "Boolean differential at " + pt.Location + " parameter '" + pt.Name + "': true-condition probe (" + strconv.Quote(tr.Payload) + ") matches baseline while false-condition (" + strconv.Quote(fa.Payload) + ") diverges (status " + itoa(statusOf(tr)) + "→" + itoa(statusOf(fa)) + ", length " + itoa(len(bodyOf(tr))) + "→" + itoa(len(bodyOf(fa))) + ")."}
		}
	}

	// Time-based groups (role "time", Deep only): duration tracks the sleep.
	for g, grp := range defs {
		if grp.Role != "time" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" {
				continue
			}
			secs := sleepSeconds(r.Payload)
			if secs <= 0 {
				continue
			}
			want := time.Duration(secs) * time.Second
			if r.Duration >= want-1 && (base == nil || base.Duration < want-2) {
				return &Analysis{Found: true, Confidence: "firm", Evidence: idxOf(g, i),
					Detail: "Time-based SQLi at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " delayed the response to " + r.Duration.String() + "."}
			}
		}
	}
	return nil
}

func sleepSeconds(payload string) int {
	m := sleepRE.FindStringSubmatch(payload)
	if m == nil {
		return 0
	}
	for _, g := range m[1:] {
		if g != "" {
			if n, err := strconv.Atoi(g); err == nil {
				return n
			}
		}
	}
	return 0
}

func itoa(n int) string { return strconv.Itoa(n) }
