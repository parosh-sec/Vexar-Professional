package activescan

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

// --- LDAP injection --------------------------------------------------------

var ldapErrRE = regexp.MustCompile(`(?i)(javax\.naming|ldap.{0,20}exception|invalidsearchfilter|bad search filter|com\.sun\.jndi|directory operation failed)`)

var ldapCheck = Check{
	ID:        "ldap_injection",
	Title:     "LDAP injection",
	VulnClass: "ldap-injection",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "ldap", Payloads: []string{
			`*`, `admin*`, `*)(objectClass=*`, `*|*`,
		}},
		{Level: 2, Role: "ldap", Payloads: append(
			firstN(intruder.GetPresetWordlist("ldap_injection"), 8),
			`*)(|(objectClass=*)`, `*))(|(objectClass=*))`,
		)},
	},
	Analyze: analyzeLDAP,
}

func analyzeLDAP(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	var tentative *Analysis
	for g, grp := range defs {
		if grp.Role != "ldap" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			if m := ldapErrRE.FindString(body); m != "" && ldapErrRE.FindString(baseBody) == "" {
				return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
					Detail: "LDAP error signature " + strconv.Quote(m) + " elicited by probe " + strconv.Quote(r.Payload) + " at " + pt.Location + " parameter '" + pt.Name + "' (absent from baseline)."}
			}
			// Wildcard differential: significantly more results than
			// baseline, without merely echoing the probe back.
			if tentative == nil && !strings.Contains(body, r.Payload) {
				bl, rl := len(baseBody), len(body)
				if bl > 0 && rl > bl*3/2 && statusOf(r) == statusOf(base) {
					tentative = &Analysis{Found: true, Confidence: "tentative", Evidence: flatIndex(groups, g, i),
						Detail: "Possible LDAP injection at " + pt.Location + " parameter '" + pt.Name + "': wildcard probe " + strconv.Quote(r.Payload) + " returned substantially more data (" + itoa(rl) + " vs baseline " + itoa(bl) + " bytes) without an error signature."}
				}
			}
		}
	}
	return tentative
}

// --- XPath injection -------------------------------------------------------

var xpathErrRE = regexp.MustCompile(`(?i)(javax\.xml\.xpath|xpathexception|org\.w3c\.dom\.xpath|invalid expression.*xpath|error.*xquery)`)

var xpathCheck = Check{
	ID:        "xpath_injection",
	Title:     "XPath injection",
	VulnClass: "xpath-injection",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxXML, intruder.CtxRaw,
	},
	Groups: []ProbeGroup{
		{Level: 1, Role: "xpath", Payloads: []string{`'`, `"`, `']`, `1']`}},
		{Level: 1, Role: "xpathbool", Append: true, Payloads: []string{`' or '1'='1`, `' or '1'='2`}},
		{Level: 2, Role: "xpath", Payloads: firstN(intruder.GetPresetWordlist("xpath_injection"), 6)},
	},
	Analyze: analyzeXPath,
}

func analyzeXPath(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	if xpathErrRE.FindString(baseBody) == "" {
		for g, grp := range defs {
			if grp.Role != "xpath" || g >= len(groups) {
				continue
			}
			for i, r := range groups[g] {
				if r == nil || r.Err != "" || r.Flow == nil {
					continue
				}
				if m := xpathErrRE.FindString(bodyOf(r)); m != "" {
					return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
						Detail: "XPath error signature " + strconv.Quote(m) + " elicited by probe " + strconv.Quote(r.Payload) + " at " + pt.Location + " parameter '" + pt.Name + "' (absent from baseline)."}
				}
			}
		}
	}
	// Boolean differential (same discipline as SQLi): true≈baseline, false diverges.
	for g, grp := range defs {
		if grp.Role != "xpathbool" || g >= len(groups) || len(groups[g]) < 2 {
			continue
		}
		tr, fa := groups[g][0], groups[g][1]
		if tr == nil || fa == nil || tr.Err != "" || fa.Err != "" {
			continue
		}
		if statusOf(tr) >= 500 && statusOf(fa) >= 500 && similarMasked(base, tr, fa) {
			continue
		}
		if similarMasked(base, tr, base) && !similarMasked(base, fa, tr) {
			return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, 0),
				Detail: "XPath boolean differential at " + pt.Location + " parameter '" + pt.Name + "': true-condition probe matches baseline while false-condition diverges (status " + itoa(statusOf(tr)) + "→" + itoa(statusOf(fa)) + ")."}
		}
	}
	return nil
}

// --- NoSQL injection -------------------------------------------------------

var nosqlErrRE = regexp.MustCompile(`(?i)(MongoError|MongoServerError|unknown operator|unexpected token.*\$|Cast to \w+ failed)`)

var nosqlSuccessMarkers = []string{"dashboard", "welcome back", "logout", "my account"}

var nosqlCheck = Check{
	ID:        "nosql_injection",
	Title:     "NoSQL injection",
	VulnClass: "nosql-injection",
	Severity:  scanner.High,
	Contexts: []intruder.PayloadContext{
		intruder.CtxQuery, intruder.CtxForm, intruder.CtxJSON, intruder.CtxRaw,
	},
	// Operator payloads only make sense as JSON objects (raw points) or as
	// bracket-syntax values in query/form parameters.
	Locations: []string{"json-raw", "json", "query", "form"},
	Groups: []ProbeGroup{
		{Level: 1, Role: "nosql", Payloads: []string{
			`{"$gt":""}`, `{"$ne":null}`, `{"$regex":".*"}`,
		}},
		{Level: 2, Role: "nosql", Payloads: append(
			firstN(intruder.GetPresetWordlist("nosql_auth_bypass"), 6),
			firstN(intruder.GetPresetWordlist("nosql_operators"), 4)...,
		)},
	},
	Analyze: analyzeNoSQL,
}

func analyzeNoSQL(base *ProbeResult, defs []ProbeGroup, cfg Config, groups [][]*ProbeResult, pt InsertionPoint) *Analysis {
	if base == nil || base.Flow == nil {
		return nil
	}
	baseBody := bodyOf(base)
	baseLoc := ""
	if base.Flow != nil {
		baseLoc = base.Flow.Response.Headers.Get("Location")
	}
	for g, grp := range defs {
		if grp.Role != "nosql" || g >= len(groups) {
			continue
		}
		for i, r := range groups[g] {
			if r == nil || r.Err != "" || r.Flow == nil {
				continue
			}
			body := bodyOf(r)
			if m := nosqlErrRE.FindString(body); m != "" && nosqlErrRE.FindString(baseBody) == "" {
				return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
					Detail: "NoSQL error signature " + strconv.Quote(m) + " elicited by probe " + strconv.Quote(r.Payload) + " at " + pt.Location + " parameter '" + pt.Name + "' (absent from baseline)."}
			}
			loc := r.Flow.Response.Headers.Get("Location")
			lowerBody := strings.ToLower(body)
			for _, marker := range nosqlSuccessMarkers {
				if strings.Contains(lowerBody, marker) && !strings.Contains(strings.ToLower(baseBody), marker) {
					return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
						Detail: "Authentication bypass via NoSQL operators at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " reached authenticated content (" + strconv.Quote(marker) + ") absent from baseline (failed-login) response."}
				}
			}
			if loc != "" && loc != baseLoc && strings.Contains(strings.ToLower(loc), "dashboard") && !strings.Contains(strings.ToLower(baseLoc), "dashboard") {
				return &Analysis{Found: true, Confidence: "firm", Evidence: flatIndex(groups, g, i),
					Detail: "Authentication bypass via NoSQL operators at " + pt.Location + " parameter '" + pt.Name + "': probe " + strconv.Quote(r.Payload) + " redirected to " + strconv.Quote(loc) + " from baseline " + strconv.Quote(baseLoc) + "."}
			}
		}
	}
	return nil
}
