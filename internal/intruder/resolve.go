package intruder

import (
	"crypto/rand"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

// ResolveVars holds the runtime values substituted into {{TOKEN}} placeholders.
// Only uppercase underscore tokens are recognised so that ${jndi:...} payloads
// survive untouched.
type ResolveVars struct {
	OASTDomain string
	OASTURL    string
	// GenerateOAST, when set, mints a fresh correlated OAST domain per payload
	// so callbacks map back to the exact Intruder payload row.
	GenerateOAST  func(param string) string
	AttackerHost  string
	TargetScheme  string
	TargetHost    string
	TargetDomain  string
	TargetPort    string
	TargetPath    string
	TargetEmail   string
	AttackerEmail string
	TargetOrg     string
	Param         string
	BaseValue     string
	Canary        string
	SessionCookie string
	Username      string
	Password      string
	Extra         map[string]string
}

// NewResolveVars returns ResolveVars with a fresh canary so a single attack run
// uses a stable, unique marker across every payload.
func NewResolveVars() ResolveVars {
	return ResolveVars{Canary: randomToken(10)}
}

var placeholderRE = regexp.MustCompile(`\{\{([A-Z0-9_]+)(?::([^}]+))?\}\}`)

// ResolvePayload replaces known {{TOKEN}} placeholders. Unknown tokens are
// left intact and reported, never silently dropped.
func ResolvePayload(tpl string, v ResolveVars) (string, []string) {
	var unresolved []string
	var probeOAST string
	getOAST := func() string {
		if probeOAST != "" {
			return probeOAST
		}
		if v.GenerateOAST != nil {
			if d := strings.TrimSpace(v.GenerateOAST(v.Param)); d != "" {
				probeOAST = d
				return probeOAST
			}
		}
		probeOAST = v.OASTDomain
		return probeOAST
	}
	out := placeholderRE.ReplaceAllStringFunc(tpl, func(m string) string {
		sub := placeholderRE.FindStringSubmatch(m)
		key := sub[1]
		arg := sub[2]
		if v.Extra != nil {
			if val, ok := v.Extra[key]; ok {
				return val
			}
		}
		switch key {
		case "OAST":
			d := getOAST()
			if d == "" {
				unresolved = append(unresolved, "OAST")
				return m
			}
			return d
		case "OAST_URL":
			if v.OASTURL != "" {
				return v.OASTURL
			}
			d := getOAST()
			if d == "" {
				unresolved = append(unresolved, "OAST_URL")
				return m
			}
			return "http://" + d
		case "ATTACKER_HOST":
			if v.AttackerHost == "" {
				if d := getOAST(); d != "" {
					return d
				}
				unresolved = append(unresolved, "ATTACKER_HOST")
				return m
			}
			return v.AttackerHost
		case "TARGET":
			if v.TargetHost == "" {
				unresolved = append(unresolved, "TARGET")
				return m
			}
			return v.TargetScheme + "://" + v.TargetHost
		case "TARGET_HOST":
			return v.TargetHost
		case "TARGET_DOMAIN":
			if v.TargetDomain != "" {
				return v.TargetDomain
			}
			return v.TargetHost
		case "SCHEME":
			return v.TargetScheme
		case "PORT":
			return v.TargetPort
		case "PATH":
			return v.TargetPath
		case "PARAM":
			return v.Param
		case "BASE":
			return v.BaseValue
		case "CANARY":
			if v.Canary != "" {
				return v.Canary
			}
			return randomToken(10)
		case "RANDOM":
			n := 8
			if arg != "" {
				if parsed, err := strconv.Atoi(arg); err == nil && parsed > 0 && parsed <= 256 {
					n = parsed
				}
			}
			return randomToken(n)
		case "SESSION":
			return v.SessionCookie
		case "USERNAME":
			return v.Username
		case "PASSWORD":
			return v.Password
		case "TARGET_EMAIL":
			return v.TargetEmail
		case "ATTACKER_EMAIL":
			if v.AttackerEmail != "" {
				return v.AttackerEmail
			}
			if v.AttackerHost != "" {
				return "attacker@" + v.AttackerHost
			}
			unresolved = append(unresolved, "ATTACKER_EMAIL")
			return m
		case "TARGET_ORG":
			return v.TargetOrg
		default:
			unresolved = append(unresolved, key)
			return m
		}
	})
	return out, unresolved
}

// ResolveResult reports the outcome of resolving a payload set.
type ResolveResult struct {
	Payloads       []string
	Skipped        int
	Unresolved     map[string]int
	SkippedReasons map[string]int
	HadUnresolved  bool
}

// ResolveList resolves every payload in a set. Payloads that still contain an
// unresolved token are skipped rather than sent literally, because sending
// "{{OAST}}" to a target is noise. The returned map counts unresolved tokens so
// the UI and MCP can explain exactly what was skipped.
func ResolveList(list []string, v ResolveVars) ResolveResult {
	res := ResolveResult{
		Payloads:       make([]string, 0, len(list)),
		Unresolved:     map[string]int{},
		SkippedReasons: map[string]int{},
	}
	for _, p := range list {
		out, unresolved := ResolvePayload(p, v)
		if len(unresolved) > 0 {
			res.Skipped++
			res.HadUnresolved = true
			res.SkippedReasons["unresolved_placeholder"]++
			for _, u := range unresolved {
				res.Unresolved[u]++
			}
			continue
		}
		res.Payloads = append(res.Payloads, out)
	}
	return res
}

// NeedsPlaceholder reports whether the template references the given token.
func NeedsPlaceholder(tpl, token string) bool {
	return strings.Contains(tpl, "{{"+token+"}}")
}

// randomToken returns a lowercase hex token of length n.
func randomToken(n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]byte, (n+1)/2)
	if _, err := rand.Read(b); err != nil {
		// Fall back to a deterministic-ish value rather than panicking.
		for i := range b {
			b[i] = byte(i * 7)
		}
	}
	return hex.EncodeToString(b)[:n]
}
