package scanner

import (
	"regexp"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
)

// DOM-based XSS can't be found from headers alone, and a full taint analysis is
// out of scope for a passive check. Instead this looks, in the JavaScript a
// page already served, for a dangerous sink (one that writes HTML or runs code)
// with an attacker-controllable source (the URL, referrer, name, cookie or web
// storage) close by. Both together is the shape of a DOM-XSS bug; it is a lead
// to review by hand, not a confirmed finding, so it reports as Low.

// domSink matches a sink that writes markup into the page or executes a string.
var domSink = regexp.MustCompile(`(?i)\.(innerHTML|outerHTML)\s*=|\.insertAdjacentHTML\s*\(|document\s*\.\s*write(ln)?\s*\(|\beval\s*\(|\.(html|after|before|append|prepend|replaceWith)\s*\(|\bnew\s+Function\s*\(|(location|location\s*\.\s*href)\s*=`)

// domSource matches input an attacker can influence through the browser.
var domSource = regexp.MustCompile(`(?i)location\s*\.\s*(hash|search|href|pathname)|\blocation\b|document\s*\.\s*(URL|documentURI|baseURI|referrer|cookie)|window\s*\.\s*name|\b(localStorage|sessionStorage)\b|\.\s*(hash|search)\b`)

// domSinkLabel is the sink name shown in a finding, from the matched text.
func domSinkLabel(match string) string {
	m := strings.ToLower(match)
	switch {
	case strings.Contains(m, "innerhtml"):
		return "innerHTML"
	case strings.Contains(m, "outerhtml"):
		return "outerHTML"
	case strings.Contains(m, "insertadjacent"):
		return "insertAdjacentHTML"
	case strings.Contains(m, "write"):
		return "document.write"
	case strings.Contains(m, "eval"):
		return "eval"
	case strings.Contains(m, "function"):
		return "new Function"
	case strings.Contains(m, "location"):
		return "location assignment"
	default:
		return "jQuery HTML sink"
	}
}

// domWindow is how far on each side of a sink a source still counts as feeding
// it. Kept small so unrelated code elsewhere in a bundle doesn't pair up.
const domWindow = 120

var (
	// document.domain relaxation assignment.
	domDomainAssignRE = regexp.MustCompile(`document\s*\.\s*domain\s*=[^=]`)
	// Anchor href assigned from a browser-controlled source (link manipulation).
	domLinkManipRE = regexp.MustCompile(`(?i)\.href\s*=\s*[^;]{0,120}(location\s*\.\s*(search|hash)|document\s*\.\s*(URL|documentURI)|window\s*\.\s*name)`)
	// postMessage listener registration.
	domMessageListenerRE = regexp.MustCompile(`(?i)addEventListener\s*\(\s*['"]message['"]`)
)

// domPassiveExtras covers additional DOM passive classes that are
// not sink/source XSS pairs: document.domain relaxation, link manipulation
// via .href assignment from browser-controlled sources, and postMessage
// listeners with no origin validation anywhere in the script.
func domPassiveExtras(f *proxy.Flow) []candidate {
	ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
	if !strings.Contains(ct, "html") && !strings.Contains(ct, "javascript") && !strings.Contains(ct, "ecmascript") {
		return nil
	}
	body := f.Response.DecodedBodyString()
	if len(body) == 0 || len(body) > 4<<20 {
		return nil
	}
	var out []candidate
	if m := domDomainAssignRE.FindString(body); m != "" {
		out = append(out, candidate{Medium, "Document domain manipulation (DOM-based)",
			"Script assigns document.domain (" + strings.TrimSpace(m) + "...); relaxing the origin boundary can expose sibling subdomains to XSS."})
	}
	if m := domLinkManipRE.FindString(body); m != "" {
		out = append(out, candidate{Info, "Link manipulation (DOM-based)",
			"Script assigns a link href from browser-controlled data (" + strings.TrimSpace(m) + "...); verify the target is validated."})
	}
	if domMessageListenerRE.MatchString(body) && !strings.Contains(body, ".origin") {
		out = append(out, candidate{Info, "HTML5 web message manipulation (DOM-based)",
			"Script listens for window 'message' events without any origin validation (.origin check); any site may post messages to this handler."})
	}
	return out
}

// domXSS scans an HTML or JavaScript response for sink/source pairs. It reports
// at most one finding per distinct sink so a big bundle can't flood the list.
func domXSS(f *proxy.Flow) []candidate {
	ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
	if !strings.Contains(ct, "html") && !strings.Contains(ct, "javascript") && !strings.Contains(ct, "ecmascript") {
		return nil
	}
	body := f.Response.DecodedBodyString()
	if len(body) == 0 || len(body) > 4<<20 {
		return nil // nothing to read, or too large to scan cheaply
	}

	var out []candidate
	seen := map[string]bool{}
	for _, loc := range domSink.FindAllStringIndex(body, -1) {
		label := domSinkLabel(body[loc[0]:loc[1]])
		if seen[label] {
			continue
		}
		lo := max(loc[0]-domWindow, 0)
		hi := min(loc[1]+domWindow, len(body))
		src := domSource.FindString(body[lo:hi])
		if src == "" {
			continue
		}
		seen[label] = true
		out = append(out, candidate{Low, "Potential DOM-based XSS (" + label + ")",
			"A client-side script feeds a browser-controlled source (" + strings.TrimSpace(src) +
				") into the " + label + " sink. If the value isn't sanitised this is DOM-based XSS; review the script by hand."})
		if len(out) >= 5 {
			break
		}
	}
	return out
}
