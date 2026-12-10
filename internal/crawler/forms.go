package crawler

import (
	"context"
	"fmt"
	"mime/multipart"
	"net/url"
	"sort"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
	"golang.org/x/net/html"
)

// FormField is one submittable control of an HTML form.
type FormField struct {
	Name     string
	Type     string // text, hidden, password, email, checkbox, radio, select, textarea, file, ...
	Value    string
	Checked  bool
	Disabled bool
	Required bool
	Options  []string // <select>: option values in document order
}

// FormSpec is a parsed HTML form ready to be submitted by the crawler. Parsing
// and submission are separate so the same spec can be previewed by MCP without
// sending anything.
type FormSpec struct {
	Action  string      // raw action attribute; empty means "this page"
	Method  string      // "get" or "post"
	Enctype string      // application/x-www-form-urlencoded or multipart/form-data
	Fields  []FormField `json:"fields"`
}

// formDenyTokens are substrings that mark a form as state-changing or
// destructive. Such forms are only submitted when the operator explicitly
// enables unsafe form submission; a plain crawl must never delete data or log
// the session out.
var formDenyTokens = []string{
	"logout", "log-out", "signout", "sign-out", "delete", "remove", "destroy",
	"deactivate", "close-account", "closeaccount", "unsubscribe", "revoke",
	"terminate", "suspend", "disable", "purge", "wipe", "drop",
	"transfer", "withdraw", "payment", "purchase", "checkout", "buy-now",
	"refund", "payout", "deleteaccount", "cancel-account",
}

// Destructive reports whether submitting this form could change or destroy
// server state. The crawl loop skips those unless unsafe submission is on.
func (f FormSpec) Destructive() bool {
	hay := strings.ToLower(f.Action)
	for _, fld := range f.Fields {
		hay += " " + strings.ToLower(fld.Name)
	}
	for _, tok := range formDenyTokens {
		if strings.Contains(hay, tok) {
			return true
		}
	}
	return false
}

// Key returns a stable identity for de-duplicating identical forms discovered
// on many pages (for example a site-wide search box).
func (f FormSpec) Key() string {
	names := make([]string, 0, len(f.Fields))
	for _, fld := range f.Fields {
		if fld.Name != "" && fld.Type != "submit" && fld.Type != "button" && fld.Type != "image" {
			names = append(names, fld.Name)
		}
	}
	sort.Strings(names)
	return strings.ToLower(f.Method) + " " + strings.ToLower(strings.TrimSpace(f.Action)) + " " + strings.Join(names, ",")
}

// resolveFormAction turns a possibly relative action into an absolute URL. An
// empty action targets the page itself, matching browser behaviour.
func resolveFormAction(base *url.URL, raw string) string {
	if base == nil {
		return ""
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return base.String()
	}
	return resolveCandidateURL(base, raw)
}

// extractForms parses every <form> in an HTML document. It intentionally keeps
// the full field set (names, values, checked state, select options) because the
// crawler needs to replay forms the way a browser would.
func extractForms(body string) []FormSpec {
	var forms []FormSpec
	var cur *FormSpec
	curSelectIdx := -1
	var inTextarea bool
	var textarea strings.Builder
	var inOption bool
	var optionText strings.Builder
	var optionValue string
	var optionSelected bool

	flushTextarea := func() {
		if cur != nil && inTextarea {
			idx := len(cur.Fields) - 1
			if idx >= 0 {
				cur.Fields[idx].Value = textarea.String()
			}
		}
		textarea.Reset()
		inTextarea = false
	}

	commitOption := func() {
		if cur == nil || curSelectIdx < 0 || curSelectIdx >= len(cur.Fields) {
			inOption = false
			optionText.Reset()
			return
		}
		sel := &cur.Fields[curSelectIdx]
		val := optionValue
		if val == "" {
			val = strings.TrimSpace(optionText.String())
		}
		if val != "" {
			sel.Options = append(sel.Options, val)
			if optionSelected || len(sel.Options) == 1 {
				sel.Value = val
			}
		}
		inOption = false
		optionText.Reset()
		optionValue = ""
		optionSelected = false
	}

	tok := html.NewTokenizer(strings.NewReader(body))
	for {
		tt := tok.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.TextToken {
			if inTextarea {
				textarea.Write(tok.Text())
			}
			if inOption {
				optionText.Write(tok.Text())
			}
			continue
		}
		if tt == html.EndTagToken {
			t := tok.Token()
			switch strings.ToLower(t.Data) {
			case "form":
				flushTextarea()
				commitOption()
				cur = nil
				curSelectIdx = -1
			case "textarea":
				flushTextarea()
			case "select":
				commitOption()
				curSelectIdx = -1
			case "option":
				commitOption()
			}
			continue
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}

		t := tok.Token()
		tag := strings.ToLower(t.Data)

		if tag == "form" {
			flushTextarea()
			forms = append(forms, FormSpec{Method: "get", Enctype: "application/x-www-form-urlencoded"})
			cur = &forms[len(forms)-1]
			for _, a := range t.Attr {
				switch strings.ToLower(a.Key) {
				case "action":
					cur.Action = strings.TrimSpace(a.Val)
				case "method":
					if m := strings.ToLower(strings.TrimSpace(a.Val)); m == "post" {
						cur.Method = "post"
					}
				case "enctype":
					if e := strings.ToLower(strings.TrimSpace(a.Val)); e != "" {
						cur.Enctype = e
					}
				}
			}
			continue
		}

		if cur == nil {
			continue
		}

		switch tag {
		case "input":
			f := FormField{Type: "text"}
			for _, a := range t.Attr {
				k := strings.ToLower(a.Key)
				switch k {
				case "name":
					f.Name = strings.TrimSpace(a.Val)
				case "type":
					f.Type = strings.ToLower(strings.TrimSpace(a.Val))
				case "value":
					f.Value = a.Val
				case "checked":
					f.Checked = true
				case "disabled":
					f.Disabled = true
				case "required":
					f.Required = true
				}
			}
			if f.Type == "" {
				f.Type = "text"
			}
			if f.Name != "" && !f.Disabled {
				cur.Fields = append(cur.Fields, f)
			}
		case "select":
			f := FormField{Type: "select"}
			for _, a := range t.Attr {
				switch strings.ToLower(a.Key) {
				case "name":
					f.Name = strings.TrimSpace(a.Val)
				case "disabled":
					f.Disabled = true
				case "required":
					f.Required = true
				}
			}
			if f.Name != "" && !f.Disabled {
				cur.Fields = append(cur.Fields, f)
				curSelectIdx = len(cur.Fields) - 1
			} else {
				curSelectIdx = -1
			}
		case "option":
			if curSelectIdx < 0 {
				continue
			}
			commitOption()
			inOption = true
			optionValue = strings.TrimSpace(attrValue(t, "value"))
			optionSelected = attrPresent(t, "selected")
		case "textarea":
			f := FormField{Type: "textarea"}
			for _, a := range t.Attr {
				switch strings.ToLower(a.Key) {
				case "name":
					f.Name = strings.TrimSpace(a.Val)
				case "disabled":
					f.Disabled = true
				case "required":
					f.Required = true
				}
			}
			if f.Name != "" && !f.Disabled {
				cur.Fields = append(cur.Fields, f)
				inTextarea = true
				textarea.Reset()
			}
		}
	}
	flushTextarea()
	return forms
}

func attrValue(t html.Token, key string) string {
	for _, a := range t.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func attrPresent(t html.Token, key string) bool {
	for _, a := range t.Attr {
		if strings.EqualFold(a.Key, key) {
			return true
		}
	}
	return false
}

// fieldValue chooses the value the crawler sends for one field. Marker values
// make it obvious in the response which request produced the page.
func fieldValue(f FormField, marker string) (string, bool) {
	if f.Disabled {
		return "", false
	}
	switch f.Type {
	case "submit", "button", "reset", "image":
		return "", false
	case "checkbox", "radio":
		if !f.Checked {
			return "", false
		}
		if f.Value == "" {
			return "on", true
		}
		return f.Value, true
	case "file":
		return "", false
	case "hidden":
		return f.Value, true
	case "select":
		return f.Value, true
	case "password":
		if f.Value != "" {
			return f.Value, true
		}
		return "VexarPassw0rd!", true
	case "email":
		if f.Value != "" {
			return f.Value, true
		}
		return marker + "@example.com", true
	case "number", "range":
		if f.Value != "" {
			return f.Value, true
		}
		return "1", true
	case "tel":
		if f.Value != "" {
			return f.Value, true
		}
		return "5551234", true
	case "url":
		if f.Value != "" {
			return f.Value, true
		}
		return "https://example.com/", true
	case "date":
		if f.Value != "" {
			return f.Value, true
		}
		return "2024-01-01", true
	default:
		if f.Value != "" {
			return f.Value, true
		}
		return marker, true
	}
}

// submission builds the concrete request for a form. It returns the encoded
// body (or query string for GET) plus the Content-Type to send.
func (f FormSpec) submission(marker string, submitFiles bool) (body []byte, contentType string, query string, err error) {
	var pairs [][2]string
	for _, fld := range f.Fields {
		if fld.Type == "file" {
			if !submitFiles || fld.Name == "" {
				continue
			}
			pairs = append(pairs, [2]string{fld.Name, ""})
			continue
		}
		val, ok := fieldValue(fld, marker)
		if !ok {
			continue
		}
		pairs = append(pairs, [2]string{fld.Name, val})
	}

	if f.Method != "post" {
		q := url.Values{}
		for _, p := range pairs {
			q.Add(p[0], p[1])
		}
		return nil, "", q.Encode(), nil
	}

	if strings.Contains(f.Enctype, "multipart/form-data") {
		var buf strings.Builder
		mw := multipart.NewWriter(&buf)
		for _, p := range pairs {
			if p[1] == "" && hasFileField(f.Fields, p[0]) {
				fw, _ := mw.CreateFormFile(p[0], "vexar.txt")
				_, _ = fw.Write([]byte("vexar-crawler"))
				continue
			}
			_ = mw.WriteField(p[0], p[1])
		}
		_ = mw.Close()
		return []byte(buf.String()), mw.FormDataContentType(), "", nil
	}

	q := url.Values{}
	for _, p := range pairs {
		q.Add(p[0], p[1])
	}
	return []byte(q.Encode()), "application/x-www-form-urlencoded", "", nil
}

func hasFileField(fields []FormField, name string) bool {
	for _, f := range fields {
		if f.Name == name && f.Type == "file" {
			return true
		}
	}
	return false
}

// submitForm sends a parsed form and returns the resulting exchange so it lands
// in history, the site map and the scan planner like any other crawl flow.
func submitForm(ctx context.Context, sender *proxy.Sender, spec FormSpec, pageURL, cookieHeader, userAgent, marker string, submitFiles bool) *proxy.Flow {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	target := resolveFormAction(base, spec.Action)
	if target == "" {
		return nil
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return nil
	}
	if userAgent == "" {
		userAgent = defaultCrawlUserAgent
	}

	body, contentType, query, err := spec.submission(marker, submitFiles)
	if err != nil {
		return nil
	}

	uri := u.RequestURI()
	if uri == "" {
		uri = "/"
	}

	var raw strings.Builder
	if spec.Method == "post" {
		fmt.Fprintf(&raw, "POST %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n", uri, u.Host, userAgent)
		fmt.Fprintf(&raw, "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8\r\n")
		fmt.Fprintf(&raw, "Content-Type: %s\r\nContent-Length: %d\r\n", contentType, len(body))
		if cookieHeader != "" {
			fmt.Fprintf(&raw, "Cookie: %s\r\n", cookieHeader)
		}
		raw.WriteString("Connection: close\r\n\r\n")
		raw.Write(body)
	} else {
		if query != "" {
			sep := "?"
			if strings.Contains(uri, "?") {
				sep = "&"
			}
			uri += sep + query
		}
		fmt.Fprintf(&raw, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n", uri, u.Host, userAgent)
		fmt.Fprintf(&raw, "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8\r\n")
		if cookieHeader != "" {
			fmt.Fprintf(&raw, "Cookie: %s\r\n", cookieHeader)
		}
		raw.WriteString("Connection: close\r\n\r\n")
	}

	return sender.Send(ctx, []byte(raw.String()), u.Scheme, u.Host)
}

const defaultCrawlUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// extractFormsFromFlow parses forms out of a completed HTML exchange.
func extractFormsFromFlow(f *proxy.Flow) []FormSpec {
	if f == nil || f.Error != "" {
		return nil
	}
	ct := strings.ToLower(f.Response.Headers.Get("Content-Type"))
	body := f.Response.DecodedBodyString()
	if !strings.Contains(ct, "html") && !strings.Contains(strings.ToLower(body), "<form") {
		return nil
	}
	return extractForms(body)
}
