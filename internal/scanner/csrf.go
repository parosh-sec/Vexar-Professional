package scanner

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/vexar/vexar/internal/proxy"
)

var csrfTokenNames = []string{
	"csrf", "xsrf", "_token", "authenticity_token", "anti-csrf", "__requestverificationtoken",
}

func checkCSRF(f *proxy.Flow) []candidate {
	if f == nil {
		return nil
	}
	method := strings.ToUpper(strings.TrimSpace(f.Method))
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return nil
	}
	// If authenticated exclusively via Bearer/API key (no session Cookie), CSRF does not apply.
	cookieHdr := f.Request.Headers.Get("Cookie")
	authHdr := strings.ToLower(f.Request.Headers.Get("Authorization"))
	if cookieHdr == "" || strings.HasPrefix(authHdr, "bearer ") {
		return nil
	}

	var out []candidate
	for k := range f.Request.Headers {
		lk := strings.ToLower(k)
		for _, tok := range csrfTokenNames {
			if strings.Contains(lk, tok) {
				return nil
			}
		}
	}
	bodyLower := strings.ToLower(f.Request.DecodedBodyString())
	if form, err := url.ParseQuery(bodyLower); err == nil {
		for k := range form {
			for _, tok := range csrfTokenNames {
				if strings.Contains(k, tok) {
					return nil
				}
			}
		}
	}
	for _, tok := range csrfTokenNames {
		if strings.Contains(bodyLower, `"`+tok) {
			return nil
		}
	}

	ct := strings.ToLower(f.Request.Headers.Get("Content-Type"))
	if strings.Contains(ct, "text/plain") || strings.Contains(ct, "application/x-www-form-urlencoded") || strings.Contains(ct, "multipart/form-data") {
		out = append(out, candidate{
			Low,
			"State-changing request without visible CSRF token",
			method + " request carries session Cookie without a recognized CSRF header or form token.",
		})
	} else if f.Request.Headers.Get("X-HTTP-Method-Override") != "" || f.Request.Headers.Get("X-Method-Override") != "" {
		out = append(out, candidate{
			Info,
			"HTTP method override header in use",
			"Request carries a method-override header which may bypass reverse-proxy method controls.",
		})
	}
	return out
}
