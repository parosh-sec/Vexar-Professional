package mcp

import (
	"net/http"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
	"github.com/vexar/vexar/internal/session"
)

func TestParseLoginForm(t *testing.T) {
	page := `<html><body><form method="post" action="/signin">
		<input type="hidden" name="csrf" value="tok123">
		<input name="email">
		<input type="password" name="pass">
		<input type="submit" value="Login">
	</form></body></html>`
	f, ok := parseLoginForm(page)
	if !ok {
		t.Fatal("expected a form with a password field")
	}
	if f.Method != "post" || f.Action != "/signin" {
		t.Fatalf("form = %+v", f)
	}
	if len(f.Fields) != 3 {
		t.Fatalf("fields = %+v", f.Fields)
	}
	if f.Fields[0].Name != "csrf" || f.Fields[0].Value != "tok123" {
		t.Fatalf("hidden field lost: %+v", f.Fields[0])
	}
}

func TestParseLoginFormRequiresPassword(t *testing.T) {
	if _, ok := parseLoginForm(`<form action="/x"><input name="q"></form>`); ok {
		t.Fatal("a form without a password field is not a login form")
	}
	if _, ok := parseLoginForm(`<p>no form</p>`); ok {
		t.Fatal("no form should not parse")
	}
}

func TestFillLoginDetectsFieldsAndKeepsHidden(t *testing.T) {
	f := loginForm{Fields: []loginField{
		{Name: "csrf", Value: "tok", Type: "hidden"},
		{Name: "email", Type: "text"},
		{Name: "pass", Type: "password"},
	}}
	vals, user, pass := fillLogin(f, "wiener", "peter", "", "", map[string]string{"totp": "123456"})
	if user != "email" || pass != "pass" {
		t.Fatalf("detected %s/%s", user, pass)
	}
	if vals.Get("csrf") != "tok" {
		t.Error("hidden csrf value was not preserved")
	}
	if vals.Get("totp") != "123456" {
		t.Error("extra field was not applied")
	}
	if vals.Get("email") != "wiener" || vals.Get("pass") != "peter" {
		t.Errorf("credentials not filled: %v", vals)
	}

	// Explicit field names win over detection.
	vals, user, pass = fillLogin(f, "u", "p", "email", "pass", nil)
	if user != "email" || pass != "pass" || vals.Get("email") != "u" {
		t.Errorf("explicit fields not honoured: %s/%s %v", user, pass, vals)
	}
}

func TestCookiesFromFlow(t *testing.T) {
	fl := &proxy.Flow{
		Host: "app.target.com:443",
		Response: proxy.Message{Headers: http.Header{
			"Set-Cookie": {"sid=abc; Path=/; HttpOnly", "theme=dark; Domain=.target.com; Secure; Path=/ui"},
		}},
	}
	cs := cookiesFromFlow(fl)
	if len(cs) != 2 {
		t.Fatalf("cookies = %+v", cs)
	}
	if cs[0].Name != "sid" || cs[0].Domain != "app.target.com" || !cs[0].HostOnly || !cs[0].HttpOnly {
		t.Errorf("host-only cookie = %+v", cs[0])
	}
	if cs[1].Domain != ".target.com" || !cs[1].Secure || cs[1].Path != "/ui" {
		t.Errorf("domain cookie = %+v", cs[1])
	}
}

func TestMergeCookiesReplacesSameIdentity(t *testing.T) {
	existing := []session.StoredCookie{{Name: "sid", Value: "old", Domain: "app.target.com", Path: "/"}}
	added := []session.StoredCookie{{Name: "sid", Value: "new", Domain: "app.target.com", Path: "/"}, {Name: "x", Value: "1", Domain: "app.target.com", Path: "/"}}
	merged := mergeCookies(existing, added)
	if len(merged) != 2 {
		t.Fatalf("merged = %+v", merged)
	}
	if merged[0].Value != "new" {
		t.Errorf("cookie not replaced: %+v", merged[0])
	}
}
