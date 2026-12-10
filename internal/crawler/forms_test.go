package crawler

import (
	"net/url"
	"strings"
	"testing"
)

const formFixture = `<html><body>
<form action="/search" method="get">
  <input type="text" name="q">
  <input type="submit" name="go" value="Search">
</form>
<form action="/login" method="post">
  <input type="hidden" name="csrf" value="tok-123">
  <input type="text" name="user" value="alice">
  <input type="password" name="pass">
  <input type="checkbox" name="remember" checked>
  <input type="checkbox" name="admin" value="1">
  <textarea name="bio">hello world</textarea>
  <select name="role">
    <option value="">-- pick --</option>
    <option value="editor" selected>Editor</option>
    <option value="admin">Admin</option>
  </select>
  <button type="submit" name="commit" value="Login">Login</button>
</form>
<form action="/account/delete" method="post"><input name="confirm"></form>
</body></html>`

func TestExtractFormsParsesFields(t *testing.T) {
	forms := extractForms(formFixture)
	if len(forms) != 3 {
		t.Fatalf("forms = %d, want 3", len(forms))
	}

	search := forms[0]
	if search.Method != "get" || search.Action != "/search" {
		t.Fatalf("search form = %+v", search)
	}
	if len(search.Fields) != 2 {
		t.Fatalf("search fields = %+v", search.Fields)
	}

	login := forms[1]
	if login.Method != "post" || login.Action != "/login" {
		t.Fatalf("login form = %+v", login)
	}
	got := map[string]FormField{}
	for _, f := range login.Fields {
		got[f.Name] = f
	}
	if got["csrf"].Value != "tok-123" {
		t.Errorf("hidden csrf value = %q", got["csrf"].Value)
	}
	if !got["remember"].Checked {
		t.Error("remember checkbox should be checked")
	}
	if got["admin"].Checked {
		t.Error("admin checkbox should not be checked")
	}
	if got["bio"].Value != "hello world" {
		t.Errorf("textarea value = %q", got["bio"].Value)
	}
	if got["role"].Value != "editor" {
		t.Errorf("select value = %q, want editor", got["role"].Value)
	}
	if _, ok := got["commit"]; ok {
		t.Error("submit buttons must not become form fields")
	}
}

func TestFormSubmissionEncodesValues(t *testing.T) {
	forms := extractForms(formFixture)
	login := forms[1]

	body, contentType, _, err := login.submission("vexar1", false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(contentType, "application/x-www-form-urlencoded") {
		t.Fatalf("content type = %q", contentType)
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatal(err)
	}
	if vals.Get("csrf") != "tok-123" {
		t.Errorf("csrf = %q", vals.Get("csrf"))
	}
	if vals.Get("user") != "alice" {
		t.Errorf("user = %q", vals.Get("user"))
	}
	if vals.Get("pass") == "" {
		t.Error("empty password should get a placeholder")
	}
	if vals.Get("remember") != "on" {
		t.Errorf("checked checkbox = %q, want on", vals.Get("remember"))
	}
	if vals.Has("admin") {
		t.Error("unchecked checkbox must not be submitted")
	}
	if vals.Get("role") != "editor" {
		t.Errorf("role = %q", vals.Get("role"))
	}

	getQuery := func() string {
		_, _, q, _ := forms[0].submission("vexar1", false)
		return q
	}()
	if !strings.Contains(getQuery, "q=vexar1") {
		t.Errorf("GET query = %q", getQuery)
	}
}

func TestDestructiveFormDetection(t *testing.T) {
	if extractForms(`<form action="/account/delete" method="post"></form>`)[0].Destructive() != true {
		t.Error("delete form should be destructive")
	}
	if extractForms(`<form action="/logout" method="post"></form>`)[0].Destructive() != true {
		t.Error("logout form should be destructive")
	}
	if extractForms(`<form action="/search" method="get"><input name="q"></form>`)[0].Destructive() {
		t.Error("search form should be safe")
	}
}

func TestFormKeyDeduplicatesSiteWideForms(t *testing.T) {
	a := extractForms(`<form action="/search" method="get"><input name="q"></form>`)[0]
	b := extractForms(`<form action="/search" method="get"><input name="q" value="x"></form>`)[0]
	if a.Key() != b.Key() {
		t.Errorf("expected identical keys, got %q and %q", a.Key(), b.Key())
	}
}

func TestExtractHTMLLinksIncludesGETFormParams(t *testing.T) {
	links := extractHTMLLinks(formFixture)
	found := false
	for _, l := range links {
		if strings.HasPrefix(l, "/search?") && strings.Contains(l, "q=") {
			found = true
		}
	}
	if !found {
		t.Fatalf("GET form parameters missing from links: %v", links)
	}
}

func TestMultipartSubmission(t *testing.T) {
	form := extractForms(`<form action="/upload" method="post" enctype="multipart/form-data">
		<input type="text" name="title" value="doc">
		<input type="file" name="file">
	</form>`)[0]
	body, contentType, _, err := form.submission("vexar1", true)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(contentType, "multipart/form-data; boundary=") {
		t.Fatalf("content type = %q", contentType)
	}
	if !strings.Contains(string(body), `name="title"`) || !strings.Contains(string(body), "doc") {
		t.Errorf("body missing text field: %s", body)
	}
	if !strings.Contains(string(body), `name="file"; filename="vexar.txt"`) {
		t.Errorf("body missing placeholder file: %s", body)
	}
}
