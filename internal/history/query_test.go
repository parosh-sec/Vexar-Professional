package history

import (
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestParseQueryHTTPQL(t *testing.T) {
	s := New(0)
	s.Add(&proxy.Flow{
		ID:         1,
		Method:     "POST",
		Scheme:     "https",
		Host:       "api.example.com",
		Path:       "/v1/users?role=admin",
		URL:        "https://api.example.com/v1/users?role=admin",
		StatusCode: 201,
		Duration:   120,
		Edited:     true,
		Request:    proxy.Message{Body: []byte(`{"user":"alice"}`)},
		Response:   proxy.Message{Body: []byte(`{"ok":true}`)},
	})
	s.Add(&proxy.Flow{
		ID:         2,
		Method:     "GET",
		Scheme:     "https",
		Host:       "cdn.example.com",
		Path:       "/static/app.js",
		URL:        "https://cdn.example.com/static/app.js",
		StatusCode: 200,
		Duration:   15,
		Response:   proxy.Message{Body: []byte(`console.log(1)`)},
	})
	s.Add(&proxy.Flow{
		ID:         3,
		Method:     "DELETE",
		Scheme:     "https",
		Host:       "api.example.com",
		Path:       "/v1/users/99",
		URL:        "https://api.example.com/v1/users/99",
		StatusCode: 403,
		Duration:   45,
		Response:   proxy.Message{Body: []byte(`forbidden`)},
	})

	f1, err := Filter{Query: `req.method:POST AND resp.code>=200`}.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if got := s.List(f1); len(got) != 1 || got[0].Method != "POST" {
		t.Fatalf("expected 1 POST flow, got %+v", got)
	}

	f2, err := Filter{Query: `(req.host:api.example.com AND NOT req.method:DELETE) OR resp.status=403`}.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if got := s.List(f2); len(got) != 2 {
		t.Fatalf("expected 2 api flows, got %d", len(got))
	}

	f3, err := Filter{Query: `-req.ext:.js AND resp.body~"forbidden|ok"`}.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if got := s.List(f3); len(got) != 2 {
		t.Fatalf("expected 2 non-js flows matching body regex, got %d", len(got))
	}
}

func TestHTTPQLUTF8PostfixNotAndURLWithEquals(t *testing.T) {
	s := New(0)
	// Cyrillic "Рейс" contains UTF-8 byte 0xA0 (which rune(byte) previously mistook for U+00A0 NBSP whitespace).
	s.Add(&proxy.Flow{
		ID:         1,
		Method:     "POST",
		Scheme:     "https",
		Host:       "api.example.com",
		Path:       "/v1/users?role=admin&q=Рейс",
		URL:        "https://api.example.com/v1/users?role=admin&q=Рейс",
		StatusCode: 201,
		Request:    proxy.Message{Body: []byte(`{"route":"Рейс"}`)},
		Response:   proxy.Message{Body: []byte(`ok`)},
	})
	s.Add(&proxy.Flow{
		ID:         2,
		Method:     "POST",
		Scheme:     "https",
		Host:       "api.example.com",
		Path:       "/v1/users?role=guest",
		URL:        "https://api.example.com/v1/users?role=guest",
		StatusCode: 403,
		Response:   proxy.Message{Body: []byte(`forbidden`)},
	})

	// 1. Multi-byte UTF-8 bare search and field search containing 0xA0 byte.
	fUTF8, err := Filter{Query: `Рейс AND req.body:Рейс`}.Compile()
	if err != nil {
		t.Fatalf("UTF-8 Compile: %v", err)
	}
	if got := s.List(fUTF8); len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("expected 1 flow matching UTF-8 query, got %+v", got)
	}

	// 2. Postfix negation '!' after an earlier clause.
	fNot, err := Filter{Query: `req.method:POST !resp.code:403`}.Compile()
	if err != nil {
		t.Fatalf("Postfix ! Compile: %v", err)
	}
	if got := s.List(fNot); len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("expected 1 flow matching postfix ! query, got %+v", got)
	}

	// 3. '=' inside ':' url clause value must split on ':' first, not '='.
	fURL, err := Filter{Query: `req.url:https://api.example.com/v1/users?role=admin`}.Compile()
	if err != nil {
		t.Fatalf("URL= Compile: %v", err)
	}
	if got := s.List(fURL); len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("expected 1 flow matching req.url with = inside query, got %+v", got)
	}
}
