package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildCSRFPoCPOSTForm(t *testing.T) {
	raw := []byte("POST /account/email HTTP/1.1\r\nHost: app.target.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nemail=new%40attacker.test&confirm=1")
	poc := buildCSRFPoC(raw, "https://app.target.com/account/email", false)
	for _, want := range []string{
		`action="https://app.target.com/account/email"`,
		`method="POST"`,
		`name="email" value="new@attacker.test"`,
		`name="confirm" value="1"`,
	} {
		if !strings.Contains(poc, want) {
			t.Errorf("PoC missing %q:\n%s", want, poc)
		}
	}
	if strings.Contains(poc, ".submit()") {
		t.Error("auto-submit script should be absent")
	}
}

func TestBuildCSRFPoCAutoSubmitGET(t *testing.T) {
	raw := []byte("GET /transfer?to=bob&amount=100 HTTP/1.1\r\nHost: app.target.com\r\n\r\n")
	poc := buildCSRFPoC(raw, "https://app.target.com/transfer?to=bob&amount=100", true)
	if !strings.Contains(poc, `method="GET"`) {
		t.Errorf("expected GET form:\n%s", poc)
	}
	if !strings.Contains(poc, "document.getElementById(\"poc\").submit()") {
		t.Error("expected auto-submit script")
	}
	for _, want := range []string{`name="to" value="bob"`, `name="amount" value="100"`} {
		if !strings.Contains(poc, want) {
			t.Errorf("PoC missing %q:\n%s", want, poc)
		}
	}
}

func TestBuildCSRFPoCJSONUsesFetch(t *testing.T) {
	raw := []byte("POST /api/user HTTP/1.1\r\nHost: app.target.com\r\nContent-Type: application/json\r\n\r\n{\"role\":\"admin\"}")
	poc := buildCSRFPoC(raw, "https://app.target.com/api/user", true)
	if !strings.Contains(poc, "fetch(") {
		t.Errorf("expected fetch-based PoC:\n%s", poc)
	}
	if !strings.Contains(poc, "text/plain") {
		t.Error("JSON PoC should use text/plain to avoid preflight")
	}
	if !strings.Contains(poc, "csrf();") {
		t.Error("expected auto-submit call")
	}
}

func TestExportHARInlineAndPath(t *testing.T) {
	var written string
	s := NewServer(Deps{
		Version: "test",
		ExportHARData: func() ([]byte, error) {
			return []byte(`{"log":{"entries":[]}}`), nil
		},
		ExportHARToPath: func(path string) error {
			written = path
			return nil
		},
	}, func() Options { return Options{Level: LevelRead} })

	res, _ := s.callTool("export_har", json.RawMessage(`{}`))
	if res.IsError || !strings.Contains(res.Content[0]["text"], `"entries":[]`) {
		t.Fatalf("inline export failed: %+v", res)
	}
	// Disk export must be blocked in LevelRead.
	res, _ = s.callTool("export_har", json.RawMessage(`{"path":"/tmp/out.har"}`))
	if !res.IsError {
		t.Fatalf("expected path export to be blocked in LevelRead, got %+v", res)
	}
	// Allowed in LevelReadWrite.
	sWrite := NewServer(Deps{
		Version: "test",
		ExportHARToPath: func(path string) error {
			written = path
			return nil
		},
	}, func() Options { return Options{Level: LevelReadWrite} })
	res, _ = sWrite.callTool("export_har", json.RawMessage(`{"path":"/tmp/out.har"}`))
	if res.IsError || !strings.HasSuffix(written, "/out.har") {
		t.Fatalf("path export failed: written=%q res=%+v", written, res)
	}
}

func TestExportHARInlineLimit(t *testing.T) {
	s := NewServer(Deps{
		Version:       "test",
		ExportHARData: func() ([]byte, error) { return []byte(strings.Repeat("x", 100)), nil },
	}, func() Options { return Options{Level: LevelRead} })
	res, _ := s.callTool("export_har", json.RawMessage(`{"max_bytes":10}`))
	if !res.IsError || !strings.Contains(res.Content[0]["text"], "inline limit") {
		t.Fatalf("expected size error, got %+v", res)
	}
}

func TestImportHARRequiresExactlyOneSource(t *testing.T) {
	s := NewServer(Deps{Version: "test"}, func() Options { return Options{Level: LevelReadWrite} })
	res, _ := s.callTool("import_har", json.RawMessage(`{}`))
	if !res.IsError {
		t.Fatal("expected an error when neither path nor har is given")
	}
	res, _ = s.callTool("import_har", json.RawMessage(`{"path":"a.har","har":"{}"}`))
	if !res.IsError {
		t.Fatal("expected an error when both are given")
	}
}

func TestImportHARFromPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "in.har")
	if err := os.WriteFile(path, []byte(`{"log":{"entries":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var imported string
	s := NewServer(Deps{
		Version:           "test",
		ImportHARFromPath: func(p string) error { imported = p; return nil },
	}, func() Options { return Options{Level: LevelReadWrite} })
	res, _ := s.callTool("import_har", json.RawMessage(`{"path":"`+path+`"}`))
	if res.IsError || imported != path {
		t.Fatalf("import failed: imported=%q res=%+v", imported, res)
	}
}

func TestLoadProjectRequiresConfirm(t *testing.T) {
	loaded := false
	s := NewServer(Deps{
		Version:             "test",
		LoadProjectFromPath: func(path string) error { loaded = true; return nil },
	}, func() Options { return Options{Level: LevelReadWrite} })
	res, _ := s.callTool("load_project", json.RawMessage(`{"path":"/tmp/p.vexar.db"}`))
	if !res.IsError || loaded {
		t.Fatalf("load without confirm should be rejected: loaded=%v res=%+v", loaded, res)
	}
	res, _ = s.callTool("load_project", json.RawMessage(`{"path":"/tmp/p.vexar.db","confirm":true}`))
	if res.IsError || !loaded {
		t.Fatalf("confirmed load failed: %+v", res)
	}
}
