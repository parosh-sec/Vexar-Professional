package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vexar/vexar/internal/crawler"
	"github.com/vexar/vexar/internal/oast"
	"github.com/vexar/vexar/internal/proxy"
)

func TestCorrelateIntruderOASTMatchesPayload(t *testing.T) {
	s := NewServer(Deps{
		Version: "test",
		OASTGetInteractions: func(string) []oast.Interaction {
			return []oast.Interaction{{
				ID:         "i1",
				Protocol:   oast.ProtocolHTTP,
				RemoteAddr: "203.0.113.9:5000",
				QName:      "abc123.oast.pro",
				Timestamp:  time.Now(),
			}}
		},
		GetIntruderResults: func(offset, limit int) (string, int, []IntruderResultSummary) {
			if offset > 0 {
				return "completed", 2, nil
			}
			return "completed", 2, []IntruderResultSummary{
				{Index: 0, Payloads: []string{"http://abc123.oast.pro/x"}},
				{Index: 1, Payloads: []string{"nothing-here"}},
			}
		},
	}, func() Options { return Options{Level: LevelRead} })

	res := s.correlateIntruderOASTTool(nil)
	if len(res.Content) == 0 || !strings.Contains(res.Content[0]["text"], "correlated=1") {
		t.Fatalf("expected one correlation, got %v", res.Content)
	}
	matches, _ := res.StructuredContent["matches"].([]oastMatch)
	if len(matches) != 1 || matches[0].Index != 0 || !matches[0].Confirmed {
		t.Fatalf("unexpected matches: %+v", matches)
	}
}

func TestVerifyRequestFromFlowParsesFormAndCookies(t *testing.T) {
	raw := "POST /submit?x=1 HTTP/1.1\r\nHost: app.target.com\r\nCookie: sid=abc; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nname=test&msg=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
	flow := &proxy.Flow{
		Scheme: "https",
		Host:   "app.target.com",
		Request: proxy.Message{
			Raw: []byte(raw),
		},
	}
	req, err := verifyRequestFromFlow(flow, 500, true)
	if err != nil {
		t.Fatal(err)
	}
	if req.URL != "https://app.target.com/submit?x=1" {
		t.Errorf("url = %q", req.URL)
	}
	if req.Method != "POST" {
		t.Errorf("method = %q", req.Method)
	}
	if len(req.Cookies) != 2 || req.Cookies[0].Name != "sid" {
		t.Errorf("cookies = %+v", req.Cookies)
	}
	if req.FormFields["msg"] != `<script>alert(1)</script>` {
		t.Errorf("form field not decoded: %q", req.FormFields["msg"])
	}
}

func TestVerifyIntruderResultReportsConfirmedExecution(t *testing.T) {
	s := NewServer(Deps{
		Version: "test",
		GetIntruderFlow: func(runID string, index int) (*proxy.Flow, error) {
			return &proxy.Flow{
				Scheme: "https",
				Host:   "app.target.com",
				Request: proxy.Message{
					Raw: []byte("GET /?q=%3Cscript%3E HTTP/1.1\r\nHost: app.target.com\r\n\r\n"),
				},
			}, nil
		},
		VerifyBrowser: func(ctx context.Context, req crawler.VerifyRequest) (*crawler.VerifyResult, error) {
			return &crawler.VerifyResult{
				InitialURL: req.URL,
				FinalURL:   req.URL,
				Title:      "x",
				Dialogs:    []crawler.VerifyDialog{{Type: "alert", Message: "1"}},
			}, nil
		},
	}, func() Options { return Options{Level: LevelReadWrite} })

	res := s.verifyIntruderResultTool(context.Background(), json.RawMessage(`{"run_id":"7","index":0}`))
	sc := res.StructuredContent
	if sc["confirmed"] != true || sc["confidence"] != "confirmed" {
		t.Fatalf("expected confirmed, got %+v", sc)
	}
}

func TestVerifyRequestFromFlowRejectsEmpty(t *testing.T) {
	if _, err := verifyRequestFromFlow(&proxy.Flow{Request: proxy.Message{Headers: http.Header{}}}, 0, false); err == nil {
		t.Fatal("expected an error for a flow without a raw request")
	}
}
