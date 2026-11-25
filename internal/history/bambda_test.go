package history

import (
	"net/http"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestBambdaFilterColumnAndDeduplicate(t *testing.T) {
	st := New(100)
	st.Add(&proxy.Flow{
		ID: 1, Method: "GET", Scheme: "https", Host: "api.test", Path: "/users?a=1",
		StatusCode: 200,
		Response:   proxy.Message{Headers: http.Header{"X-Server-Tag": {"alpha"}}, Body: []byte("ok")},
	})
	st.Add(&proxy.Flow{
		ID: 2, Method: "GET", Scheme: "https", Host: "api.test", Path: "/users?a=1",
		StatusCode: 200,
		Response:   proxy.Message{Headers: http.Header{"X-Server-Tag": {"alpha"}}, Body: []byte("ok")},
	})
	st.Add(&proxy.Flow{
		ID: 3, Method: "POST", Scheme: "https", Host: "api.test", Path: "/admin",
		StatusCode: 403,
		Response:   proxy.Message{Headers: http.Header{"X-Server-Tag": {"beta"}}, Body: []byte("denied")},
	})

	page := st.ListPage(Filter{
		Bambda:          `flow.statusCode === 200 && e.respHeader("X-Server-Tag") === "alpha"`,
		CustomColScript: `e.respHeader("X-Server-Tag")`,
		Deduplicate:     true,
	}, 0, 50)
	if page.Total != 1 || len(page.Entries) != 1 || page.Entries[0].CustomCol != "alpha" {
		t.Fatalf("expected 1 deduplicated bambda match with CustomCol=alpha, got %+v", page)
	}
}
