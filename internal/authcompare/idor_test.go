package authcompare

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/vexar/vexar/internal/proxy"
)

func TestPerturbNumericIDsAndDetectIDOR(t *testing.T) {
	raw := []byte("POST /api/users/42/profile?org_id=10 HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\n\r\n{\"accountId\":7}")
	probes := PerturbNumericIDs(raw, "http", "api.example.com")
	if len(probes) < 4 {
		t.Fatalf("expected path/query/json ID perturbations, got %d", len(probes))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/orders/100":
			_, _ = fmt.Fprint(w, `{"orderId":100,"owner":"alice"}`)
		case "/api/orders/101":
			_, _ = fmt.Fprint(w, `{"orderId":101,"owner":"bob"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	baseFlow := &proxy.Flow{
		ID:         7,
		Scheme:     "http",
		Host:       host,
		Method:     "GET",
		URL:        srv.URL + "/api/orders/100",
		StatusCode: 200,
		Request:    proxy.Message{Raw: []byte("GET /api/orders/100 HTTP/1.1\r\nHost: " + host + "\r\nCookie: sid=alice\r\n\r\n")},
		Response:   proxy.Message{Body: []byte(`{"orderId":100,"owner":"alice"}`)},
	}

	leads, err := DetectIDOR(t.Context(), Options{
		LookupFlow: func(id int64) (*proxy.Flow, bool) {
			if id == 7 {
				return baseFlow, true
			}
			return nil, false
		},
	}, []int64{7})
	if err != nil {
		t.Fatalf("DetectIDOR: %v", err)
	}
	if len(leads) != 1 || !strings.Contains(leads[0].Title, "IDOR") {
		t.Fatalf("expected 1 IDOR lead, got %+v", leads)
	}
}
