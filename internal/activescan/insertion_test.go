package activescan

import (
	"bufio"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestCollectPointsCoversAllContexts(t *testing.T) {
	boundary := "----vexarTest"
	body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"field1\"\r\n\r\nvalue1\r\n" +
		"--" + boundary + "\r\nContent-Disposition: form-data; name=\"field2\"\r\n\r\nvalue2\r\n" +
		"--" + boundary + "--\r\n"
	raw := "POST /a/b/item.json?q=1 HTTP/1.1\r\nHost: app.target.com\r\nX-Custom: hello\r\nCookie: sid=abc; theme=dark\r\nContent-Type: multipart/form-data; boundary=" + boundary + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}

	pts := collectPoints(req, []byte(body), 200)
	byWhere := map[string][]string{}
	for _, p := range pts {
		byWhere[p.where] = append(byWhere[p.where], p.label)
	}

	for _, want := range []string{"query", "header", "cookie", "path", "multipart"} {
		if len(byWhere[want]) == 0 {
			t.Errorf("no insertion points for %q (got %v)", want, byWhere)
		}
	}
	if !contains(byWhere["header"], "X-Custom") {
		t.Errorf("missing header point X-Custom in %v", byWhere["header"])
	}
	if !contains(byWhere["cookie"], "sid") || !contains(byWhere["cookie"], "theme") {
		t.Errorf("missing cookie points in %v", byWhere["cookie"])
	}
	if !contains(byWhere["multipart"], "field1") || !contains(byWhere["multipart"], "field2") {
		t.Errorf("missing multipart points in %v", byWhere["multipart"])
	}
	for _, seg := range []string{"a", "b", "item.json"} {
		if !contains(byWhere["path"], seg) {
			t.Errorf("missing path point %q in %v", seg, byWhere["path"])
		}
	}
	for _, forbidden := range []string{"Host", "Content-Length"} {
		if contains(byWhere["header"], forbidden) {
			t.Errorf("%s must never be an insertion point", forbidden)
		}
	}

	// Every point must actually place the probe value into the request.
	for _, p := range pts {
		built := string(p.build("PROBE123"))
		if !strings.Contains(built, "PROBE123") {
			t.Errorf("%s/%s build() did not inject the probe:\n%s", p.where, p.label, built)
		}
	}
}

func TestCollectPointsRespectsCap(t *testing.T) {
	raw := "GET /x?q=1 HTTP/1.1\r\nHost: app.target.com\r\nCookie: sid=abc\r\nX-A: 1\r\nX-B: 2\r\n\r\n"
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if got := len(collectPoints(req, nil, 3)); got != 3 {
		t.Fatalf("cap not respected: got %d points", got)
	}
}

func TestCookiePairRewrite(t *testing.T) {
	h := "sid=abc; theme=dark"
	if got := setCookiePair(h, "sid", "XYZ"); got != "sid=XYZ; theme=dark" {
		t.Fatalf("got %q", got)
	}
	if got := setCookiePair(h, "new", "1"); got != "sid=abc; theme=dark; new=1" {
		t.Fatalf("got %q", got)
	}
}
