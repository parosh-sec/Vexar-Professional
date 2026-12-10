package activescan

import (
	"strings"
	"testing"
)

func TestDOMXSSCandidatesThroughVariable(t *testing.T) {
	body := `<script>
        document.write('<img src="/resources/images/tracker.gif?searchTerms='+query+'">');
        var query = (new URLSearchParams(window.location.search)).get('search');
    </script>`
	got := domXSSCandidates(body)
	if len(got) == 0 {
		t.Fatal("split source/sink flow was not detected")
	}
	if !strings.Contains(got[0], "document.write") {
		t.Errorf("snippet = %q", got[0])
	}
}

func TestDOMXSSCandidatesDirect(t *testing.T) {
	got := domXSSCandidates(`el.innerHTML = location.hash;`)
	if len(got) == 0 {
		t.Fatal("direct sink was not detected")
	}
}

func TestDOMXSSCandidatesNoFlow(t *testing.T) {
	if got := domXSSCandidates(`document.write('<p>static</p>'); var x = 1;`); len(got) != 0 {
		t.Fatalf("unexpected candidates: %v", got)
	}
	if got := domXSSCandidates(`var q = location.search; console.log(q);`); len(got) != 0 {
		t.Fatalf("source without sink reported: %v", got)
	}
}
