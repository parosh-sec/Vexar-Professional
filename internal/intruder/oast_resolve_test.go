package intruder

import (
	"fmt"
	"strings"
	"testing"
)

func TestResolveListMintsUniqueOASTPerPayload(t *testing.T) {
	n := 0
	rv := ResolveVars{
		Param: "target",
		GenerateOAST: func(param string) string {
			n++
			return fmt.Sprintf("%s-%d.oast.test", param, n)
		},
	}
	res := ResolveList([]string{
		"http://{{OAST}}/?echo={{OAST}}",
		"{{OAST_URL}}/second",
	}, rv)
	if res.Skipped != 0 || len(res.Payloads) != 2 {
		t.Fatalf("unexpected resolve result: %+v", res)
	}
	if res.Payloads[0] != "http://target-1.oast.test/?echo=target-1.oast.test" {
		t.Fatalf("expected single domain reused within one payload, got %q", res.Payloads[0])
	}
	if !strings.HasPrefix(res.Payloads[1], "http://target-2.oast.test/") {
		t.Fatalf("expected fresh domain on second payload, got %q", res.Payloads[1])
	}
}
