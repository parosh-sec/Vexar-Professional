package mcp

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestDocsCatalogMatchesRegistry keeps docs/MCP_TOOLS.md honest. If a tool is
// added, removed or renamed, regenerate with: go run ./cmd/mcpdoc
func TestDocsCatalogMatchesRegistry(t *testing.T) {
	raw, err := os.ReadFile("../../docs/MCP_TOOLS.md")
	if err != nil {
		t.Fatalf("read docs/MCP_TOOLS.md: %v (run: go run ./cmd/mcpdoc)", err)
	}
	re := regexp.MustCompile("^\\| `([a-z0-9_]+)` \\|")
	var documented []string
	for _, line := range strings.Split(string(raw), "\n") {
		if m := re.FindStringSubmatch(line); m != nil {
			documented = append(documented, m[1])
		}
	}
	var actual []string
	for _, info := range Catalog() {
		actual = append(actual, info.Name)
	}
	sort.Strings(documented)
	sort.Strings(actual)
	if len(documented) != len(actual) {
		t.Fatalf("docs list %d tools, registry has %d (run: go run ./cmd/mcpdoc)", len(documented), len(actual))
	}
	for i := range actual {
		if documented[i] != actual[i] {
			t.Fatalf("docs/registry drift at %d: docs=%q registry=%q (run: go run ./cmd/mcpdoc)", i, documented[i], actual[i])
		}
	}
}
