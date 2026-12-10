// Command mcpdoc regenerates docs/MCP_TOOLS.md from the MCP registry.
//
// Run from the repository root:
//
//	go run ./cmd/mcpdoc
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/vexar/vexar/internal/mcp"
)

func main() {
	tools := mcp.Catalog()
	var b strings.Builder
	b.WriteString("# VEXAR MCP Tool Catalog\n\n")
	b.WriteString("> Generated from the MCP registry (`internal/mcp`). Do not edit by hand.\n")
	b.WriteString("> Regenerate with `go run ./cmd/mcpdoc`.\n\n")
	fmt.Fprintf(&b, "**%d tools** — every one has a handler and is covered by the registry contract test.\n\n", len(tools))
	b.WriteString("| Tool | Access | Description |\n|---|---|---|\n")
	for _, t := range tools {
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", t.Name, t.Access, escape(t.Description))
	}
	if err := os.WriteFile("docs/MCP_TOOLS.md", []byte(b.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "mcpdoc:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote docs/MCP_TOOLS.md with %d tools\n", len(tools))
}

func escape(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
