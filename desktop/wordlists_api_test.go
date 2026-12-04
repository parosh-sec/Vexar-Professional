package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestSearchWordlistsFullIndexAndMultiTokenRanking(t *testing.T) {
	root := t.TempDir()
	dnsDir := filepath.Join(root, "Discovery", "DNS")
	webDir := filepath.Join(root, "Discovery", "Web-Content")
	fuzzDir := filepath.Join(root, "Fuzzing")
	for _, d := range []string{dnsDir, webDir, fuzzDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Create 450 DNS wordlists that sort before Discovery/Web-Content alphabetically.
	for i := 0; i < 450; i++ {
		name := fmt.Sprintf("dns-%04d.txt", i)
		if err := os.WriteFile(filepath.Join(dnsDir, name), []byte("sub\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(webDir, "common.txt"), []byte("admin\napi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "raft-small-directories.txt"), []byte("api\nlogin\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fuzzDir, "XSS-Cheat-Sheet.txt"), []byte("<svg/onload=alert(1)>\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	a := testApp()

	// Previously maxFiles=400 stopped inside Discovery/DNS before reaching Web-Content.
	allWeb, err := a.SearchWordlists(root, "Discovery/Web-Content", "", true)
	if err != nil {
		t.Fatalf("SearchWordlists category failed: %v", err)
	}
	if allWeb.TotalIndexed != 453 {
		t.Fatalf("expected all 453 wordlists indexed, got %d", allWeb.TotalIndexed)
	}
	if allWeb.TotalMatched != 2 || len(allWeb.Items) != 2 {
		t.Fatalf("expected 2 Web-Content matches beyond the 450 DNS files, got %+v", allWeb)
	}

	// Multi-token search must match spaced keywords regardless of separator ("-" / "/").
	raftRes, err := a.SearchWordlists(root, "", "raft dir", false)
	if err != nil {
		t.Fatalf("SearchWordlists multi-token failed: %v", err)
	}
	if raftRes.TotalMatched != 1 || raftRes.Items[0].Name != "raft-small-directories.txt" {
		t.Fatalf("expected raft-small-directories.txt, got %+v", raftRes)
	}

	// Exact stem match ("common") should rank first cleanly.
	commonItems, err := a.ScanWordlistsFolder(root, "common")
	if err != nil || len(commonItems) != 1 || commonItems[0].Name != "common.txt" {
		t.Fatalf("expected ScanWordlistsFolder compat to find common.txt, got %+v err=%v", commonItems, err)
	}
}
