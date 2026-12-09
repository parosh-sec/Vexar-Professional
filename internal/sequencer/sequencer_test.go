package sequencer

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestExtractFromResponseModes(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc123def456; Path=/; HttpOnly\r\nX-CSRF-Token: tok_9988\r\nContent-Type: application/json\r\n\r\n{\"auth\":{\"token\":\"jwt_xyz\"}}"

	tok, err := ExtractFromResponse(raw, ExtractConfig{Mode: "cookie", Param: "sid"})
	if err != nil || tok != "abc123def456" {
		t.Fatalf("cookie extraction failed: tok=%q err=%v", tok, err)
	}
	tok, err = ExtractFromResponse(raw, ExtractConfig{Mode: "header", Param: "x-csrf-token"})
	if err != nil || tok != "tok_9988" {
		t.Fatalf("header extraction failed: tok=%q err=%v", tok, err)
	}
	tok, err = ExtractFromResponse(raw, ExtractConfig{Mode: "json", Param: "auth.token"})
	if err != nil || tok != "jwt_xyz" {
		t.Fatalf("json extraction failed: tok=%q err=%v", tok, err)
	}
	tok, err = ExtractFromResponse(raw, ExtractConfig{Mode: "regex", Param: `sid=([a-z0-9]+)`, Target: "headers"})
	if err != nil || tok != "abc123def456" {
		t.Fatalf("regex extraction failed: tok=%q err=%v", tok, err)
	}
}

func TestAnalyzeConfidenceAndRandomVsWeak(t *testing.T) {
	// Insufficient samples (< 30) must report Insufficient confidence.
	small := Analyze([]string{"a1b2c3d4", "e5f60718"})
	if small.Confidence != "Insufficient" {
		t.Fatalf("expected Insufficient confidence for 2 samples, got %q", small.Confidence)
	}
	if !strings.Contains(small.Limitations, "does NOT prove") {
		t.Fatalf("expected explicit limitation disclaimer, got %q", small.Limitations)
	}

	// Predictable / duplicate tokens.
	weakList := make([]string, 120)
	for i := range weakList {
		weakList[i] = fmt.Sprintf("00000%03d", i%10)
	}
	weak := Analyze(weakList)
	if weak.DuplicateCount == 0 || weak.Confidence != "Moderate" {
		t.Fatalf("expected duplicates & Moderate confidence, got %+v", weak)
	}

	// Random 128-bit hex tokens (120 samples).
	strongList := make([]string, 120)
	buf := make([]byte, 16)
	for i := range strongList {
		if _, err := rand.Read(buf); err != nil {
			t.Fatal(err)
		}
		strongList[i] = hex.EncodeToString(buf)
	}
	strong := Analyze(strongList)
	if strong.DuplicateCount != 0 || strong.UniqueCount != 120 || strong.Charset != "hex-lower" {
		t.Fatalf("unexpected strong report: %+v", strong)
	}
	if strong.EstimatedTotalEntropyBits < 90 {
		t.Fatalf("expected high entropy bits for 32-char hex tokens, got %.2f", strong.EstimatedTotalEntropyBits)
	}

	js, err := ExportJSON(strong, strongList[:2])
	if err != nil || !strings.Contains(js, `"estimatedTotalEntropyBits"`) {
		t.Fatalf("ExportJSON failed: err=%v", err)
	}
	csvOut := ExportCSV(strong, strongList[:2])
	if !strings.Contains(csvOut, "sample_count,120") {
		t.Fatalf("ExportCSV failed: %s", csvOut)
	}
}
