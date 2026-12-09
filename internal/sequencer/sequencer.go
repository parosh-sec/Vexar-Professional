// Package sequencer implements token extraction and statistical randomness /
// entropy analysis for session tokens, CSRF tokens, password-reset tokens, and API keys.
package sequencer

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ExtractConfig defines how a token is extracted from an HTTP response.
type ExtractConfig struct {
	Mode   string `json:"mode"`   // "cookie" | "header" | "regex" | "json"
	Param  string `json:"param"`  // cookie name, header name, regex pattern, or dot-path
	Target string `json:"target"` // "response" | "headers" | "body" (for regex)
}

// CharCount describes character frequency in the sample set.
type CharCount struct {
	Char  string `json:"char"`
	Count int    `json:"count"`
}

// TokenDuplicate describes a repeated token value.
type TokenDuplicate struct {
	Token string `json:"token"`
	Count int    `json:"count"`
}

// Report contains statistical randomness and entropy analysis results.
type Report struct {
	SampleCount               int              `json:"sampleCount"`
	UniqueCount               int              `json:"uniqueCount"`
	DuplicateCount            int              `json:"duplicateCount"`
	MinLength                 int              `json:"minLength"`
	MaxLength                 int              `json:"maxLength"`
	AvgLength                 float64          `json:"avgLength"`
	UniqueChars               int              `json:"uniqueChars"`
	Charset                   string           `json:"charset"`
	ShannonBitsPerChar        float64          `json:"shannonBitsPerChar"`
	EstimatedTotalEntropyBits float64          `json:"estimatedTotalEntropyBits"`
	MonobitRatio              float64          `json:"monobitRatio"`
	MonobitZScore             float64          `json:"monobitZScore"`
	MonobitPass               bool             `json:"monobitPass"`
	RunsRatio                 float64          `json:"runsRatio"`
	RunsPass                  bool             `json:"runsPass"`
	ByteChiSquared            float64          `json:"byteChiSquared"`
	ChiSquaredUniform         bool             `json:"chiSquaredUniform"`
	Confidence                string           `json:"confidence"` // Insufficient | Low | Moderate | High
	Summary                   string           `json:"summary"`
	Limitations               string           `json:"limitations"`
	TopDuplicates             []TokenDuplicate `json:"topDuplicates,omitempty"`
	TopChars                  []CharCount      `json:"topChars,omitempty"`
}

// ExtractFromResponse extracts a token from a raw HTTP response string.
func ExtractFromResponse(rawResp string, cfg ExtractConfig) (string, error) {
	if strings.TrimSpace(rawResp) == "" {
		return "", errors.New("empty response")
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	param := strings.TrimSpace(cfg.Param)
	if param == "" {
		return "", errors.New("extraction parameter is required")
	}

	hdrs, body := splitRawResponse(rawResp)

	switch mode {
	case "cookie":
		for _, line := range strings.Split(hdrs, "\n") {
			line = strings.TrimRight(line, "\r")
			colon := strings.IndexByte(line, ':')
			if colon <= 0 {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(line[:colon]), "Set-Cookie") {
				continue
			}
			val := strings.TrimSpace(line[colon+1:])
			semi := strings.IndexByte(val, ';')
			if semi >= 0 {
				val = val[:semi]
			}
			eq := strings.IndexByte(val, '=')
			if eq <= 0 {
				continue
			}
			cname := strings.TrimSpace(val[:eq])
			if cname == param {
				tok := strings.TrimSpace(val[eq+1:])
				if tok == "" {
					return "", fmt.Errorf("cookie %q is empty", param)
				}
				return tok, nil
			}
		}
		return "", fmt.Errorf("Set-Cookie %q not found", param)

	case "header":
		for _, line := range strings.Split(hdrs, "\n") {
			line = strings.TrimRight(line, "\r")
			colon := strings.IndexByte(line, ':')
			if colon <= 0 {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(line[:colon]), param) {
				tok := strings.TrimSpace(line[colon+1:])
				if tok == "" {
					return "", fmt.Errorf("header %q is empty", param)
				}
				return tok, nil
			}
		}
		return "", fmt.Errorf("header %q not found", param)

	case "json":
		var doc any
		if err := json.Unmarshal([]byte(strings.TrimSpace(body)), &doc); err != nil {
			return "", fmt.Errorf("response body is not valid JSON: %w", err)
		}
		cur := doc
		for _, part := range strings.Split(param, ".") {
			m, ok := cur.(map[string]any)
			if !ok {
				return "", fmt.Errorf("JSON path %q not found", param)
			}
			next, exists := m[part]
			if !exists {
				return "", fmt.Errorf("JSON path %q not found", param)
			}
			cur = next
		}
		if cur == nil {
			return "", fmt.Errorf("JSON path %q is null", param)
		}
		tok := strings.TrimSpace(fmt.Sprint(cur))
		if tok == "" {
			return "", fmt.Errorf("JSON path %q is empty", param)
		}
		return tok, nil

	case "regex":
		re, err := regexp.Compile(param)
		if err != nil {
			return "", fmt.Errorf("invalid regex: %w", err)
		}
		haystack := rawResp
		switch strings.ToLower(strings.TrimSpace(cfg.Target)) {
		case "headers":
			haystack = hdrs
		case "body":
			haystack = body
		}
		m := re.FindStringSubmatch(haystack)
		if len(m) == 0 {
			return "", errors.New("regex did not match response")
		}
		if len(m) > 1 && m[1] != "" {
			return m[1], nil
		}
		return m[0], nil

	default:
		return "", fmt.Errorf("unsupported extraction mode %q (expected cookie, header, json, or regex)", cfg.Mode)
	}
}

func splitRawResponse(raw string) (string, string) {
	if idx := strings.Index(raw, "\r\n\r\n"); idx >= 0 {
		return raw[:idx], raw[idx+4:]
	}
	if idx := strings.Index(raw, "\n\n"); idx >= 0 {
		return raw[:idx], raw[idx+2:]
	}
	return raw, ""
}

// ParseSampleLines splits a newline-delimited sample list into trimmed non-empty tokens.
func ParseSampleLines(raw string) []string {
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		t := strings.TrimSpace(strings.TrimRight(ln, "\r"))
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// Analyze computes statistical entropy, uniformity, bit-level balance, and duplicate metrics.
func Analyze(tokens []string) Report {
	clean := make([]string, 0, len(tokens))
	for _, t := range tokens {
		if s := strings.TrimSpace(t); s != "" {
			clean = append(clean, s)
		}
	}
	rep := Report{
		SampleCount: len(clean),
		Confidence:  confidenceForCount(len(clean)),
		Limitations: "Statistical tests can detect obvious weaknesses (low entropy, duplicates, sequential/biased distributions), but passing statistical randomness tests does NOT prove a token is generated by a cryptographically secure PRNG (CSPRNG).",
	}
	if len(clean) == 0 {
		rep.Summary = "No token samples collected yet. Collect or import samples to analyze."
		return rep
	}

	counts := make(map[string]int, len(clean))
	charFreq := make(map[byte]int)
	totalLen := 0
	minLen := len(clean[0])
	maxLen := len(clean[0])
	totalBytes := 0

	ones := 0
	totalBits := 0
	transitions := 0
	prevBit := -1

	for _, tok := range clean {
		counts[tok]++
		l := len(tok)
		totalLen += l
		if l < minLen {
			minLen = l
		}
		if l > maxLen {
			maxLen = l
		}
		for i := 0; i < l; i++ {
			b := tok[i]
			charFreq[b]++
			totalBytes++
			for bit := 7; bit >= 0; bit-- {
				v := int((b >> uint(bit)) & 1)
				if v == 1 {
					ones++
				}
				if prevBit != -1 && v != prevBit {
					transitions++
				}
				prevBit = v
				totalBits++
			}
		}
	}

	rep.UniqueCount = len(counts)
	rep.DuplicateCount = len(clean) - rep.UniqueCount
	rep.MinLength = minLen
	rep.MaxLength = maxLen
	rep.AvgLength = round2(float64(totalLen) / float64(len(clean)))
	rep.UniqueChars = len(charFreq)
	rep.Charset = detectCharset(charFreq)

	// Collect top duplicates (if any).
	if rep.DuplicateCount > 0 {
		dups := make([]TokenDuplicate, 0)
		for tok, c := range counts {
			if c > 1 {
				dups = append(dups, TokenDuplicate{Token: tok, Count: c})
			}
		}
		sort.Slice(dups, func(i, j int) bool {
			if dups[i].Count != dups[j].Count {
				return dups[i].Count > dups[j].Count
			}
			return dups[i].Token < dups[j].Token
		})
		if len(dups) > 10 {
			dups = dups[:10]
		}
		rep.TopDuplicates = dups
	}

	// Shannon entropy across observed byte alphabet.
	shannon := 0.0
	if totalBytes > 0 {
		for _, c := range charFreq {
			p := float64(c) / float64(totalBytes)
			if p > 0 {
				shannon -= p * math.Log2(p)
			}
		}
	}
	rep.ShannonBitsPerChar = round3(shannon)
	rep.EstimatedTotalEntropyBits = round2(shannon * rep.AvgLength)

	// Monobit balance & Z-score.
	if totalBits > 0 {
		rep.MonobitRatio = round4(float64(ones) / float64(totalBits))
		zeros := totalBits - ones
		rep.MonobitZScore = round3(math.Abs(float64(ones-zeros)) / math.Sqrt(float64(totalBits)))
		rep.MonobitPass = rep.MonobitZScore < 2.576 // 99% two-sided normal bound
	}

	// Bit runs transition ratio.
	if totalBits > 1 {
		expected := float64(totalBits-1) / 2.0
		rep.RunsRatio = round4(float64(transitions) / expected)
		// ASCII encoding introduces deterministic high-bit transitions, so allow wide tolerance [0.55, 1.45]
		rep.RunsPass = rep.RunsRatio >= 0.55 && rep.RunsRatio <= 1.45
	}

	// Chi-squared uniformity across observed character alphabet.
	if len(charFreq) > 1 && totalBytes > 0 {
		expected := float64(totalBytes) / float64(len(charFreq))
		chi2 := 0.0
		for _, c := range charFreq {
			diff := float64(c) - expected
			chi2 += (diff * diff) / expected
		}
		rep.ByteChiSquared = round2(chi2)
		df := float64(len(charFreq) - 1)
		// Rough critical bound ~ df + 3*sqrt(2*df)
		rep.ChiSquaredUniform = chi2 <= df+3.0*math.Sqrt(2.0*df)
	}

	// Top character frequencies.
	cc := make([]CharCount, 0, len(charFreq))
	for b, c := range charFreq {
		cc = append(cc, CharCount{Char: strconv.QuoteRuneToASCII(rune(b)), Count: c})
	}
	sort.Slice(cc, func(i, j int) bool {
		if cc[i].Count != cc[j].Count {
			return cc[i].Count > cc[j].Count
		}
		return cc[i].Char < cc[j].Char
	})
	if len(cc) > 12 {
		cc = cc[:12]
	}
	rep.TopChars = cc

	rep.Summary = buildSummary(rep)
	return rep
}

func confidenceForCount(n int) string {
	switch {
	case n < 30:
		return "Insufficient"
	case n < 100:
		return "Low"
	case n < 1000:
		return "Moderate"
	default:
		return "High"
	}
}

func buildSummary(r Report) string {
	if r.DuplicateCount > 0 {
		return fmt.Sprintf("Detected %d duplicate token(s) across %d samples (%s confidence). Token generation may be predictable or non-unique.", r.DuplicateCount, r.SampleCount, r.Confidence)
	}
	if r.SampleCount < 30 {
		return fmt.Sprintf("Only %d sample(s) analyzed (%s confidence). Collect at least 100–1,000+ samples before drawing conclusions about token randomness.", r.SampleCount, r.Confidence)
	}
	if r.EstimatedTotalEntropyBits < 64 {
		return fmt.Sprintf("Low estimated effective entropy (%.1f bits over avg length %.1f chars, %s confidence). Tokens below 64–128 bits may be vulnerable to guessing.", r.EstimatedTotalEntropyBits, r.AvgLength, r.Confidence)
	}
	return fmt.Sprintf("Observed %.1f bits estimated entropy across %d unique %s samples (%s statistical confidence; no duplicates detected).", r.EstimatedTotalEntropyBits, r.SampleCount, r.Charset, r.Confidence)
}

func detectCharset(freq map[byte]int) string {
	if len(freq) == 0 {
		return "empty"
	}
	allDigits := true
	allHexLower := true
	allHexUpper := true
	allAlphaNum := true
	allBase64 := true
	allBase64URL := true
	hasHyphen := false
	for b := range freq {
		isDigit := b >= '0' && b <= '9'
		isLower := b >= 'a' && b <= 'z'
		isUpper := b >= 'A' && b <= 'Z'
		isHexL := isDigit || (b >= 'a' && b <= 'f')
		isHexU := isDigit || (b >= 'A' && b <= 'F')
		if !isDigit {
			allDigits = false
		}
		if !isHexL {
			allHexLower = false
		}
		if !isHexU {
			allHexUpper = false
		}
		if !isDigit && !isLower && !isUpper {
			allAlphaNum = false
		}
		if !isDigit && !isLower && !isUpper && b != '+' && b != '/' && b != '=' {
			allBase64 = false
		}
		if !isDigit && !isLower && !isUpper && b != '-' && b != '_' && b != '=' {
			allBase64URL = false
		}
		if b == '-' {
			hasHyphen = true
		}
	}
	switch {
	case allDigits:
		return "digits"
	case allHexLower:
		return "hex-lower"
	case allHexUpper:
		return "hex-upper"
	case allAlphaNum:
		return "alphanumeric"
	case hasHyphen && allBase64URL:
		return "base64url/uuid"
	case allBase64URL:
		return "base64url"
	case allBase64:
		return "base64"
	default:
		return "mixed"
	}
}

// ExportJSON serializes the analysis report and samples as indented JSON.
func ExportJSON(rep Report, samples []string) (string, error) {
	payload := struct {
		Report  Report   `json:"report"`
		Samples []string `json:"samples"`
	}{
		Report:  rep,
		Samples: samples,
	}
	b, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ExportCSV serializes the analysis metrics and collected samples as CSV.
func ExportCSV(rep Report, samples []string) string {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"metric", "value"})
	_ = w.Write([]string{"sample_count", strconv.Itoa(rep.SampleCount)})
	_ = w.Write([]string{"unique_count", strconv.Itoa(rep.UniqueCount)})
	_ = w.Write([]string{"duplicate_count", strconv.Itoa(rep.DuplicateCount)})
	_ = w.Write([]string{"charset", rep.Charset})
	_ = w.Write([]string{"shannon_bits_per_char", fmt.Sprintf("%.3f", rep.ShannonBitsPerChar)})
	_ = w.Write([]string{"estimated_total_entropy_bits", fmt.Sprintf("%.2f", rep.EstimatedTotalEntropyBits)})
	_ = w.Write([]string{"monobit_ratio", fmt.Sprintf("%.4f", rep.MonobitRatio)})
	_ = w.Write([]string{"monobit_z_score", fmt.Sprintf("%.3f", rep.MonobitZScore)})
	_ = w.Write([]string{"byte_chi_squared", fmt.Sprintf("%.2f", rep.ByteChiSquared)})
	_ = w.Write([]string{"confidence", rep.Confidence})
	_ = w.Write([]string{"summary", rep.Summary})
	_ = w.Write([]string{"limitations", rep.Limitations})
	_ = w.Write([]string{})
	_ = w.Write([]string{"index", "token"})
	for i, s := range samples {
		_ = w.Write([]string{strconv.Itoa(i + 1), s})
	}
	w.Flush()
	return buf.String()
}

// Unused import guard for net/http if needed by callers, keep clean.
var _ = http.StatusOK

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round3(v float64) float64 { return math.Round(v*1000) / 1000 }
func round4(v float64) float64 { return math.Round(v*10000) / 10000 }
