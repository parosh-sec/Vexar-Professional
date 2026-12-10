package activescan

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vexar/vexar/internal/proxy"
)

// PlanPoint is one insertable parameter as a plan preview reports it.
type PlanPoint struct {
	ID       string `json:"id"`
	Where    string `json:"where"`
	Label    string `json:"label"`
	Original string `json:"original,omitempty"`
}

// ScanPlan is what one active scan would do, computed without sending a single
// request. Operators and AI agents use it to approve scope and cost first.
type ScanPlan struct {
	Method            string      `json:"method"`
	URL               string      `json:"url"`
	Points            []PlanPoint `json:"points"`
	PointCount        int         `json:"point_count"`
	Checks            []string    `json:"checks"`
	EstimatedRequests int         `json:"estimated_requests"`
	Warnings          []string    `json:"warnings,omitempty"`
}

// estimateRequests mirrors the request accounting Run uses. Keeping it in one
// place means the plan preview can never drift from the real scan.
func estimateRequests(cfg Config, pointCount int) int {
	enabled := func(key string) bool {
		if cfg.EnabledChecks == nil {
			return true
		}
		return slices.Contains(cfg.EnabledChecks, key)
	}
	perPoint := 0
	for _, key := range []string{"reflection", "sql_error", "nosqli", "traversal", "redirect", "ssti", "crlf"} {
		if enabled(key) {
			perPoint++
		}
	}
	if cfg.Aggressive {
		for _, key := range []string{"boolean_sql", "timing", "ssrf", "oast_blind"} {
			if enabled(key) {
				perPoint++
			}
		}
	}
	if cfg.Plus && enabled("plus_param") {
		perPoint++
	}
	total := 1 + pointCount*perPoint
	for _, key := range []string{"cors", "jwt", "cache_poison", "cache_deception", "graphql", "oauth", "xxe", "ws_cswsh"} {
		if enabled(key) {
			total++
		}
	}
	if cfg.Aggressive && enabled("smuggling") {
		total++
	}
	if cfg.Plus {
		if enabled("plus_host") {
			total++
		}
		if enabled("plus_request") {
			total++
		}
	}
	return total
}

// PlanRequest computes the insertion points, checks and estimated request
// count for one request without sending anything.
func PlanRequest(cfg Config) (ScanPlan, error) {
	if cfg.MaxParams <= 0 {
		cfg.MaxParams = 20
	}
	if cfg.TimeDelay <= 0 {
		cfg.TimeDelay = 3 * time.Second
	}
	baseReq, err := proxy.ParseRawRequest(cfg.Raw, cfg.Scheme, cfg.Host)
	if err != nil {
		return ScanPlan{}, fmt.Errorf("activescan: parse base request: %w", err)
	}
	baseBody := readBody(baseReq)
	points := filterPoints(collectPoints(baseReq, baseBody, cfg.MaxParams), cfg.SkipQuery, cfg.SkipBody, cfg.SkipJSON)
	if cfg.Plus {
		points = append(points, basicAuthPoints(baseReq, baseBody)...)
		if rem := cfg.MaxParams - len(points); rem > 0 {
			points = append(points, collectExtendedPoints(baseReq, baseBody, rem)...)
		}
	}

	plan := ScanPlan{
		Method:            baseReq.Method,
		URL:               baseReq.URL.String(),
		PointCount:        len(points),
		EstimatedRequests: estimateRequests(cfg, len(points)),
	}
	for _, p := range points {
		plan.Points = append(plan.Points, PlanPoint{
			ID:       p.where + ":" + p.label,
			Where:    p.where,
			Label:    p.label,
			Original: p.orig,
		})
	}

	for key, mode := range checkModes {
		switch {
		case cfg.EnabledChecks != nil && !slices.Contains(cfg.EnabledChecks, key):
			continue
		case mode == "aggressive" && !cfg.Aggressive:
			continue
		case mode == "plus" && !cfg.Plus:
			continue
		}
		plan.Checks = append(plan.Checks, key)
	}

	if len(points) == 0 {
		plan.Warnings = append(plan.Warnings, "No insertion points found: only request- and host-level checks will run.")
	}
	if len(points) >= cfg.MaxParams {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("Insertion points were capped at max_params=%d; raise it to cover the rest.", cfg.MaxParams))
	}
	switch strings.ToUpper(baseReq.Method) {
	case "POST", "PUT", "PATCH", "DELETE":
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("This is a %s request: every probe repeats the action against the server.", strings.ToUpper(baseReq.Method)))
	}
	if !cfg.Aggressive {
		plan.Warnings = append(plan.Warnings, "Aggressive checks (boolean/time SQLi, SSRF, blind OAST, smuggling) are disabled.")
	}
	plan.Warnings = append(plan.Warnings, "Request count is a lower bound: confirmation probes and timeout retries add requests.")
	return plan, nil
}
