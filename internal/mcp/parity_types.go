package mcp

import "encoding/json"

// CrawlAuditRequest is the MCP-facing shape of a Crawl & Audit run. It mirrors
// desktop.CrawlAuditConfig but stays JSON-only so the mcp package never imports
// the desktop package.
type CrawlAuditRequest struct {
	TaskID          string          `json:"task_id,omitempty"`
	SeedURL         string          `json:"seed_url"`
	MaxDepth        int             `json:"max_depth,omitempty"`
	MaxPages        int             `json:"max_pages,omitempty"`
	Concurrency     int             `json:"concurrency,omitempty"`
	RateLimitMs     int             `json:"rate_limit_ms,omitempty"`
	UseBrowser      bool            `json:"use_browser,omitempty"`
	AutoBrowser     bool            `json:"auto_browser,omitempty"`
	ParseRobots     bool            `json:"parse_robots,omitempty"`
	SkipStatic      bool            `json:"skip_static,omitempty"`
	ExcludePatterns []string        `json:"exclude_patterns,omitempty"`
	SiteOptions     json.RawMessage `json:"site_options,omitempty"`
}

// CrawlAuditState reports the stage of the active Crawl & Audit workflow.
type CrawlAuditState struct {
	TaskID  string `json:"taskId"`
	Stage   string `json:"stage"`
	SeedURL string `json:"seedUrl"`
	Host    string `json:"host"`
	Message string `json:"message,omitempty"`
}

// JWTCrackResult reports the outcome of an HMAC secret search.
type JWTCrackResult struct {
	Found  bool   `json:"found"`
	Secret string `json:"secret,omitempty"`
}
