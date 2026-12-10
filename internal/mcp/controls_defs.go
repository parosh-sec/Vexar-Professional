package mcp

// controlToolDefs holds the consolidated control-surface tools added after the
// first catalog. They are appended to toolDefs before the registry is built.
var controlToolDefs = []tool{
	{
		Name: "manage_proxy", Title: "Control the proxy appliance: CA, listeners, performance",
		Description: "Inspect or change the local proxy runtime. Actions: info (CA, trust, network, listeners, performance), install_ca, export_ca, regenerate_ca, listeners, listener_start (addr, invisible, enable_http2), listener_stop (addr), network_get, network_set (settings), performance_get, performance_set (settings), performance_preset (preset). Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{
				"info", "install_ca", "export_ca", "regenerate_ca",
				"listeners", "listener_start", "listener_stop",
				"network_get", "network_set",
				"performance_get", "performance_set", "performance_preset",
			}},
			"addr":         map[string]any{"type": "string", "description": "Listener address for listener_start/listener_stop, e.g. 0.0.0.0:8081."},
			"invisible":    map[string]any{"type": "boolean", "description": "Start the secondary listener in invisible (transparent) mode."},
			"enable_http2": map[string]any{"type": "boolean"},
			"settings":     map[string]any{"type": "object", "additionalProperties": true, "description": "Full network or performance settings object; read it first with network_get / performance_get."},
			"preset":       map[string]any{"type": "string", "enum": []string{"low-end", "balanced", "heavy"}},
		}), Annotations: recorder,
	},
	{
		Name: "manage_scan_config", Title: "Manage scan profiles, pools, custom rules and defaults",
		Description: "Read or write scanner configuration. Actions: profiles, profile_save (profile object with name and options), profile_delete (name), pools_get, pools_set (pools array), rules_get, rules_set (rules array), defaults_get, defaults_set (options object), retention_get, retention_set (retention). Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{
				"profiles", "profile_save", "profile_delete",
				"pools_get", "pools_set", "rules_get", "rules_set",
				"defaults_get", "defaults_set", "retention_get", "retention_set",
			}},
			"name":      map[string]any{"type": "string"},
			"profile":   map[string]any{"type": "object", "additionalProperties": true, "description": "{\"name\":\"...\",\"options\":{...}}"},
			"pools":     map[string]any{"type": "array", "items": map[string]any{"type": "object", "additionalProperties": true}},
			"rules":     map[string]any{"type": "array", "items": map[string]any{"type": "object", "additionalProperties": true}},
			"options":   map[string]any{"type": "object", "additionalProperties": true, "description": "Scan options: aggressive, plus, skip_query, skip_body, skip_json, max_params, max_requests, time_delay_ms, rate_limit_ms, enabled_checks."},
			"retention": map[string]any{"type": "integer", "minimum": 1, "maximum": 25000},
		}), Annotations: recorder,
	},
	{
		Name: "manage_scripts", Title: "Manage Bambda auto-tag rules and the JS tamper engine",
		Description: "Read or change in-process scripting. Actions: bambda_list, bambda_set (rules array), bambda_validate (filter, columns), tamper_get, tamper_set (script), tamper_enable (enabled), tamper_logs, tamper_clear_logs, tamper_test, library_get, library_set (library array). Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{
				"bambda_list", "bambda_set", "bambda_validate",
				"tamper_get", "tamper_set", "tamper_enable",
				"tamper_logs", "tamper_clear_logs", "tamper_test",
				"library_get", "library_set",
			}},
			"rules":   map[string]any{"type": "array", "items": map[string]any{"type": "object", "additionalProperties": true}, "description": "Bambda rules: id, name, enabled, script, highlight, comment."},
			"filter":  map[string]any{"type": "string", "description": "Bambda filter expression to validate."},
			"columns": map[string]any{"type": "string", "description": "Optional Bambda custom column expression."},
			"script":  map[string]any{"type": "string", "description": "JavaScript tamper script implementing onRequest and/or onResponse."},
			"enabled": map[string]any{"type": "boolean"},
			"library": map[string]any{"type": "array", "items": map[string]any{"type": "object", "additionalProperties": true}},
		}), Annotations: recorder,
	},
	{
		Name: "manage_oast_local", Title: "Control the embedded OAST listener and responder",
		Description: "Run or inspect the air-gap OAST callback server and configure remote OAST. Actions: status (local listener plus responder), start (config with httpAddr, dnsAddr, statusCode, headers, body), stop, responder_get, responder_set (config), configure (server_url, token, auto_poll). Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action":     map[string]any{"type": "string", "enum": []string{"status", "start", "stop", "responder_get", "responder_set", "configure"}},
			"config":     map[string]any{"type": "object", "additionalProperties": true, "description": "ResponderConfig: enabled, httpAddr, dnsAddr, statusCode, headers, body."},
			"server_url": map[string]any{"type": "string", "description": "Remote OAST host, e.g. oast.live."},
			"token":      map[string]any{"type": "string"},
			"auto_poll":  map[string]any{"type": "boolean"},
		}), Annotations: recorder,
	},
	{
		Name: "manage_wordlists", Title: "Read built-in payload presets and allowed wordlists",
		Description: "Inspect and read local wordlist data. Actions: roots (allowed roots plus detected SecLists folders), presets (built-in Intruder payload presets and counts), read (path inside an allowed root, max_lines up to 5000), detect. Use search_wordlists to search file names.",
		InputSchema: obj(map[string]any{
			"action":    map[string]any{"type": "string", "enum": []string{"roots", "presets", "read", "detect"}},
			"path":      map[string]any{"type": "string", "description": "Wordlist file inside an allowed root."},
			"max_lines": map[string]any{"type": "integer", "minimum": 1, "maximum": 5000},
		}), Annotations: readOnly,
	},
	{
		Name: "manage_sequencer", Title: "Live token sampling and sequencer analysis",
		Description: "Drive the token sequencer. Actions: status, analyze, start_live (raw request, protocol, extract_mode/param/target, count, concurrency), stop, clear, import (samples_text, append_existing), extract_history (flow_ids, extract settings), export (format json|csv). Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action":          map[string]any{"type": "string", "enum": []string{"status", "analyze", "start_live", "stop", "clear", "import", "extract_history", "export"}},
			"raw":             map[string]any{"type": "string", "description": "Raw HTTP request replayed for start_live; must include a Host header."},
			"protocol":        map[string]any{"type": "string", "enum": []string{"http", "https"}},
			"extract_mode":    map[string]any{"type": "string", "enum": []string{"cookie", "header", "json", "regex"}},
			"extract_param":   map[string]any{"type": "string", "description": "Cookie/header name, JSON dot-path, or regex."},
			"extract_target":  map[string]any{"type": "string", "enum": []string{"response", "headers", "body"}},
			"count":           map[string]any{"type": "integer", "minimum": 1, "maximum": 5000},
			"concurrency":     map[string]any{"type": "integer", "minimum": 1, "maximum": 25},
			"samples_text":    map[string]any{"type": "string", "description": "Newline-separated token samples for import."},
			"append_existing": map[string]any{"type": "boolean"},
			"flow_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"format":          map[string]any{"type": "string", "enum": []string{"json", "csv"}},
		}), Annotations: recorder,
	},
	{
		Name: "manage_organizer", Title: "Update, delete or clear Organizer entries",
		Description: "Manage bookmarked organizer items beyond add/list. Actions: list, update (item object with id), delete (id), clear. Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"list", "update", "delete", "clear"}},
			"id":     map[string]any{"type": "integer"},
			"item":   map[string]any{"type": "object", "additionalProperties": true, "description": "Full organizer item including id, title, notes, tags, priority, status."},
		}), Annotations: recorder,
	},
	{
		Name: "manage_repeater", Title: "Close, abort and group-send Repeater tabs",
		Description: "Manage repeater tab lifecycle. Actions: list, close (id), abort (id), abort_all, send_group (ids, in_parallel). Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action":      map[string]any{"type": "string", "enum": []string{"list", "close", "abort", "abort_all", "send_group"}},
			"id":          map[string]any{"type": "integer"},
			"ids":         map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"in_parallel": map[string]any{"type": "boolean"},
		}), Annotations: recorder,
	},
	{
		Name: "manage_live_audit", Title: "Create and control live audit tasks over captured traffic",
		Description: "Live audit tasks continuously audit captured flows matching a tools/URL scope (deduplicated by method+path+parameters when enabled). Actions: list, create (config: name, toolsScope [proxy,repeater,intruder], urlScopeMode [everything,scope,custom], customHosts, dedup, options {aggressive,plus,skipQuery,skipBody,skipJson,rateLimitMs,maxRequests,enabledChecks,poolId}), pause, resume, stop, delete, items. Mutations require read-and-test access.",
		InputSchema: obj(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"list", "create", "pause", "resume", "stop", "delete", "items"}},
			"id":     map[string]any{"type": "string", "description": "Live task ID (live-N)."},
			"config": map[string]any{"type": "object", "additionalProperties": true},
		}), Annotations: recorder,
	},
}
