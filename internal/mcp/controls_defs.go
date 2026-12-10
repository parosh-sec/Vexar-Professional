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
}
