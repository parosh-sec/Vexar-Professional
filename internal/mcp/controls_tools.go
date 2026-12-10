package mcp

import (
	"encoding/json"
	"fmt"
	"strings"
)

// controlsResult renders a JSON payload plus a short human summary. Every
// control tool returns machine-readable state as structuredContent so agents
// can branch on it, and a readable line for the transcript.
func controlsResult(summary string, payload map[string]any) toolResult {
	text := summary
	if b, err := json.MarshalIndent(payload, "", "  "); err == nil && len(b) < 60000 {
		text += "\n" + string(b)
	}
	return toolResult{
		Content:           []map[string]string{{"type": "text", "text": text}},
		StructuredContent: payload,
	}
}

// manageProxyTool controls the proxy appliance itself: root CA, listener
// address, secondary listeners and performance limits. These are local
// operator settings, not target traffic.
func (s *Server) manageProxyTool(args json.RawMessage) toolResult {
	var a struct {
		Action      string          `json:"action"`
		Addr        string          `json:"addr"`
		Invisible   bool            `json:"invisible"`
		EnableHTTP2 bool            `json:"enable_http2"`
		Settings    json.RawMessage `json:"settings"`
		Preset      string          `json:"preset"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "info"
	}
	mutating := action != "info" && action != "listeners" && action != "performance_get"
	if mutating && !s.canEdit() {
		return errorResult("manage_proxy %s requires read-and-test access in VEXAR's AI settings", action)
	}

	switch action {
	case "info":
		payload := map[string]any{}
		if s.deps.GetCAInfo != nil {
			payload["ca"] = s.deps.GetCAInfo()
		}
		if s.deps.GetTrustStatus != nil {
			payload["trust"] = s.deps.GetTrustStatus()
		}
		if s.deps.GetNetworkSettings != nil {
			payload["network"] = s.deps.GetNetworkSettings()
		}
		if s.deps.GetExtraListeners != nil {
			payload["extra_listeners"] = s.deps.GetExtraListeners()
		}
		if s.deps.GetPerformanceSettings != nil {
			payload["performance"] = s.deps.GetPerformanceSettings()
		}
		if len(payload) == 0 {
			return errorResult("proxy control is unavailable in this session")
		}
		return controlsResult("Proxy appliance state:", payload)

	case "install_ca":
		if s.deps.InstallCA == nil {
			return errorResult("CA installation is unavailable")
		}
		st, err := s.deps.InstallCA()
		if err != nil {
			return errorResult("CA install failed: %s", err.Error())
		}
		return controlsResult("Root CA installed.", map[string]any{"trust": st})

	case "export_ca":
		if s.deps.ExportRootCA == nil {
			return errorResult("CA export is unavailable")
		}
		path, err := s.deps.ExportRootCA()
		if err != nil {
			return errorResult("CA export failed: %s", err.Error())
		}
		return controlsResult(fmt.Sprintf("Root CA exported to %s.", path), map[string]any{"path": path})

	case "regenerate_ca":
		if s.deps.RegenerateCA == nil {
			return errorResult("CA regeneration is unavailable")
		}
		info, err := s.deps.RegenerateCA()
		if err != nil {
			return errorResult("CA regeneration failed: %s", err.Error())
		}
		return controlsResult("Root CA regenerated. Reinstall it on every device.", map[string]any{"ca": info})

	case "listeners":
		if s.deps.GetExtraListeners == nil {
			return errorResult("listener control is unavailable")
		}
		items := s.deps.GetExtraListeners()
		return controlsResult(fmt.Sprintf("%d extra listener(s) active.", len(items)), map[string]any{"listeners": items})

	case "listener_start":
		if s.deps.StartExtraListener == nil {
			return errorResult("listener control is unavailable")
		}
		if strings.TrimSpace(a.Addr) == "" {
			return errorResult("addr is required, for example 0.0.0.0:8081")
		}
		if err := s.deps.StartExtraListener(strings.TrimSpace(a.Addr), a.Invisible, a.EnableHTTP2); err != nil {
			return errorResult("listener start failed: %s", err.Error())
		}
		var items []ExtraListenerView
		if s.deps.GetExtraListeners != nil {
			items = s.deps.GetExtraListeners()
		}
		return controlsResult("Listener started on "+a.Addr+".", map[string]any{"listeners": items})

	case "listener_stop":
		if s.deps.StopExtraListener == nil {
			return errorResult("listener control is unavailable")
		}
		if strings.TrimSpace(a.Addr) == "" {
			return errorResult("addr is required")
		}
		if err := s.deps.StopExtraListener(strings.TrimSpace(a.Addr)); err != nil {
			return errorResult("listener stop failed: %s", err.Error())
		}
		var items []ExtraListenerView
		if s.deps.GetExtraListeners != nil {
			items = s.deps.GetExtraListeners()
		}
		return controlsResult("Listener stopped.", map[string]any{"listeners": items})

	case "network_get":
		if s.deps.GetNetworkSettings == nil {
			return errorResult("network settings are unavailable")
		}
		return controlsResult("Network settings:", map[string]any{"network": s.deps.GetNetworkSettings()})

	case "network_set":
		if s.deps.SetNetworkSettings == nil {
			return errorResult("network settings are unavailable")
		}
		if len(a.Settings) == 0 {
			return errorResult("settings object is required")
		}
		var in NetworkSettings
		if err := json.Unmarshal(a.Settings, &in); err != nil {
			return errorResult("invalid settings: %v", err)
		}
		out, err := s.deps.SetNetworkSettings(in)
		if err != nil {
			return errorResult("network settings rejected: %s", err.Error())
		}
		return controlsResult("Network settings updated.", map[string]any{"network": out})

	case "performance_get":
		if s.deps.GetPerformanceSettings == nil {
			return errorResult("performance settings are unavailable")
		}
		return controlsResult("Performance settings:", map[string]any{"performance": s.deps.GetPerformanceSettings()})

	case "performance_set":
		if s.deps.SetPerformanceSettings == nil {
			return errorResult("performance settings are unavailable")
		}
		if len(a.Settings) == 0 {
			return errorResult("settings object is required")
		}
		out, err := s.deps.SetPerformanceSettings(a.Settings)
		if err != nil {
			return errorResult("performance settings rejected: %s", err.Error())
		}
		return controlsResult("Performance settings updated.", map[string]any{"performance": out})

	case "performance_preset":
		if s.deps.ApplyPerformancePreset == nil {
			return errorResult("performance presets are unavailable")
		}
		if strings.TrimSpace(a.Preset) == "" {
			return errorResult("preset is required: low-end, balanced or heavy")
		}
		out, err := s.deps.ApplyPerformancePreset(strings.TrimSpace(a.Preset))
		if err != nil {
			return errorResult("preset rejected: %s", err.Error())
		}
		return controlsResult("Performance preset applied: "+a.Preset+".", map[string]any{"performance": out})
	}
	return errorResult("unknown action %q; use info, install_ca, export_ca, regenerate_ca, listeners, listener_start, listener_stop, network_get, network_set, performance_get, performance_set or performance_preset", action)
}

// manageScanConfigTool reads and writes scan profiles, resource pools, custom
// passive rules and default scan options.
func (s *Server) manageScanConfigTool(args json.RawMessage) toolResult {
	var a struct {
		Action    string          `json:"action"`
		Name      string          `json:"name"`
		Profile   json.RawMessage `json:"profile"`
		Pools     json.RawMessage `json:"pools"`
		Rules     json.RawMessage `json:"rules"`
		Options   json.RawMessage `json:"options"`
		Retention int             `json:"retention"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "profiles"
	}
	readOnlyAction := action == "profiles" || action == "pools_get" || action == "rules_get" || action == "defaults_get" || action == "retention_get"
	if !readOnlyAction && !s.canEdit() {
		return errorResult("manage_scan_config %s requires read-and-test access in VEXAR's AI settings", action)
	}

	switch action {
	case "profiles":
		if s.deps.GetScanProfiles == nil {
			return errorResult("scan profiles are unavailable")
		}
		return controlsResult("Scan profiles:", map[string]any{"profiles": s.deps.GetScanProfiles()})

	case "profile_save":
		if s.deps.SaveScanProfile == nil {
			return errorResult("scan profiles are unavailable")
		}
		if len(a.Profile) == 0 {
			return errorResult("profile object is required ({\"name\":...,\"options\":{...}})")
		}
		out, err := s.deps.SaveScanProfile(a.Profile)
		if err != nil {
			return errorResult("profile save failed: %s", err.Error())
		}
		return controlsResult("Scan profile saved.", map[string]any{"profiles": out})

	case "profile_delete":
		if s.deps.DeleteScanProfile == nil {
			return errorResult("scan profiles are unavailable")
		}
		if strings.TrimSpace(a.Name) == "" {
			return errorResult("name is required")
		}
		out := s.deps.DeleteScanProfile(strings.TrimSpace(a.Name))
		return controlsResult("Scan profile deleted.", map[string]any{"profiles": out})

	case "pools_get":
		if s.deps.GetResourcePools == nil {
			return errorResult("resource pools are unavailable")
		}
		return controlsResult("Resource pools:", map[string]any{"pools": s.deps.GetResourcePools()})

	case "pools_set":
		if s.deps.SetResourcePools == nil {
			return errorResult("resource pools are unavailable")
		}
		if len(a.Pools) == 0 {
			return errorResult("pools array is required")
		}
		if err := s.deps.SetResourcePools(a.Pools); err != nil {
			return errorResult("resource pools rejected: %s", err.Error())
		}
		return controlsResult("Resource pools updated.", map[string]any{"pools": s.deps.GetResourcePools()})

	case "rules_get":
		if s.deps.GetCustomScanRules == nil {
			return errorResult("custom scan rules are unavailable")
		}
		return controlsResult("Custom passive rules:", map[string]any{"rules": s.deps.GetCustomScanRules()})

	case "rules_set":
		if s.deps.SetCustomScanRules == nil {
			return errorResult("custom scan rules are unavailable")
		}
		if len(a.Rules) == 0 {
			return errorResult("rules array is required")
		}
		if err := s.deps.SetCustomScanRules(a.Rules); err != nil {
			return errorResult("custom scan rules rejected: %s", err.Error())
		}
		return controlsResult("Custom passive rules updated.", map[string]any{"rules": s.deps.GetCustomScanRules()})

	case "defaults_get":
		if s.deps.GetScanDefaults == nil {
			return errorResult("scan defaults are unavailable")
		}
		return controlsResult("Default scan options:", map[string]any{"options": s.deps.GetScanDefaults()})

	case "defaults_set":
		if s.deps.SetScanDefaults == nil {
			return errorResult("scan defaults are unavailable")
		}
		if len(a.Options) == 0 {
			return errorResult("options object is required")
		}
		out, err := s.deps.SetScanDefaults(a.Options)
		if err != nil {
			return errorResult("scan defaults rejected: %s", err.Error())
		}
		return controlsResult("Default scan options updated.", map[string]any{"options": out})

	case "retention_get":
		if s.deps.GetScanRetention == nil {
			return errorResult("scan retention is unavailable")
		}
		return controlsResult(fmt.Sprintf("Scan traffic retention: %d entries.", s.deps.GetScanRetention()), map[string]any{"retention": s.deps.GetScanRetention()})

	case "retention_set":
		if s.deps.SetScanRetention == nil {
			return errorResult("scan retention is unavailable")
		}
		if a.Retention <= 0 {
			return errorResult("retention must be a positive integer")
		}
		v := s.deps.SetScanRetention(a.Retention)
		return controlsResult(fmt.Sprintf("Scan traffic retention set to %d entries.", v), map[string]any{"retention": v})
	}
	return errorResult("unknown action %q; use profiles, profile_save, profile_delete, pools_get, pools_set, rules_get, rules_set, defaults_get, defaults_set, retention_get or retention_set", action)
}

// manageScriptsTool covers Bambda auto-tag rules and the JavaScript tamper
// engine (script, enabled state, logs, test run and library).
func (s *Server) manageScriptsTool(args json.RawMessage) toolResult {
	var a struct {
		Action  string          `json:"action"`
		Rules   json.RawMessage `json:"rules"`
		Filter  string          `json:"filter"`
		Columns string          `json:"columns"`
		Script  string          `json:"script"`
		Enabled *bool           `json:"enabled"`
		Library json.RawMessage `json:"library"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "bambda_list"
	}
	readOnlyAction := action == "bambda_list" || action == "bambda_validate" || action == "tamper_get" || action == "tamper_logs" || action == "library_get"
	if !readOnlyAction && !s.canEdit() {
		return errorResult("manage_scripts %s requires read-and-test access in VEXAR's AI settings", action)
	}

	switch action {
	case "bambda_list":
		if s.deps.GetBambdaRules == nil {
			return errorResult("Bambda rules are unavailable")
		}
		return controlsResult("Bambda auto-tag rules:", map[string]any{"rules": s.deps.GetBambdaRules()})

	case "bambda_set":
		if s.deps.SetBambdaRules == nil {
			return errorResult("Bambda rules are unavailable")
		}
		if len(a.Rules) == 0 {
			return errorResult("rules array is required")
		}
		if err := s.deps.SetBambdaRules(a.Rules); err != nil {
			return errorResult("Bambda rules rejected: %s", err.Error())
		}
		return controlsResult("Bambda auto-tag rules updated.", map[string]any{"rules": s.deps.GetBambdaRules()})

	case "bambda_validate":
		if s.deps.ValidateBambda == nil {
			return errorResult("Bambda validation is unavailable")
		}
		if msg := s.deps.ValidateBambda(a.Filter, a.Columns); msg != "" {
			return errorResult("invalid Bambda: %s", msg)
		}
		return controlsResult("Bambda expression is valid.", map[string]any{"valid": true})

	case "tamper_get":
		payload := map[string]any{}
		if s.deps.TamperGetState != nil {
			payload["state"] = s.deps.TamperGetState()
		} else if s.deps.TamperGetScript != nil {
			payload["script"] = s.deps.TamperGetScript()
		} else {
			return errorResult("tamper engine is unavailable")
		}
		return controlsResult("Tamper state:", payload)

	case "tamper_set":
		if s.deps.TamperSetScript == nil {
			return errorResult("tamper engine is unavailable")
		}
		if err := s.deps.TamperSetScript(a.Script); err != nil {
			return errorResult("tamper script rejected: %s", err.Error())
		}
		if s.deps.NotifyTamperChanged != nil {
			s.deps.NotifyTamperChanged()
		}
		return controlsResult("Tamper script updated.", map[string]any{"saved": true})

	case "tamper_enable":
		if s.deps.TamperSetEnabled == nil {
			return errorResult("tamper engine is unavailable")
		}
		if a.Enabled == nil {
			return errorResult("enabled is required")
		}
		s.deps.TamperSetEnabled(*a.Enabled)
		if s.deps.NotifyTamperChanged != nil {
			s.deps.NotifyTamperChanged()
		}
		return controlsResult(fmt.Sprintf("Tamper engine enabled=%v.", *a.Enabled), map[string]any{"enabled": *a.Enabled})

	case "tamper_logs":
		if s.deps.TamperGetLogs == nil {
			return errorResult("tamper logs are unavailable")
		}
		return controlsResult("Tamper logs:", map[string]any{"logs": s.deps.TamperGetLogs()})

	case "tamper_clear_logs":
		if s.deps.TamperClearLogs == nil {
			return errorResult("tamper logs are unavailable")
		}
		s.deps.TamperClearLogs()
		return controlsResult("Tamper logs cleared.", map[string]any{"cleared": true})

	case "tamper_test":
		if s.deps.TamperTestRun == nil {
			return errorResult("tamper test run is unavailable")
		}
		out, err := s.deps.TamperTestRun()
		if err != nil {
			return errorResult("tamper test failed: %s", err.Error())
		}
		return controlsResult("Tamper test run complete.", map[string]any{"logs": out})

	case "library_get":
		if s.deps.TamperGetLibrary == nil {
			return errorResult("tamper library is unavailable")
		}
		return controlsResult("Tamper script library:", map[string]any{"library": s.deps.TamperGetLibrary()})

	case "library_set":
		if s.deps.TamperSetLibrary == nil {
			return errorResult("tamper library is unavailable")
		}
		if len(a.Library) == 0 {
			return errorResult("library array is required")
		}
		if err := s.deps.TamperSetLibrary(a.Library); err != nil {
			return errorResult("tamper library rejected: %s", err.Error())
		}
		return controlsResult("Tamper library updated.", map[string]any{"library": s.deps.TamperGetLibrary()})
	}
	return errorResult("unknown action %q; use bambda_list, bambda_set, bambda_validate, tamper_get, tamper_set, tamper_enable, tamper_logs, tamper_clear_logs, tamper_test, library_get or library_set", action)
}

// manageOASTLocalTool controls the embedded air-gap OAST listener and its
// response template, and configures the remote OAST server.
func (s *Server) manageOASTLocalTool(args json.RawMessage) toolResult {
	var a struct {
		Action    string          `json:"action"`
		Config    json.RawMessage `json:"config"`
		ServerURL string          `json:"server_url"`
		Token     string          `json:"token"`
		AutoPoll  bool            `json:"auto_poll"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "status"
	}
	if action != "status" && action != "responder_get" && !s.canEdit() {
		return errorResult("manage_oast_local %s requires read-and-test access in VEXAR's AI settings", action)
	}

	switch action {
	case "status":
		payload := map[string]any{}
		if s.deps.OASTLocalStatus != nil {
			payload["local"] = s.deps.OASTLocalStatus()
		}
		if s.deps.OASTResponderGet != nil {
			payload["responder"] = s.deps.OASTResponderGet()
		}
		if len(payload) == 0 {
			return errorResult("local OAST is unavailable")
		}
		return controlsResult("Local OAST state:", payload)

	case "start":
		if s.deps.OASTLocalStart == nil {
			return errorResult("local OAST is unavailable")
		}
		if len(a.Config) == 0 {
			return errorResult("config object is required (httpAddr, dnsAddr, statusCode, headers, body)")
		}
		out, err := s.deps.OASTLocalStart(a.Config)
		if err != nil {
			return errorResult("local OAST start failed: %s", err.Error())
		}
		return controlsResult("Local OAST listener started.", map[string]any{"local": out})

	case "stop":
		if s.deps.OASTLocalStop == nil {
			return errorResult("local OAST is unavailable")
		}
		s.deps.OASTLocalStop()
		return controlsResult("Local OAST listener stopped.", map[string]any{"running": false})

	case "responder_get":
		if s.deps.OASTResponderGet == nil {
			return errorResult("OAST responder is unavailable")
		}
		return controlsResult("OAST responder template:", map[string]any{"responder": s.deps.OASTResponderGet()})

	case "responder_set":
		if s.deps.OASTResponderSet == nil {
			return errorResult("OAST responder is unavailable")
		}
		if len(a.Config) == 0 {
			return errorResult("config object is required")
		}
		s.deps.OASTResponderSet(a.Config)
		return controlsResult("OAST responder template updated.", map[string]any{"responder": s.deps.OASTResponderGet()})

	case "configure":
		if s.deps.OASTConfigure == nil {
			return errorResult("remote OAST configuration is unavailable")
		}
		if strings.TrimSpace(a.ServerURL) == "" {
			return errorResult("server_url is required (for example oast.live)")
		}
		if err := s.deps.OASTConfigure(strings.TrimSpace(a.ServerURL), a.Token, a.AutoPoll); err != nil {
			return errorResult("OAST configuration failed: %s", err.Error())
		}
		return controlsResult("Remote OAST configured.", map[string]any{"server_url": a.ServerURL})
	}
	return errorResult("unknown action %q; use status, start, stop, responder_get, responder_set or configure", action)
}

// manageWordlistsTool exposes built-in payload presets and reads local
// wordlists that sit inside an allowed root.
func (s *Server) manageWordlistsTool(args json.RawMessage) toolResult {
	var a struct {
		Action   string `json:"action"`
		Path     string `json:"path"`
		MaxLines int    `json:"max_lines"`
	}
	if err := json.Unmarshal(args, &a); err != nil {
		return errorResult("invalid arguments: %v", err)
	}
	action := strings.ToLower(strings.TrimSpace(a.Action))
	if action == "" {
		action = "roots"
	}

	switch action {
	case "roots":
		payload := map[string]any{}
		if s.deps.AllowedWordlistRoots != nil {
			payload["roots"] = s.deps.AllowedWordlistRoots()
		}
		if s.deps.DetectWordlistFolders != nil {
			payload["detected"] = s.deps.DetectWordlistFolders()
		}
		if len(payload) == 0 {
			return errorResult("wordlist roots are unavailable")
		}
		return controlsResult("Wordlist roots:", payload)

	case "presets":
		if s.deps.GetWordlistPresets == nil {
			return errorResult("built-in payload presets are unavailable")
		}
		presets := s.deps.GetWordlistPresets()
		counts := make(map[string]int, len(presets))
		for k, v := range presets {
			counts[k] = len(v)
		}
		return controlsResult(fmt.Sprintf("%d built-in preset(s).", len(presets)), map[string]any{"presets": presets, "counts": counts})

	case "read":
		if s.deps.LoadWordlistLines == nil {
			return errorResult("wordlist reading is unavailable")
		}
		if strings.TrimSpace(a.Path) == "" {
			return errorResult("path is required")
		}
		safe, err := resolveAllowedWordlistPath(s.deps.AllowedWordlistRoots, a.Path, false)
		if err != nil {
			return errorResult("%s", err.Error())
		}
		maxLines := a.MaxLines
		if maxLines <= 0 {
			maxLines = 200
		}
		if maxLines > 5000 {
			maxLines = 5000
		}
		lines, err := s.deps.LoadWordlistLines(safe, maxLines)
		if err != nil {
			return errorResult("wordlist read failed: %s", err.Error())
		}
		return controlsResult(fmt.Sprintf("Loaded %d line(s) from %s.", len(lines), safe), map[string]any{"lines": lines, "count": len(lines)})

	case "detect":
		if s.deps.DetectWordlistFolders == nil {
			return errorResult("wordlist discovery is unavailable")
		}
		folders := s.deps.DetectWordlistFolders()
		return controlsResult(fmt.Sprintf("Detected %d wordlist folder(s).", len(folders)), map[string]any{"detected": folders})
	}
	return errorResult("unknown action %q; use roots, presets, read or detect", action)
}
