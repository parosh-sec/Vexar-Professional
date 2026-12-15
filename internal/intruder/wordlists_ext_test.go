package intruder

import (
	"strings"
	"testing"
)

// TestExpandedWordlistIntegrity guards the assembled preset map: every list
// must be non-empty, free of duplicates and free of embedded line breaks (a
// payload with a newline cannot round-trip through a line-based wordlist file).
func TestExpandedWordlistIntegrity(t *testing.T) {
	all := GetPresetWordlists()

	required := []string{
		"sqli_auth_bypass", "sqli_union", "sqli_error_based", "sqli_time_based",
		"sqli_boolean", "sqli_stacked", "sqli_obfuscation", "sqli_waf_bypass",
		"xss_basic", "xss_polyglots", "xss_event_handlers", "xss_encoded",
		"xss_dom", "xss_svg", "xss_mxss", "xss_angularjs", "xss_vue",
		"ssti_polyglots", "ssti_detection", "ssti_exploits", "cmd_injection",
		"cmd_injection_windows", "cmd_injection_blind", "ldap_injection",
		"xpath_injection", "xxe_payloads", "nosqli_payloads", "json_fuzz",
		"path_traversal", "lfi_wrapper_traversal", "lfi_linux_files",
		"lfi_windows_files", "rfi_payloads", "ssrf_internal", "ssrf_bypass",
		"ssrf_cloud_metadata", "ssrf_protocols", "open_redirect_bypasses",
		"crlf_header_injection", "host_header_injection", "api_fuzz_params",
		"graphql_fuzz", "jwt_payloads", "common_usernames", "common_passwords",
		"default_credentials", "directory_common", "file_extensions",
		"http_methods", "csv_formula_injection", "ssi_injection",
		"esi_injection", "cors_origin_bypasses", "hpp_payloads",
		"file_upload_bypass", "idor_ids", "xss_attribute_context",
		"xss_js_context", "xss_css_context", "email_header_injection",
		"sqli_oob", "log4shell_payloads", "ognl_injection", "xslt_injection",
		"web_cache_poison_headers", "request_smuggling_headers",
		"mass_assignment_values", "oauth_fuzz_params", "saml_markers",
		"encoding_bypass", "null_byte_variants", "unicode_bypass",
		"argument_injection", "cookie_injection", "ssrf_dns_rebinding",
		"xss_advanced_polyglots", "directory_api", "xss_tag_event_matrix",
		"xss_script_payloads", "xss_attribute_prefix",
		"csrf_bypass", "clickjacking", "dom_clobbering",
		"client_side_path_traversal", "dependency_confusion",
		"external_variable_modification", "gwt_fuzz", "headless_browser",
		"hidden_parameters", "insecure_randomness", "source_code_disclosure",
		"java_rmi", "latex_injection", "orm_leak", "race_condition", "redos",
		"reverse_proxy_misconfig", "websocket_injection", "xs_leak", "zip_slip",
		"type_juggling", "tabnabbing", "web_cache_deception", "prompt_injection",
		"mcp_attacks", "framework_specific", "virtual_hosts",
		"insecure_management_interface", "dos_payloads",
		"request_smuggling_payloads",
		"blind_xss", "nosql_auth_bypass",
		"quick_test_quick", "quick_test_standard", "quick_test_full",
	}
	for _, key := range required {
		if _, ok := all[key]; !ok {
			t.Errorf("missing wordlist %q", key)
		}
	}

	total := 0
	for key, list := range all {
		if len(list) == 0 {
			t.Errorf("%s: empty wordlist", key)
			continue
		}
		seen := make(map[string]struct{}, len(list))
		for _, payload := range list {
			if payload == "" {
				t.Errorf("%s: empty payload", key)
			}
			if strings.ContainsAny(payload, "\r\n") {
				t.Errorf("%s: payload contains a line break: %q", key, payload)
			}
			if _, ok := seen[payload]; ok {
				t.Errorf("%s: duplicate payload %q", key, payload)
			}
			seen[payload] = struct{}{}
		}
		total += len(list)
		t.Logf("%-30s %5d", key, len(list))
	}
	t.Logf("TOTAL %d payloads across %d lists", total, len(all))

	if total < 13000 {
		t.Errorf("expected the expanded preset corpus to stay above 13k payloads, got %d", total)
	}
}
