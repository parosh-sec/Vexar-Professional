package activescan

import (
	"github.com/vexar/vexar/internal/intruder"
	"github.com/vexar/vexar/internal/scanner"
)

var domContexts = []intruder.PayloadContext{
	intruder.CtxQuery, intruder.CtxPath, intruder.CtxRaw, intruder.CtxAny,
}

func newDOMCheck(id, title, vulnClass string, sev scanner.Severity, payloads []string) Check {
	return Check{
		ID:        id,
		Title:     title,
		VulnClass: vulnClass,
		Severity:  sev,
		Browser:   true,
		Contexts:  domContexts,
		Groups: []ProbeGroup{
			{Level: 1, Role: id, Payloads: payloads},
		},
	}
}

var (
	jsInjectionDOMCheck = newDOMCheck(
		"js_injection_dom", "JavaScript injection (DOM-based)", "js-injection-dom", scanner.High,
		[]string{`vxdom771;alert(1)`, `";alert(1);//`, `';alert(1);//`},
	)
	openRedirectDOMCheck = newDOMCheck(
		"open_redirect_dom", "Open redirection (DOM-based)", "open-redirect-dom", scanner.Low,
		[]string{`https://vx-redir.invalid/vxdom771`, `//vx-redir.invalid/vxdom771`},
	)
	websocketPoisoningDOMCheck = newDOMCheck(
		"websocket_poisoning_dom", "WebSocket URL poisoning (DOM-based)", "websocket-poisoning-dom", scanner.High,
		[]string{`wss://vx-ws.invalid/vxdom771`},
	)
	localFilePathDOMCheck = newDOMCheck(
		"local_file_path_dom", "Local file path manipulation (DOM-based)", "local-file-path-dom", scanner.High,
		[]string{`file:///etc/passwd#vxdom771`, `/vxdom771`},
	)
	xpathInjectionDOMCheck = newDOMCheck(
		"xpath_injection_dom", "Client-side XPath injection (DOM-based)", "xpath-injection-dom", scanner.Low,
		[]string{`vxdom771' or '1'='1`},
	)
	jsonInjectionDOMCheck = newDOMCheck(
		"json_injection_dom", "Client-side JSON injection (DOM-based)", "json-injection-dom", scanner.Low,
		[]string{`{"vxdom771":1}`},
	)
	cookieManipulationDOMCheck = newDOMCheck(
		"cookie_manipulation_dom", "Cookie manipulation (DOM-based)", "cookie-manipulation-dom", scanner.Low,
		[]string{`vxdom771=1`},
	)
	ajaxHeaderDOMCheck = newDOMCheck(
		"ajax_header_dom", "Ajax request header manipulation (DOM-based)", "ajax-header-dom", scanner.Low,
		[]string{`vxdom771`},
	)
	dosDOMCheck = newDOMCheck(
		"dos_dom", "Denial of service (DOM-based)", "dos-dom", scanner.Low,
		[]string{`(vxdom771+)+$`},
	)
	webMessageDOMCheck = newDOMCheck(
		"web_message_dom", "HTML5 web message manipulation (DOM-based)", "web-message-dom", scanner.Info,
		[]string{`vxdom771`},
	)
	storageManipulationDOMCheck = newDOMCheck(
		"storage_manipulation_dom", "HTML5 storage manipulation (DOM-based)", "storage-manipulation-dom", scanner.Info,
		[]string{`vxdom771`},
	)
	linkManipulationDOMCheck = newDOMCheck(
		"link_manipulation_dom", "Link manipulation (DOM-based)", "link-manipulation-dom", scanner.Low,
		[]string{`https://vx-link.invalid/vxdom771`},
	)
	documentDomainDOMCheck = newDOMCheck(
		"document_domain_dom", "Document domain manipulation (DOM-based)", "document-domain-dom", scanner.Medium,
		[]string{`vxdom771.invalid`},
	)
	domDataManipulationCheck = newDOMCheck(
		"dom_data_manipulation", "DOM data manipulation (DOM-based)", "dom-data-manipulation", scanner.Info,
		[]string{`vxdom771`},
	)
)
