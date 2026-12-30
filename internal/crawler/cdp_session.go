package crawler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/vexar/vexar/internal/cert"
	"github.com/vexar/vexar/internal/launcher"
	"golang.org/x/net/websocket"
)

// DOMFinding represents a runtime client-side / SPA vulnerability lead detected
// inside headless Chromium via instrumented DOM sources/sinks or postMessage hooks.
type DOMFinding struct {
	Severity string `json:"severity"`
	Kind     string `json:"kind"` // "dom_xss" | "postmessage" | "prototype_pollution" | "dom_*"
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	URL      string `json:"url"`
	Source   string `json:"source,omitempty"`
	Sink     string `json:"sink,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

const domTaintBootstrapJS = `(function(){
  if (window.__vexarBootstrapped) return;
  window.__vexarBootstrapped = true;
  window.__vexarDiscovered = window.__vexarDiscovered || [];
  window.__vexarFindings = window.__vexarFindings || [];

  var pushRoute = function(r) {
    if (typeof r === "string" && r && window.__vexarDiscovered.indexOf(r) === -1) {
      window.__vexarDiscovered.push(r);
    }
  };
  var report = function(payload) {
    try {
      window.__vexarFindings.push(payload);
      if (typeof window.__vexar_taint_report === "function") {
        window.__vexar_taint_report(JSON.stringify(payload));
      }
    } catch (_) {}
  };

  try {
    var origPush = history.pushState;
    history.pushState = function(s, t, u) { if (u) pushRoute(String(u)); return origPush.apply(this, arguments); };
    var origRepl = history.replaceState;
    history.replaceState = function(s, t, u) { if (u) pushRoute(String(u)); return origRepl.apply(this, arguments); };
    window.addEventListener("hashchange", function(){ pushRoute(location.href); });
    var origFetch = window.fetch;
      if (origFetch) {
        window.fetch = function(input, init) {
          try {
            var fu = typeof input === "string" ? input : (input && input.url) || "";
            pushRoute(fu);
            if (typeof fu === "string" && (fu.indexOf("file:") === 0 || fu.indexOf("/etc/passwd") !== -1)) {
              checkSinkKind("dom_local_path", "high", "Local file path manipulation", "fetch", fu);
            }
            if (init && init.headers) {
              if (typeof init.headers.forEach === "function") {
                init.headers.forEach(function(hv, hk) { checkSinkKind("dom_ajax_header", "low", "Ajax request header manipulation", "fetch.headers", String(hk) + ":" + String(hv)); });
              } else if (typeof init.headers === "object") {
                Object.keys(init.headers).forEach(function(hk) { checkSinkKind("dom_ajax_header", "low", "Ajax request header manipulation", "fetch.headers", String(hk) + ":" + String(init.headers[hk])); });
              }
            }
          } catch(_){}
          return origFetch.apply(this, arguments);
        };
      }
    var origOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function(m, u) {
      try { if (typeof u === "string") pushRoute(u); } catch(_){}
      return origOpen.apply(this, arguments);
    };
  } catch (_) {}

  var sourceTokens = function() {
    var vals = [];
    try {
      if (location.search) {
        vals.push({ src: "location.search", raw: location.search });
        try { var ds = decodeURIComponent(location.search); if (ds && ds !== location.search) vals.push({ src: "location.search(decoded)", raw: ds }); } catch (_) {}
      }
      if (location.hash) {
        vals.push({ src: "location.hash", raw: location.hash });
        try { var dh = decodeURIComponent(location.hash); if (dh && dh !== location.hash) vals.push({ src: "location.hash(decoded)", raw: dh }); } catch (_) {}
      }
      if (location.pathname && location.pathname.length >= 4 && location.pathname !== "/") {
        vals.push({ src: "location.pathname", raw: location.pathname });
      }
      if (document.referrer) vals.push({ src: "document.referrer", raw: document.referrer });
      if (window.name) vals.push({ src: "window.name", raw: window.name });
      var sp = new URLSearchParams(location.search);
      sp.forEach(function(v, k) {
        if (v && v.length >= 4) {
          vals.push({ src: "query:" + k, raw: v });
          try { var dv = decodeURIComponent(v); if (dv && dv !== v) vals.push({ src: "query:" + k + "(decoded)", raw: dv }); } catch (_) {}
        }
      });
    } catch (_) {}
    vals.push({ src: "canary", raw: "vxdom771" });
    return vals;
  };

  var checkSinkKind = function(kind, sev, title, sink, val) {
    if (typeof val !== "string" || !val) return;
    var sources = sourceTokens();
    for (var i = 0; i < sources.length; i++) {
      var s = sources[i];
      if (s.raw && s.raw.length >= 4 && val.indexOf(s.raw) !== -1) {
        var st = "";
        try { st = String((new Error()).stack || "").split("\n").slice(1, 4).join(" | "); } catch (_) {}
        report({
          severity: sev,
          kind: kind,
          title: title + " (" + s.src + " -> " + sink + ")",
          detail: "Tainted client data from " + s.src + " flowed into " + sink + ".",
          url: location.href,
          source: s.src,
          sink: sink,
          evidence: String(val).slice(0, 140) + (st ? " [" + st.slice(0, 120) + "]" : "")
        });
        break;
      }
    }
  };

  var checkSinkValue = function(sink, val) {
    checkSinkKind("dom_xss", "high", "Runtime DOM-XSS source-to-sink flow", sink, val);
  };

  try {
    var innerDesc = Object.getOwnPropertyDescriptor(Element.prototype, "innerHTML");
    if (innerDesc && innerDesc.set) {
      Object.defineProperty(Element.prototype, "innerHTML", {
        configurable: true, enumerable: true, get: innerDesc.get,
        set: function(v) { checkSinkValue("Element.innerHTML", v); return innerDesc.set.call(this, v); }
      });
    }
    var outerDesc = Object.getOwnPropertyDescriptor(Element.prototype, "outerHTML");
    if (outerDesc && outerDesc.set) {
      Object.defineProperty(Element.prototype, "outerHTML", {
        configurable: true, enumerable: true, get: outerDesc.get,
        set: function(v) { checkSinkValue("Element.outerHTML", v); return outerDesc.set.call(this, v); }
      });
    }
    var origInsertAdj = Element.prototype.insertAdjacentHTML;
    if (origInsertAdj) {
      Element.prototype.insertAdjacentHTML = function(pos, html) {
        checkSinkValue("Element.insertAdjacentHTML", html);
        return origInsertAdj.call(this, pos, html);
      };
    }
    if (typeof Range !== "undefined" && Range.prototype.createContextualFragment) {
      var origFrag = Range.prototype.createContextualFragment;
      Range.prototype.createContextualFragment = function(html) {
        checkSinkValue("Range.createContextualFragment", html);
        return origFrag.call(this, html);
      };
    }
  } catch (_) {}

  try {
    var origWrite = document.write;
    document.write = function() { for (var i = 0; i < arguments.length; i++) checkSinkValue("document.write", arguments[i]); return origWrite.apply(this, arguments); };
    var origWriteln = document.writeln;
    document.writeln = function() { for (var i = 0; i < arguments.length; i++) checkSinkValue("document.writeln", arguments[i]); return origWriteln.apply(this, arguments); };
    var origEval = window.eval;
    window.eval = function(code) { checkSinkValue("eval", code); return origEval.call(window, code); };
    var origSetTimeout = window.setTimeout;
    window.setTimeout = function(fn) {
      if (typeof fn === "string") checkSinkValue("setTimeout", fn);
      return origSetTimeout.apply(window, arguments);
    };
    var origSetInterval = window.setInterval;
    window.setInterval = function(fn) {
      if (typeof fn === "string") checkSinkValue("setInterval", fn);
      return origSetInterval.apply(window, arguments);
    };
    if (typeof Location !== "undefined" && Location.prototype) {
      var origAssign = Location.prototype.assign;
      if (origAssign) {
        Location.prototype.assign = function(u) { checkSinkValue("location.assign", String(u)); return origAssign.apply(this, arguments); };
      }
      var origReplace = Location.prototype.replace;
      if (origReplace) {
        Location.prototype.replace = function(u) { checkSinkValue("location.replace", String(u)); return origReplace.apply(this, arguments); };
      }
    }
  } catch (_) {}

  try {
    var origAddListener = window.addEventListener;
    window.addEventListener = function(type, listener, opts) {
      if (type === "message" && typeof listener === "function") {
        var fnSrc = "";
        try { fnSrc = Function.prototype.toString.call(listener); } catch (_) {}
        if (fnSrc && fnSrc.indexOf("origin") === -1) {
          report({
            severity: "medium",
            kind: "postmessage",
            title: "window.postMessage handler lacks explicit origin validation",
            detail: "Registered postMessage listener does not appear to inspect event.origin before processing message data.",
            url: location.href,
            source: "window.postMessage",
            sink: "message listener",
            evidence: fnSrc.slice(0, 180)
          });
        }
      }
      return origAddListener.apply(this, arguments);
    };
  } catch (_) {}

  window.__vexarCheckProtoPollution = function() {
    var hitKey = "";
    if (Object.prototype.hasOwnProperty.call(Object.prototype, "vexar_pp_canary")) hitKey = "vexar_pp_canary";
    else if (Object.prototype.hasOwnProperty.call(Object.prototype, "vxpp")) hitKey = "vxpp";
    if (hitKey) {
      report({
        severity: "high",
        kind: "prototype_pollution",
        title: "Client-side Prototype Pollution detected on Object.prototype",
        detail: "Canary key " + hitKey + " polluted Object.prototype directly during page evaluation.",
        url: location.href,
        source: "URL/hash query",
        sink: "Object.prototype",
        evidence: "Object.prototype.hasOwnProperty('" + hitKey + "') === true"
      });
      try { delete Object.prototype[hitKey]; } catch (_) {}
    }
  };

  try {
    var ckDesc = Object.getOwnPropertyDescriptor(Document.prototype, "cookie");
    if (ckDesc && ckDesc.set) {
      Object.defineProperty(Document.prototype, "cookie", {
        configurable: true, enumerable: true, get: ckDesc.get,
        set: function(v) { checkSinkKind("dom_cookie", "low", "DOM cookie manipulation", "document.cookie", String(v)); return ckDesc.set.call(this, v); }
      });
    }
    var domDesc = Object.getOwnPropertyDescriptor(Document.prototype, "domain");
    if (domDesc && domDesc.set) {
      Object.defineProperty(Document.prototype, "domain", {
        configurable: true, enumerable: true, get: domDesc.get,
        set: function(v) { checkSinkKind("dom_domain", "medium", "Document domain manipulation", "document.domain", String(v)); return domDesc.set.call(this, v); }
      });
    }
    if (typeof Storage !== "undefined" && Storage.prototype && Storage.prototype.setItem) {
      var origSetItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function(k, v) {
        checkSinkKind("dom_storage", "info", "HTML5 storage manipulation", "Storage.setItem", String(k) + "=" + String(v));
        return origSetItem.apply(this, arguments);
      };
    }
    if (typeof window.WebSocket === "function") {
      var origWS = window.WebSocket;
      window.WebSocket = function(u, p) {
        checkSinkKind("dom_websocket", "high", "WebSocket URL poisoning", "WebSocket", String(u));
        return p !== undefined ? new origWS(u, p) : new origWS(u);
      };
      window.WebSocket.prototype = origWS.prototype;
    }
    if (typeof XMLHttpRequest !== "undefined" && XMLHttpRequest.prototype.setRequestHeader) {
      var origSetHdr = XMLHttpRequest.prototype.setRequestHeader;
      XMLHttpRequest.prototype.setRequestHeader = function(k, v) {
        checkSinkKind("dom_ajax_header", "low", "Ajax request header manipulation", "XHR.setRequestHeader", String(k) + ":" + String(v));
        return origSetHdr.apply(this, arguments);
      };
    }
    if (typeof JSON !== "undefined" && JSON.parse) {
      var origJSONParse = JSON.parse;
      JSON.parse = function(s) {
        checkSinkKind("dom_json", "low", "Client-side JSON injection", "JSON.parse", String(s));
        return origJSONParse.apply(this, arguments);
      };
    }
    if (typeof document.evaluate === "function") {
      var origEvalXPath = document.evaluate;
      document.evaluate = function(expr) {
        checkSinkKind("dom_xpath", "low", "Client-side XPath injection", "document.evaluate", String(expr));
        return origEvalXPath.apply(this, arguments);
      };
    }
    var origWinOpen = window.open;
    if (origWinOpen) {
      window.open = function(u) {
        if (typeof u === "string") checkSinkKind("dom_open_redirect", "low", "DOM open redirection", "window.open", u);
        return origWinOpen.apply(this, arguments);
      };
    }
    if (typeof HTMLAnchorElement !== "undefined") {
      var hrefDesc = Object.getOwnPropertyDescriptor(HTMLAnchorElement.prototype, "href");
      if (hrefDesc && hrefDesc.set) {
        Object.defineProperty(HTMLAnchorElement.prototype, "href", {
          configurable: true, enumerable: true, get: hrefDesc.get,
          set: function(v) { checkSinkKind("dom_link", "low", "DOM link manipulation", "HTMLAnchorElement.href", String(v)); return hrefDesc.set.call(this, v); }
        });
      }
    }
    if (Element.prototype.setAttribute) {
      var origSetAttr = Element.prototype.setAttribute;
      Element.prototype.setAttribute = function(k, v) {
        if (String(k).toLowerCase() === "href") {
          checkSinkKind("dom_link", "low", "DOM link manipulation", "Element.setAttribute(href)", String(v));
        } else if (String(k).toLowerCase() === "data" || String(k).toLowerCase() === "value") {
          checkSinkKind("dom_data", "info", "DOM data manipulation", "Element.setAttribute(" + k + ")", String(v));
        }
        return origSetAttr.apply(this, arguments);
      };
    }
    var origRegExp = window.RegExp;
    if (origRegExp) {
      window.RegExp = function(p, f) {
        if (typeof p === "string") checkSinkKind("dom_dos", "low", "DOM ReDoS / RegExp injection", "RegExp", p);
        return new origRegExp(p, f);
      };
      window.RegExp.prototype = origRegExp.prototype;
    }
    var origFunc = window.Function;
    if (origFunc) {
      window.Function = function() {
        for (var i = 0; i < arguments.length; i++) {
          if (typeof arguments[i] === "string") checkSinkKind("dom_js_injection", "high", "DOM JavaScript injection", "Function", arguments[i]);
        }
        return origFunc.apply(this, arguments);
      };
      window.Function.prototype = origFunc.prototype;
    }
    var origXhrOpen = XMLHttpRequest.prototype.open;
    if (origXhrOpen) {
      XMLHttpRequest.prototype.open = function(m, u) {
        if (typeof u === "string" && (u.indexOf("file:") === 0 || u.indexOf("/etc/passwd") !== -1 || u.indexOf("..\\") !== -1)) {
          checkSinkKind("dom_local_path", "high", "Local file path manipulation", "XHR.open", u);
        }
        return origXhrOpen.apply(this, arguments);
      };
    }
  } catch (_) {}
})();`

type cdpEnvelope struct {
	ID     int64           `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
	Result json.RawMessage `json:"result"`
}

type cdpBrowser struct {
	mu                 sync.Mutex
	wsMu               sync.Mutex
	cmd                *exec.Cmd
	profileDir         string
	wsURL              string
	ws                 *websocket.Conn
	seq                int64
	enableTaint        bool
	captureVerify      bool
	autoDismissDialogs bool
	inflight           map[string]bool
	networkLinks       map[string]bool
	authHeaders        map[string]string
	lastActivity       time.Time
	loadFired          bool
	findings           []DOMFinding
	dialogs            []VerifyDialog
	console            []VerifyConsoleMsg
	msgCh              chan cdpEnvelope
	doneCh             chan struct{}
}

func startHeadlessCDP(ca *cert.Authority, proxyAddr string, enableTaint bool) (*cdpBrowser, error) {
	b, err := launcher.Find()
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	profileDir, err := os.MkdirTemp("", "vexar-crawl-*")
	if err != nil {
		return nil, err
	}
	args := []string{
		"--headless=new",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-gpu",
		"--user-data-dir=" + profileDir,
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--remote-allow-origins=http://127.0.0.1",
	}
	if proxyAddr != "" {
		args = append(args, "--proxy-server=http://"+launcher.LocalAddr(proxyAddr), "--proxy-bypass-list=<-loopback>")
	}
	if ca != nil {
		if keys, err := launcher.TrustedKeys(ca); err == nil && keys != "" {
			args = append(args, "--ignore-certificate-errors-spki-list="+keys)
		}
	}
	args = append(args, "about:blank")
	cmd := exec.Command(b.Path, args...)
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(profileDir)
		return nil, err
	}

	var wsURL string
	client := &http.Client{Timeout: 2 * time.Second}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/list", port))
		if err == nil {
			var pages []struct {
				Type                 string `json:"type"`
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&pages)
			_ = resp.Body.Close()
			for _, p := range pages {
				if p.Type == "page" && p.WebSocketDebuggerURL != "" {
					wsURL = p.WebSocketDebuggerURL
					break
				}
			}
			if wsURL != "" {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	if wsURL == "" {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = os.RemoveAll(profileDir)
		return nil, errors.New("crawler: CDP debugger port did not become ready")
	}

	ws, err := websocket.Dial(wsURL, "", "http://127.0.0.1")
	if err != nil {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
		_ = os.RemoveAll(profileDir)
		return nil, err
	}

	sess := &cdpBrowser{
		cmd:          cmd,
		profileDir:   profileDir,
		wsURL:        wsURL,
		ws:           ws,
		enableTaint:  enableTaint,
		inflight:     make(map[string]bool),
		networkLinks: make(map[string]bool),
		authHeaders:  make(map[string]string),
		lastActivity: time.Now(),
		msgCh:        make(chan cdpEnvelope, 128),
		doneCh:       make(chan struct{}),
	}
	go sess.readLoop(ws)
	if err := sess.initSession(); err != nil {
		sess.close()
		return nil, err
	}
	return sess, nil
}

func (c *cdpBrowser) readLoop(ws *websocket.Conn) {
	defer close(c.doneCh)
	if ws == nil {
		return
	}
	for {
		var raw string
		if err := websocket.Message.Receive(ws, &raw); err != nil {
			return
		}
		var env cdpEnvelope
		if json.Unmarshal([]byte(raw), &env) != nil {
			continue
		}
		select {
		case c.msgCh <- env:
		case <-time.After(2 * time.Second):
		}
	}
}

func (c *cdpBrowser) close() {
	c.wsMu.Lock()
	ws := c.ws
	c.wsMu.Unlock()
	if ws != nil {
		_ = ws.Close()
	}
	if c.doneCh != nil {
		select {
		case <-c.doneCh:
		case <-time.After(1 * time.Second):
		}
	}
	c.wsMu.Lock()
	c.ws = nil
	c.wsMu.Unlock()
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_, _ = c.cmd.Process.Wait()
	}
	if c.profileDir != "" {
		_ = os.RemoveAll(c.profileDir)
	}
}

func (c *cdpBrowser) sendCommand(method string, params map[string]any) (int64, error) {
	c.wsMu.Lock()
	c.seq++
	id := c.seq
	ws := c.ws
	c.wsMu.Unlock()
	if ws == nil {
		return 0, errors.New("crawler: CDP connection closed")
	}
	payload, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	if err := websocket.Message.Send(ws, string(payload)); err != nil {
		return 0, err
	}
	return id, nil
}

func (c *cdpBrowser) waitCommand(ctx context.Context, targetID int64, timeout time.Duration) (json.RawMessage, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.doneCh:
			return nil, errors.New("crawler: CDP connection closed")
		case <-timer.C:
			return nil, errors.New("crawler: CDP command timed out")
		case env := <-c.msgCh:
			if env.Method != "" {
				c.handleCDPEvent(env.Method, env.Params)
			}
			if env.ID == targetID && targetID > 0 {
				return env.Result, nil
			}
		}
	}
}

func (c *cdpBrowser) handleCDPEvent(method string, params json.RawMessage) {
	switch method {
	case "Page.loadEventFired":
		c.loadFired = true
		c.lastActivity = time.Now()
	case "Network.requestWillBeSent":
		var p struct {
			RequestID string `json:"requestId"`
			Type      string `json:"type"`
			Request   struct {
				URL     string            `json:"url"`
				Headers map[string]string `json:"headers"`
			} `json:"request"`
		}
		if json.Unmarshal(params, &p) == nil && p.RequestID != "" {
			c.inflight[p.RequestID] = true
			c.lastActivity = time.Now()
			if u := strings.TrimSpace(p.Request.URL); strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://") {
				switch p.Type {
				case "XHR", "Fetch", "EventSource", "Document":
					if c.networkLinks == nil {
						c.networkLinks = make(map[string]bool)
					}
					c.networkLinks[u] = true
				}
			}
			for hk, hv := range p.Request.Headers {
				low := strings.ToLower(strings.TrimSpace(hk))
				if hv == "" {
					continue
				}
				if low == "authorization" || low == "x-api-key" || low == "x-auth-token" || low == "x-access-token" {
					if c.authHeaders == nil {
						c.authHeaders = make(map[string]string)
					}
					c.authHeaders["header:"+hk] = hv
				}
			}
		}
	case "Network.loadingFinished", "Network.loadingFailed":
		var p struct {
			RequestID string `json:"requestId"`
		}
		if json.Unmarshal(params, &p) == nil && p.RequestID != "" {
			delete(c.inflight, p.RequestID)
			c.lastActivity = time.Now()
		}
	case "Runtime.bindingCalled":
		var p struct {
			Name    string `json:"name"`
			Payload string `json:"payload"`
		}
		if json.Unmarshal(params, &p) == nil && p.Name == "__vexar_taint_report" {
			var df DOMFinding
			if json.Unmarshal([]byte(p.Payload), &df) == nil && df.Title != "" {
				c.findings = append(c.findings, df)
			}
		}
	case "Page.javascriptDialogOpening":
		var p struct {
			Type    string `json:"type"`
			Message string `json:"message"`
			URL     string `json:"url"`
		}
		if json.Unmarshal(params, &p) == nil {
			if c.captureVerify && len(c.dialogs) < 25 {
				c.dialogs = append(c.dialogs, VerifyDialog{Type: p.Type, Message: p.Message, URL: p.URL})
			}
			if c.autoDismissDialogs {
				_, _ = c.sendCommand("Page.handleJavaScriptDialog", map[string]any{"accept": false})
			}
		}
	case "Runtime.consoleAPICalled":
		if !c.captureVerify || len(c.console) >= 50 {
			return
		}
		var p struct {
			Type string `json:"type"`
			Args []struct {
				Value       any    `json:"value"`
				Description string `json:"description"`
			} `json:"args"`
		}
		if json.Unmarshal(params, &p) == nil {
			var parts []string
			for _, arg := range p.Args {
				if arg.Description != "" {
					parts = append(parts, arg.Description)
				} else if arg.Value != nil {
					parts = append(parts, fmt.Sprint(arg.Value))
				}
			}
			c.console = append(c.console, VerifyConsoleMsg{Level: p.Type, Text: strings.Join(parts, " "), Source: "console"})
		}
	case "Runtime.exceptionThrown":
		if !c.captureVerify || len(c.console) >= 50 {
			return
		}
		var p struct {
			ExceptionDetails struct {
				Text      string `json:"text"`
				Exception struct {
					Description string `json:"description"`
				} `json:"exception"`
			} `json:"exceptionDetails"`
		}
		if json.Unmarshal(params, &p) == nil {
			msg := p.ExceptionDetails.Exception.Description
			if msg == "" {
				msg = p.ExceptionDetails.Text
			}
			c.console = append(c.console, VerifyConsoleMsg{Level: "error", Text: msg, Source: "exception"})
		}
	case "Log.entryAdded":
		if !c.captureVerify || len(c.console) >= 50 {
			return
		}
		var p struct {
			Entry struct {
				Level  string `json:"level"`
				Source string `json:"source"`
				Text   string `json:"text"`
			} `json:"entry"`
		}
		if json.Unmarshal(params, &p) == nil && p.Entry.Text != "" {
			c.console = append(c.console, VerifyConsoleMsg{Level: p.Entry.Level, Text: p.Entry.Text, Source: p.Entry.Source})
		}
	}
}

func (c *cdpBrowser) initSession() error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	for _, cmd := range []struct {
		method string
		params map[string]any
	}{
		{"Page.enable", nil},
		{"Runtime.enable", nil},
		{"Network.enable", nil},
	} {
		id, err := c.sendCommand(cmd.method, cmd.params)
		if err != nil {
			return err
		}
		if _, err := c.waitCommand(ctx, id, 4*time.Second); err != nil {
			return err
		}
	}
	if c.enableTaint {
		if id, err := c.sendCommand("Runtime.addBinding", map[string]any{"name": "__vexar_taint_report"}); err == nil {
			_, _ = c.waitCommand(ctx, id, 3*time.Second)
		}
		if id, err := c.sendCommand("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": domTaintBootstrapJS}); err == nil {
			_, _ = c.waitCommand(ctx, id, 3*time.Second)
		}
	}
	return nil
}

func (c *cdpBrowser) waitNetworkIdle(ctx context.Context, maxWait, quietWindow time.Duration) {
	maxTimer := time.NewTimer(maxWait)
	defer maxTimer.Stop()
	tick := time.NewTicker(40 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.doneCh:
			return
		case <-maxTimer.C:
			return
		case env := <-c.msgCh:
			if env.Method != "" {
				c.handleCDPEvent(env.Method, env.Params)
			}
		case <-tick.C:
			if c.loadFired && len(c.inflight) == 0 && time.Since(c.lastActivity) >= quietWindow {
				return
			}
		}
	}
}

func (c *cdpBrowser) waitForNavigatedLoad(ctx context.Context, maxWait time.Duration) {
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()
	for !c.loadFired {
		select {
		case <-ctx.Done():
			return
		case <-c.doneCh:
			return
		case <-deadline.C:
			return
		case env := <-c.msgCh:
			if env.Method != "" {
				c.handleCDPEvent(env.Method, env.Params)
			}
		}
	}
}

type cdpVisitResult struct {
	FinalURL   string
	HTML       string
	Links      []string
	Cookies    string
	UserAgent  string
	AuthTokens map[string]string
}

func isWAFChallengeHTML(body string) bool {
	if body == "" {
		return false
	}
	lower := strings.ToLower(body)
	for _, m := range []string{
		"just a moment...",
		"cf-browser-verification",
		"_cf_chl_opt",
		"checking your browser before accessing",
		"attention required! | cloudflare",
		"sorry, you have been blocked",
		"enable javascript and cookies to continue",
	} {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func (c *cdpBrowser) setCookieHeader(ctx context.Context, targetURL, cookieHdr string) {
	if c == nil || strings.TrimSpace(cookieHdr) == "" {
		return
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Host == "" {
		return
	}
	var cookies []map[string]any
	for _, part := range strings.Split(cookieHdr, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		k = strings.TrimSpace(k)
		if !ok || k == "" {
			continue
		}
		cookies = append(cookies, map[string]any{
			"name":   k,
			"value":  strings.TrimSpace(v),
			"domain": u.Hostname(),
			"path":   "/",
			"secure": u.Scheme == "https",
		})
	}
	if len(cookies) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ws == nil {
		return
	}
	if id, err := c.sendCommand("Network.setCookies", map[string]any{"cookies": cookies}); err == nil {
		_, _ = c.waitCommand(ctx, id, 2*time.Second)
	}
}

func (c *cdpBrowser) visitRich(ctx context.Context, targetURL string) cdpVisitResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ws == nil {
		return cdpVisitResult{}
	}

	navigateOnce := func(injectTaint bool) cdpVisitResult {
		clear(c.inflight)
		clear(c.networkLinks)
		clear(c.authHeaders)
		c.loadFired = false
		c.lastActivity = time.Now()

		navTarget := targetURL
		if injectTaint {
			if u, err := url.Parse(targetURL); err == nil {
				q := u.Query()
				if !q.Has("vxdom") {
					q.Set("vxdom", "vxdom771")
				}
				if !q.Has("__proto__[vexar_pp_canary]") {
					q.Set("__proto__[vexar_pp_canary]", "1")
				}
				u.RawQuery = q.Encode()
				if u.Fragment == "" {
					u.Fragment = "__proto__[vxpp]=1&constructor[prototype][vxpp]=1"
				}
				navTarget = u.String()
			}
		}

		navID, err := c.sendCommand("Page.navigate", map[string]any{"url": navTarget})
		if err != nil {
			return cdpVisitResult{}
		}
		if _, err := c.waitCommand(ctx, navID, 10*time.Second); err != nil {
			return cdpVisitResult{}
		}
		c.waitNetworkIdle(ctx, 4500*time.Millisecond, 280*time.Millisecond)

		// If the page is currently displaying an interstitial JS challenge, give it another settle window.
		probeID, err := c.sendCommand("Runtime.evaluate", map[string]any{
			"expression":    `String((document.title || "") + " " + (document.body ? document.body.innerText : "").slice(0, 600))`,
			"returnByValue": true,
		})
		if err == nil {
			if rawProbe, perr := c.waitCommand(ctx, probeID, 2*time.Second); perr == nil {
				var pReply struct {
					Result struct {
						Value string `json:"value"`
					} `json:"result"`
				}
				if json.Unmarshal(rawProbe, &pReply) == nil && isWAFChallengeHTML(pReply.Result.Value) {
					c.loadFired = false
					c.waitNetworkIdle(ctx, 3500*time.Millisecond, 400*time.Millisecond)
				}
			}
		}

		expr := `(function(){
      if (typeof window.__vexarCheckProtoPollution === "function") window.__vexarCheckProtoPollution();
      var dangerous = /(logout|signout|sign[-_ ]?out|log[-_ ]?out|delete|remove|destroy|deactivate|reset)/i;
      var domSig = function() {
        var b = document.body;
        return (b ? b.children.length + ":" + b.innerHTML.length : "0") + "|" + location.pathname + location.hash;
      };
      var seenStates = new Set([domSig()]);
      var triggers = document.querySelectorAll('a[href^="#"], button[data-route], [data-nav]');
      for (var i = 0; i < Math.min(triggers.length, 6); i++) {
        var el = triggers[i];
        var label = (el.textContent || "") + " " + (el.id || "") + " " + (el.getAttribute("href") || "") + " " + (el.className || "");
        if (dangerous.test(label)) continue;
        try {
          el.click();
          var sig = domSig();
          if (seenStates.has(sig)) continue;
          seenStates.add(sig);
        } catch(_) {}
      }
      var found = new Set(window.__vexarDiscovered || []);
      document.querySelectorAll('a[href],form[action],script[src],iframe[src]').forEach(function(e){
        var v = e.href || e.action || e.src;
        if (v) found.add(v);
      });
      var outFindings = window.__vexarFindings || [];
      var authTokens = {};
      var collectStorage = function(prefix, store) {
        try {
          for (var sIdx = 0; sIdx < store.length; sIdx++) {
            var sk = store.key(sIdx);
            if (!sk || !/(token|jwt|auth|bearer|session|api_?key)/i.test(sk)) continue;
            var sv = store.getItem(sk);
            if (sv && (sv.indexOf("eyJ") === 0 || sv.length >= 16)) {
              authTokens[prefix + sk] = sv.slice(0, 2048);
            }
          }
        } catch(_) {}
      };
      collectStorage("localStorage:", window.localStorage);
      collectStorage("sessionStorage:", window.sessionStorage);
      var rawHTML = "";
      try { rawHTML = document.documentElement ? document.documentElement.outerHTML : ""; } catch(_) {}
      return JSON.stringify({
        finalUrl: location.href,
        userAgent: navigator.userAgent || "",
        html: rawHTML.slice(0, 524288),
        links: Array.from(found),
        findings: outFindings,
        authTokens: authTokens
      });
    })()`
		evalID, err := c.sendCommand("Runtime.evaluate", map[string]any{
			"expression":    expr,
			"returnByValue": true,
		})
		if err != nil {
			return cdpVisitResult{}
		}
		rawRes, err := c.waitCommand(ctx, evalID, 4*time.Second)
		if err != nil {
			return cdpVisitResult{}
		}
		var reply struct {
			Result struct {
				Value string `json:"value"`
			} `json:"result"`
		}
		if json.Unmarshal(rawRes, &reply) != nil || reply.Result.Value == "" {
			return cdpVisitResult{}
		}
		var payload struct {
			FinalURL   string            `json:"finalUrl"`
			UserAgent  string            `json:"userAgent"`
			HTML       string            `json:"html"`
			Links      []string          `json:"links"`
			Findings   []DOMFinding      `json:"findings"`
			AuthTokens map[string]string `json:"authTokens"`
		}
		if json.Unmarshal([]byte(reply.Result.Value), &payload) != nil {
			return cdpVisitResult{}
		}
		for _, df := range payload.Findings {
			c.findings = append(c.findings, df)
		}
		seenLinks := make(map[string]bool, len(payload.Links)+len(c.networkLinks))
		mergedLinks := make([]string, 0, len(payload.Links)+len(c.networkLinks))
		for _, l := range payload.Links {
			if l != "" && !seenLinks[l] {
				seenLinks[l] = true
				mergedLinks = append(mergedLinks, l)
			}
		}
		for l := range c.networkLinks {
			if l != "" && !seenLinks[l] {
				seenLinks[l] = true
				mergedLinks = append(mergedLinks, l)
			}
		}
		mergedTokens := make(map[string]string, len(payload.AuthTokens)+len(c.authHeaders))
		for k, v := range payload.AuthTokens {
			mergedTokens[k] = v
		}
		for k, v := range c.authHeaders {
			mergedTokens[k] = v
		}
		out := cdpVisitResult{
			FinalURL:   payload.FinalURL,
			HTML:       payload.HTML,
			Links:      mergedLinks,
			UserAgent:  payload.UserAgent,
			AuthTokens: mergedTokens,
		}
		cookieURL := targetURL
		if payload.FinalURL != "" && strings.HasPrefix(payload.FinalURL, "http") {
			cookieURL = payload.FinalURL
		}
		if cid, cerr := c.sendCommand("Network.getCookies", map[string]any{"urls": []string{cookieURL}}); cerr == nil {
			if cRaw, werr := c.waitCommand(ctx, cid, 2*time.Second); werr == nil {
				var cr struct {
					Cookies []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"cookies"`
				}
				if json.Unmarshal(cRaw, &cr) == nil && len(cr.Cookies) > 0 {
					parts := make([]string, 0, len(cr.Cookies))
					for _, ck := range cr.Cookies {
						if ck.Name != "" {
							parts = append(parts, ck.Name+"="+ck.Value)
						}
					}
					out.Cookies = strings.Join(parts, "; ")
				}
			}
		}
		return out
	}

	res := navigateOnce(c.enableTaint)
	if c.enableTaint && isWAFChallengeHTML(res.HTML) {
		// Retry without __proto__ taint query parameters in case WAF blocked the query string.
		if clean := navigateOnce(false); clean.FinalURL != "" || len(clean.Links) > 0 {
			return clean
		}
	}
	return res
}

func (c *cdpBrowser) drainFindings() []DOMFinding {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.findings) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(c.findings))
	var out []DOMFinding
	for _, f := range c.findings {
		key := f.Kind + "|" + f.Title + "|" + f.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}
