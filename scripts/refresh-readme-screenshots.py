"""Capture README screenshots from the built frontend with synthetic local data.

Run `npm run build` in desktop/frontend first. Requires Firefox. No proxy, real
project, remote host, or user certificate is opened by this script.
"""

import http.server
import pathlib
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse


ROOT = pathlib.Path(__file__).resolve().parents[1]
DIST = ROOT / "desktop/frontend/dist"
OUT = ROOT / "docs/screenshots"
SHOTS = {
    "history": "09-history.png",
    "intercept": "10-intercept.png",
    "sitemap": "02-sitemap.png",
    "scope": "08-scope.png",
    "repeater": "11-repeater.png",
    "intruder": "04-intruder.png",
    "scanner": "05-scanner.png",
    "tamper": "03-tamper.png",
    "decoder": "07-decoder.png",
    "settings": "06-ca-settings.png",
    "oast": "01-oast.png",
    "appearance": "12-appearance.png",
    "mcp": "13-mcp.png",
    "websocket": "14-websocket.png",
}

# This mock is injected before Vite's module script. The application itself
# renders every screenshot; no image is composited or manually retouched.
FIXTURE = r"""<script>
localStorage.setItem('vexar.theme', 'dark');
localStorage.setItem('vexar.intruder.layout', 'side-by-side');
window.runtime = {
  EventsOnMultiple() { return () => {}; },
  EventsOn() { return () => {}; },
  EventsOff() {},
};
const shot = new URLSearchParams(location.search).get('view');
const entries = [
  {id:1,method:'GET',scheme:'https',host:'example.test',path:'/account',statusCode:200,length:384,mime:'text/html',durationMs:37},
  {id:2,method:'POST',scheme:'https',host:'example.test',path:'/api/profile',statusCode:200,length:128,mime:'application/json',durationMs:54},
  {id:3,method:'GET',scheme:'https',host:'example.test',path:'/static/app.js',statusCode:304,length:0,mime:'text/javascript',durationMs:12},
  {id:4,method:'GET',scheme:'https',host:'example.test',path:'/help',statusCode:200,length:912,mime:'text/html',durationMs:41},
];
function flow(id) {
  const entry = entries.find(x => x.id === id) || entries[0];
  return { ...entry, url:'https://example.test'+entry.path, respLength:entry.length,
    reqHeaders:{}, respHeaders:{},
    requestRaw:`${entry.method} ${entry.path} HTTP/1.1\r\nHost: example.test\r\nAccept: text/html\r\nUser-Agent: VEXAR sample\r\n\r\n`,
    responseRaw:`HTTP/1.1 ${entry.statusCode} OK\r\nContent-Type: ${entry.mime}\r\nContent-Length: ${entry.length}\r\n\r\n<html><title>Sample account</title><body>Local sample response</body></html>` };
}
const scanOptions = {aggressive:false,plus:false,skipQuery:false,skipBody:false,skipJson:false,maxParams:20,maxRequests:200,timeDelayMs:3000,rateLimitMs:0};
const intruderConfig = {type:'sniper',scheme:'https',host:'example.test',template:'GET /account?view=§profile§ HTTP/1.1\r\nHost: example.test\r\nAccept: text/html\r\n\r\n',marker:'§',payloads:[['profile','settings','help']],specs:[{list:['profile','settings','help']}],grepMatch:'',extractGrep:'',threads:4,delayMs:100};
const results = [
  {index:1,payloads:['profile'],statusCode:200,length:384,durationMs:37,matched:false},
  {index:2,payloads:['settings'],statusCode:200,length:402,durationMs:54,matched:false},
  {index:3,payloads:['help'],statusCode:404,length:88,durationMs:20,matched:false},
];
const sampleTime = Date.now();
const scanTraffic = [
  {id:1,time:sampleTime,source:'request',flowId:1,check:'Baseline',method:'GET',url:'https://example.test/account',statusCode:200,durationMs:37,requestBytes:87,responseBytes:384},
  {id:2,time:sampleTime-1200,source:'request',flowId:1,check:'Header comparison',method:'GET',url:'https://example.test/account',statusCode:200,durationMs:42,requestBytes:106,responseBytes:402},
];
const oastInteractions = [
  {id:'sample-http',correlationId:'sample-01',protocol:'http',remoteAddr:'192.0.2.10',timestamp:new Date(sampleTime).toISOString(),rawRequest:'GET /callback HTTP/1.1\r\nHost: sample.invalid\r\nUser-Agent: Local fixture\r\n\r\n',rawResponse:'HTTP/1.1 200 OK\r\n\r\n'},
  {id:'sample-dns',correlationId:'sample-01',protocol:'dns',remoteAddr:'192.0.2.53',timestamp:new Date(sampleTime-1500).toISOString(),qName:'sample.invalid',qType:'A',rawQuery:'sample.invalid A'},
];
const methods = {
  GetStatus: () => ({running:false,addr:'127.0.0.1:8080'}),
  GetTrustStatus: () => ({supported:false,trusted:false,platform:'linux'}),
  GetMCPStatus: () => ({enabled:true,running:true,level:'read',mask:false,allowDelete:false,url:'http://127.0.0.1:8765/mcp',sent:0,budget:500,claudeCode:'',claudeDesktop:'',claudeDesktopPath:''}),
  GetPendingHeld: () => [],
  GetInterceptRules: () => [{id:'r-static',enabled:true,direction:'request',field:'ext',operator:'static_assets',value:'css,png,jpg,jpeg,gif,svg,ico,woff,woff2,ttf,eot,map',action:'pass'}],
  GetRepeaterWorkspace: () => [
    {id:1,name:'Account',group:'Default',scheme:'https',host:'example.test',raw:flow(1).requestRaw,respRaw:flow(1).responseRaw,statusCode:200,durationMs:37,respLength:384,followRedirects:false,preserveCL:false,protocol:'auto'},
    {id:2,name:'Profile API',group:'Race Test',scheme:'https',host:'example.test',raw:flow(2).requestRaw,respRaw:flow(2).responseRaw,statusCode:200,durationMs:54,respLength:128,followRedirects:false,preserveCL:false,protocol:'auto'}
  ],
  GetWSIntercept: () => false,
  GetPendingWSFrames: () => [],
  OrganizerList: () => [],
  TamperGetLibrary: () => [],
  GetCustomScanRules: () => [],
  OASTGetPayloads: () => [],
  ValidateHistoryQuery: () => '',
  ExtractTargetDiscovery: () => [],
  GetScope: () => ({
    enabled:false,
    hosts:['example.test'],
    advanced:false,
    include:[
      {enabled:true,protocol:'any',host:'example.test',port:'',file:''},
      {enabled:true,protocol:'https',host:'api.example.test',port:'443',file:'/v2/'},
    ],
    exclude:[
      {enabled:true,protocol:'any',host:'example.test',port:'',file:'/static/'},
      {enabled:true,protocol:'any',host:'cdn.example.test',port:'',file:''},
    ],
  }),
  TestScopeURL: raw => ({
    inScope: !String(raw).includes('/static/'),
    ruleId: String(raw).includes('/static/') ? 'exc-1' : 'inc-1',
    reason: String(raw).includes('/static/') ? 'Excluded by Exclude rule' : 'Matched Include rule',
  }),
  GetNetworkSettings: () => ({listenerAddr:'127.0.0.1:8080',insecureUpstream:false}),
  GetRootCAPEM: () => '-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAKSampleSyntheticPlaceholderOnlyNotARealCert0DQYJKoZI\nhvcNAQELBQAwFjEUMBIGA1UEAwwLVkVYQVIgc2FtcGxlMB4XDTI2MDEwMTAwMDAw\nMFoXDTMwMDEwMTAwMDAwMFowFjEUMBIGA1UEAwwLVkVYQVIgc2FtcGxlMFkwEwYH\n-----END CERTIFICATE-----',
  GetCAInfo: () => ({subject:'VEXAR sample CA',commonName:'VEXAR sample CA',organization:'Sample data',serial:'DEMO-001',fingerprint:'00:11:22:33:44:55:66:77',notBefore:'2026-01-01T00:00:00Z',notAfter:'2030-01-01T00:00:00Z',keyType:'ECDSA P-256',signatureAlgorithm:'SHA-256',path:'Local sample'}),
  GetScanDefaults: () => scanOptions,
  GetScanProfiles: () => [],
  GetScanRetention: () => 500,
  GetSiteScanJob: () => null,
  SiteScanStatus: () => null,
  GetFindings: () => [],
  GetActiveScanJobs: () => [{flowId:1,url:'https://example.test/account',aggressive:false,plus:false,status:'completed',startedAt:sampleTime-60000,finishedAt:sampleTime,step:4,totalSteps:4,current:'Completed',requests:12,found:0}],
  GetScanActivity: () => [
    {id:1,time:sampleTime-2500,source:'request',flowId:1,message:'Baseline response recorded'},
    {id:2,time:sampleTime-1200,source:'request',flowId:1,message:'Compared response headers'},
    {id:3,time:sampleTime,source:'request',flowId:1,message:'Scan completed: 12 requests, 0 findings'},
  ],
  GetScanTraffic: () => scanTraffic,
  GetScanTrafficEntry: id => ({...scanTraffic.find(x => x.id === id),requestRaw:flow(1).requestRaw,responseRaw:flow(1).responseRaw,requestTruncated:false,responseTruncated:false}),
  ListHistoryPage: () => ({entries,total:entries.length}),
  GetSiteMap: () => [{name:'example.test',host:'example.test',scheme:'https',path:'/',count:4,children:[
    {name:'account',host:'example.test',scheme:'https',path:'/account',count:1,flowId:1,children:[]},
    {name:'api',host:'example.test',scheme:'https',path:'/api',count:1,children:[{name:'profile',host:'example.test',scheme:'https',path:'/api/profile',count:1,flowId:2,children:[]}]},
    {name:'static',host:'example.test',scheme:'https',path:'/static',count:1,children:[]},
    {name:'help',host:'example.test',scheme:'https',path:'/help',count:1,flowId:4,children:[]},
  ]}],
  GetSiteMapInScope: () => [{name:'example.test',host:'example.test',scheme:'https',path:'/',count:4,children:[
    {name:'account',host:'example.test',scheme:'https',path:'/account',count:1,flowId:1,children:[]},
    {name:'api',host:'example.test',scheme:'https',path:'/api',count:1,children:[{name:'profile',host:'example.test',scheme:'https',path:'/api/profile',count:1,flowId:2,children:[]}]},
    {name:'help',host:'example.test',scheme:'https',path:'/help',count:1,flowId:4,children:[]},
  ]}],
  GetSiteMapEntries: () => ({entries,total:entries.length}),
  GetFlow: id => flow(id),
  GetIntruderSession: () => ({config:intruderConfig,status:'completed',total:results.length}),
  GetIntruderResultsPage: () => ({results,total:results.length}),
  GetIntruderFlow: index => flow(index),
  GetIntruderWordlistPresets: () => ({}),
  OASTGetStatus: () => ({running:true,serverUrl:'Local fixture',statusMessage:'Connected',activePayload:'sample.invalid',count:2}),
  OASTGetInteractions: () => oastInteractions,
  TamperGetScript: () => ({script: 'function onRequest(req) {\n  req.setHeader("X-Demo-Trace", "local-sample");\n  console.log("Sample request:", req.method, req.path);\n}\n\nfunction onResponse(res) {\n  console.log("Sample response:", res.statusCode);\n}', enabled: true}),
  TamperGetLogs: () => [{timestamp:new Date(sampleTime).toISOString(),level:'INFO',message:'Local sample script loaded'}],
  GetSessionRules: () => [],
  GetCookieJarEnabled: () => false,
  GetCookieJar: () => [],
  GetCrawlProgress: () => null,
  GetDiscoveryPresets: () => ({common:['admin','api','health','metrics'],actuator:['actuator/env','actuator/health']}),
  GetBChecks: () => [],
  GetResourcePools: () => [{id:'standard',name:'Standard',concurrency:10,requestsPerSec:0}],
  ValidateBambda: () => '',
  GetExtraListeners: () => [],
  GetOASTLocalStatus: () => ({running:false,httpAddr:'127.0.0.1:0',dnsAddr:'',count:0}),
  GetOASTResponder: () => ({statusCode:200,contentType:'text/plain',body:'ok',headers:{}}),
};
window.go = {main:{App:new Proxy(methods,{get:(target,key)=>async (...args)=>
  Object.prototype.hasOwnProperty.call(target,key) ? target[key](...args) : []})}};

let opened = false, selected = false, signaled = false;
function tick() {
  if (document.querySelector('.start-session-option') && !opened) {
    opened = true; document.querySelector('.start-session-option').click();
  }
  const label = {history:'History',intercept:'Intercept',repeater:'Repeater',oast:'OAST',sitemap:'Target',scope:'Target',tamper:'Tamper Script',intruder:'Intruder',scanner:'Scanner',settings:'Settings',appearance:'Settings',websocket:'WebSocket',decoder:'Decoder'}[shot];
  if (!selected && label) {
    if (shot === 'decoder' || shot === 'tamper') {
      const toggle = document.querySelector('.sidebar-toggle-btn');
      if (toggle && !document.querySelector('.app-sidebar-drawer')) { toggle.click(); }
      const drawerBtn = [...document.querySelectorAll('.sidebar-nav-item')].find(x => x.querySelector('.sidebar-item-label')?.textContent.trim() === label);
      if (drawerBtn) { selected = true; drawerBtn.click(); }
    } else {
      const button = [...document.querySelectorAll('.header-tab-pill')].find(x => x.textContent.trim() === label);
      if (button) { selected = true; button.click(); }
    }
  }
  if (shot === 'history') {
    const row = document.querySelector('.hist-table tbody tr');
    if (row && !row.dataset.sampleSelected) { row.dataset.sampleSelected = '1'; row.click(); }
  }
  if (shot === 'intercept') {
    const btn = [...document.querySelectorAll('.toolbar button')].find(x => x.textContent.trim().startsWith('Rules'));
    if (btn && !document.querySelector('.rule-drawer')) { btn.click(); }
  }
  if (shot === 'scope') {
    const scopeTab = [...document.querySelectorAll('.workbench-views button')].find(x => x.textContent.trim().startsWith('Scope'));
    if (scopeTab && !scopeTab.dataset.sampleSelected) { scopeTab.dataset.sampleSelected = '1'; scopeTab.click(); }
  }
  if (shot === 'sitemap') {
    const row = document.querySelector('.sitemap-path-btn');
    if (row && !row.dataset.sampleSelected) { row.dataset.sampleSelected = '1'; row.click(); }
  }
  if (shot === 'intruder') {
    const row = document.querySelector('.intruder-result-payload');
    if (row && !row.dataset.sampleSelected) { row.dataset.sampleSelected = '1'; row.click(); }
  }
  if (shot === 'oast') {
    const row = document.querySelector('.oast-view tbody tr');
    if (row && !row.dataset.sampleSelected) { row.dataset.sampleSelected = '1'; row.click(); }
  }
  if (shot === 'scanner') {
    const probesTab = [...document.querySelectorAll('.scanner-view [role="tab"]')].find(x => x.textContent.trim().startsWith('Active probes'));
    if (probesTab && probesTab.getAttribute('aria-selected') !== 'true' && !probesTab.dataset.sampleClicked) {
      probesTab.dataset.sampleClicked = '1';
      probesTab.click();
    }
  }
  if (shot === 'mcp' && !selected) {
    const button = document.querySelector('.workspace-mcp-btn');
    if (button) { selected = true; button.click(); }
  }
  if (shot === 'appearance') {
    const appearance = [...document.querySelectorAll('.settings-nav-btn')].find(x => x.textContent.trim() === 'Appearance');
    if (appearance && !document.querySelector('.appearance-preview')) appearance.click();
  }
  if (shot === 'settings') {
    const certBtn = [...document.querySelectorAll('.settings-nav-btn')].find(x => x.textContent.includes('Certificate') || x.textContent.includes('CA'));
    if (certBtn && !certBtn.classList.contains('active') && !certBtn.dataset.sampleClicked) {
      certBtn.dataset.sampleClicked = '1';
      certBtn.click();
    }
  }
  if (shot === 'decoder') {
    const input = [...document.querySelectorAll('.content textarea')].find(x => x.getClientRects().length > 0);
    if (input && !input.dataset.sampleFilled) {
      input.dataset.sampleFilled = '1';
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype,'value').set.call(input,'VEXAR sample text');
      input.dispatchEvent(new Event('input',{bubbles:true}));
    } else {
      const host = [...document.querySelectorAll('.content .cm-host-inner')].find(x => x.getClientRects().length > 0);
      const view = host && host.__vexarEditorView;
      if (view && !host.dataset.sampleFilled) {
        host.dataset.sampleFilled = '1';
        view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: 'VEXAR sample text' } });
      }
    }
    const encode = [...document.querySelectorAll('.decoder-controls-bar button')].find(x => x.textContent.trim() === 'Base64');
    if (encode && !encode.dataset.sampleClicked && (document.querySelector('.content')?.textContent.includes('17 characters') || input?.value === 'VEXAR sample text')) {
      encode.dataset.sampleClicked = '1';
      encode.click();
    }
  }
  const ready = {
    appearance: () => document.querySelector('.appearance-preview .cm-content'),
    mcp: () => document.querySelector('.mcp-heading'),
    websocket: () => [...document.querySelectorAll('.toolbar b')].some(x => x.textContent === 'WebSocket sessions' && x.getClientRects().length),
    history: () => document.querySelector('.hist-table tbody tr.sel'),
    intercept: () => document.querySelector('.rule-drawer .rule-card'),
    repeater: () => document.querySelector('.repeater-commandbar'),
    oast: () => document.querySelector('.oast-view tbody tr.sel') && document.querySelector('.oast-view')?.textContent.includes('Interaction Details'),
    sitemap: () => document.querySelector('.sitemap-message-meta')?.textContent.includes('384 B'),
    scope: () => document.querySelector('.scope-rules-table')?.textContent.includes('api.example.test'),
    tamper: () => document.querySelector('.tamper-view')?.textContent.includes('X-Demo-Trace'),
    intruder: () => document.querySelector('.intruder-result-payload') && document.querySelector('.intruder-results-table .sel'),
    scanner: () => document.querySelector('.scan-job-list') && document.querySelectorAll('.scanner-view table tbody tr').length >= 2,
    settings: () => document.querySelector('.ca-grid')?.textContent.includes('DEMO-001'),
    decoder: () => document.querySelector('.decoder-pipeline-bar')?.textContent.includes('Base64'),
  }[shot];
  if (!signaled && ready?.() && !document.querySelector('.app > [role="alert"]')) {
    signaled = true;
    requestAnimationFrame(() => requestAnimationFrame(() => fetch('/ready?view='+shot)));
  }
}
setInterval(tick, 50);
</script>"""


class Handler(http.server.SimpleHTTPRequestHandler):
    ready_events: dict[str, threading.Event] = {}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DIST), **kwargs)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        view = urllib.parse.parse_qs(query).get("view", [""])[0]
        if path == "/":
            html = (DIST / "index.html").read_text()
            html = html.replace("</body>", f'<img hidden src="/wait?view={view}"></body>', 1)
            html = html.replace("<head>", "<head>" + FIXTURE, 1)
            data = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif path == "/ready":
            self.ready_events[view].set()
            self.send_response(204)
            self.end_headers()
        elif path == "/wait":
            self.ready_events[view].wait(10)
            time.sleep(0.35)
            self.send_response(204)
            self.end_headers()
        else:
            super().do_GET()

    def log_message(self, *_args):
        pass


def main():
    if not (DIST / "index.html").exists():
        raise SystemExit("Build desktop/frontend first: npm run build")
    if not shutil.which("firefox"):
        raise SystemExit("Firefox is required to capture README screenshots")
    OUT.mkdir(parents=True, exist_ok=True)
    Handler.ready_events = {name: threading.Event() for name in SHOTS}
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for view, filename in SHOTS.items():
            with tempfile.TemporaryDirectory(prefix="vexar-doc-browser-") as profile:
                output = OUT / filename
                command = ["firefox", "--headless", "--no-remote", "--profile", profile,
                           "--window-size", "1600,900", "--screenshot", str(output),
                           f"http://127.0.0.1:{server.server_port}/?view={view}"]
                result = subprocess.run(command, capture_output=True, text=True, timeout=30)
                if result.returncode or not Handler.ready_events[view].is_set() or not output.exists():
                    raise RuntimeError(f"Could not render {view}: {result.stderr[-1000:]}")
                if output.read_bytes()[:8] != b"\x89PNG\r\n\x1a\n":
                    raise RuntimeError(f"Invalid PNG for {view}: {output}")
                print(f"Updated {output.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
