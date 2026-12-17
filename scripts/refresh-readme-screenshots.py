"""Capture README screenshots from the built frontend with synthetic local data.

Run `npm run build` in desktop/frontend first. Requires Firefox. No proxy, real
project, remote host, or user certificate is opened by this script.
"""

import argparse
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
    "findings": "05-findings.png",
    "tamper": "03-tamper.png",
    "decoder": "07-decoder.png",
    "settings": "06-ca-settings.png",
    "oast": "01-oast.png",
    "appearance": "12-appearance.png",
    "mcp": "13-mcp.png",
    "websocket": "14-websocket.png",
    "scanner": "15-scanner.png",
}

# This mock is injected before Vite's module script. The application itself
# renders every screenshot; no image is composited or manually retouched.
FIXTURE = r"""<script>
const shot = new URLSearchParams(location.search).get('view');
const themeCfg = { mode: 'light', appearance: { interfaceStyle: 'solid', surfaceFinish: 'solid', accent: 'blue' } };
localStorage.setItem('vexar.theme', themeCfg.mode);
localStorage.setItem('vexar.appearance', JSON.stringify(themeCfg.appearance));
localStorage.setItem('vexar.intruder.layout', 'side-by-side');
window.runtime = {
  EventsOnMultiple() { return () => {}; },
  EventsOn() { return () => {}; },
  EventsOff() {},
};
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
const intruderConfig = {type:'sniper',scheme:'https',host:'example.test',template:'GET /account?view=§profile§ HTTP/1.1\r\nHost: example.test\r\nAccept: text/html\r\n\r\n',marker:'§',payloads:[['profile','settings','help']],specs:[{list:['profile','settings','help']}],grepMatch:'',extractGrep:'',threads:4,delayMs:100};
const results = [
  {index:1,payloads:['profile'],statusCode:200,length:384,durationMs:37,matched:false},
  {index:2,payloads:['settings'],statusCode:200,length:402,durationMs:54,matched:false},
  {index:3,payloads:['help'],statusCode:404,length:88,durationMs:20,matched:false},
];
const sampleTime = Date.now();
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
  GetFindings: () => [
    {id:1,flowId:1,severity:'low',title:'Review account cache headers',detail:'The captured account response can be reviewed for cache policy.',host:'example.test',url:'https://example.test/account',status:'confirmed',kind:'issue',confidence:'firm',source:'manual'},
    {id:2,flowId:2,severity:'info',title:'Review response metadata',detail:'Confirm the headers match the expected application policy.',host:'example.test',url:'https://example.test/api/profile',status:'new',kind:'issue',confidence:'tentative',source:'manual'},
  ],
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
  GetResourcePools: () => [{id:'standard',name:'Standard',concurrency:10,requestsPerSec:0}],
  ValidateBambda: () => '',
  GetExtraListeners: () => [],
  GetOASTLocalStatus: () => ({running:false,httpAddr:'127.0.0.1:0',dnsAddr:'',count:0}),
  GetOASTResponder: () => ({statusCode:200,contentType:'text/plain',body:'ok',headers:{}}),
  GetActiveScanChecks: () => [
    {id:'sqli',title:'SQL injection',vulnClass:'Injection',severity:'high',maxLevel:3,contexts:['query','form'],locations:['query','form','json']},
    {id:'xss',title:'Cross-site scripting (reflected)',vulnClass:'XSS',severity:'high',maxLevel:2,contexts:['query','form'],locations:['query','form']},
  ],
  GetActiveScanPresets: () => [
    {id:'lightweight',name:'Lightweight',maxLevel:1},
    {id:'balanced',name:'Balanced',maxLevel:2},
    {id:'thorough',name:'Thorough',maxLevel:3},
  ],
  ListActiveScans: () => [{
    id:'1',name:'Scan #1 — example.test',target:'example.test',scanType:'audit_messages',
    status:'done',stage:'completed',preset:'balanced',done:4,total:4,findings:1,
    counters:{checksSelected:1,checksStarted:1,checksCompleted:1,auditItemsTotal:1,auditItemsProcessed:1,pointsDiscovered:2,pointsInScope:1,requestsDispatched:4,responsesReceived:4,avgResponseMs:32},
  }],
  GetActiveScanDetail: () => ({
    task:{id:'1',name:'Scan #1 — example.test',target:'example.test',scanType:'audit_messages',status:'done',stage:'completed',preset:'balanced',done:4,total:4,findings:1,
      counters:{checksSelected:1,checksStarted:1,checksCompleted:1,auditItemsTotal:1,auditItemsProcessed:1,pointsDiscovered:2,pointsInScope:1,requestsDispatched:4,responsesReceived:4,avgResponseMs:32}},
    config:{preset:'balanced',poolId:'standard',checks:['sqli']},
    auditItems:[{id:'item-1',taskId:'1',flowId:1,method:'GET',url:'https://example.test/account?id=1',host:'example.test',scheme:'https',rawRequest:flow(1).requestRaw,baseStatus:200,status:'completed',points:[{id:'pt-0',location:'query',name:'id',baseValue:'1',selected:true,mutable:true}]}],
    events:[{id:1,taskId:'1',timestamp:sampleTime,kind:'task_completed',level:'info',message:'Scan completed cleanly'}],
    auditLog:[{id:1,taskId:'1',timestamp:sampleTime,action:'finding_created',findingRuleId:'active-sqli',title:'SQL injection',severity:'high',confidence:'firm',txId:2}],
  }),
  ListScanTransactions: () => ({
    total:2,
    items:[
      {txId:1,taskId:'1',auditItemId:'item-1',timestamp:sampleTime-200,method:'GET',url:'https://example.test/account?id=1',host:'example.test',checkId:'sqli',checkTitle:'SQL injection',phase:'baseline',rawRequest:flow(1).requestRaw,rawResponse:flow(1).responseRaw,status:200,durationMs:24,state:'received'},
      {txId:2,taskId:'1',auditItemId:'item-1',timestamp:sampleTime,method:'GET',url:'https://example.test/account?id=1%27',host:'example.test',checkId:'sqli',checkTitle:'SQL injection',pointId:'pt-0',pointType:'query',pointName:'id',payload:"'",phase:'active',rawRequest:'GET /account?id=1%27 HTTP/1.1\r\nHost: example.test\r\n\r\n',rawResponse:'HTTP/1.1 500 Internal Server Error\r\n\r\nSQL syntax error',status:500,durationMs:38,state:'received'},
    ],
  }),
  GetScanTransaction: (_id, txId) => ({
    txId,taskId:'1',auditItemId:'item-1',timestamp:sampleTime,method:'GET',url:'https://example.test/account?id=1%27',host:'example.test',checkId:'sqli',checkTitle:'SQL injection',pointId:'pt-0',pointType:'query',pointName:'id',payload:"'",phase:'active',rawRequest:'GET /account?id=1%27 HTTP/1.1\r\nHost: example.test\r\n\r\n',rawResponse:'HTTP/1.1 500 Internal Server Error\r\n\r\nSQL syntax error',status:500,durationMs:38,state:'received',
  }),
};
window.go = {main:{App:new Proxy(methods,{get:(target,key)=>async (...args)=>
  Object.prototype.hasOwnProperty.call(target,key) ? target[key](...args) : []})}};

let opened = false, selected = false, signaled = false;
function tick() {
  if (document.querySelector('.start-session-option') && !opened) {
    opened = true; document.querySelector('.start-session-option').click();
  }
  const label = {history:'History',intercept:'Intercept',repeater:'Repeater',oast:'OAST',sitemap:'Target',scope:'Target',tamper:'Tamper Script',intruder:'Intruder',findings:'Scanner',scanner:'Scanner',settings:'Settings',appearance:'Settings',websocket:'WebSocket',decoder:'Decoder'}[shot];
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
  if (shot === 'findings') {
    const fBtn = [...document.querySelectorAll('.seg-control button')].find(x => x.textContent.trim() === 'Findings');
    if (fBtn && !fBtn.classList.contains('active')) fBtn.click();
  }
  if (shot === 'scanner') {
    const row = document.querySelector('.tbl tbody tr');
    if (row && !row.dataset.sampleSelected) { row.dataset.sampleSelected = '1'; row.click(); }
  }
  if (shot === 'oast') {
    const row = document.querySelector('.oast-view tbody tr');
    if (row && !row.dataset.sampleSelected) { row.dataset.sampleSelected = '1'; row.click(); }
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
    findings: () => document.querySelectorAll('.findings-view tbody tr').length >= 2,
    scanner: () => document.querySelector('.tbl tbody tr.sel') && document.querySelector('.msg'),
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--view", action="append", choices=SHOTS, help="Capture only the specified view. Repeat to select several.")
    args = parser.parse_args()
    views = args.view or list(SHOTS)
    if not (DIST / "index.html").exists():
        raise SystemExit("Build desktop/frontend first: npm run build")
    if not shutil.which("firefox"):
        raise SystemExit("Firefox is required to capture README screenshots")
    OUT.mkdir(parents=True, exist_ok=True)
    Handler.ready_events = {name: threading.Event() for name in views}
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for view in views:
            filename = SHOTS[view]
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
