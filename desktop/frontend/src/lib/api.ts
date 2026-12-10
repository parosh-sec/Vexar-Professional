// Typed wrappers over the Wails-injected backend bindings and event bus.
//
// Wails exposes bound Go methods at window.go.main.App.<Method> and an event
// API at window.runtime. We call those directly (rather than the generated
// bindings) so the frontend type-checks before the first `wails generate`.

export interface ProxyStatus {
  running: boolean;
  addr: string;
}

export interface TrustStatus {
  supported: boolean;
  trusted: boolean;
  platform: string;
}

export interface CAInfo {
  subject: string;
  commonName: string;
  organization: string;
  serial: string;
  fingerprint: string;
  notBefore: string;
  notAfter: string;
  keyType: string;
  signatureAlgorithm: string;
  path: string;
}

export interface Entry {
  id: number;
  method: string;
  scheme: string;
  host: string;
  path: string;
  statusCode: number;
  length: number;
  mime: string;
  durationMs: number;
  listener?: string;
  edited?: boolean;
  comment?: string;
  highlight?: string;
  error?: string;
  customCol?: string;
}

export interface HistoryQuery {
  text: string;
  methods: string[];
  searchBodies: boolean;
  hideStatus: number[];
  scopeHosts: string[];
  inScopeOnly?: boolean;
  minStatus: number;
  maxStatus: number;
  minLength: number;
  maxLength: number;
  maxLengthSet: boolean;
  minDuration: number;
  maxDuration: number;
  maxDurationSet: boolean;
  mime: string;
  extension: string;
  hasParameters: boolean;
  annotated: boolean;
  edited: boolean;
  listener: string;
  host?: string;
  path?: string;
  query?: string;
  bambda?: string;
  customColScript?: string;
  deduplicate?: boolean;
  sortBy?: string;
  sortDir?: "asc" | "desc";
  offset: number;
  limit: number;
}

export interface HistoryPage { entries: Entry[]; total: number; }

export interface FlowTimings {
  dnsMs: number;
  connectMs: number;
  tlsMs: number;
  ttfbMs: number;
  totalMs: number;
}

export type RedirectPolicy = "never" | "same-site" | "in-scope" | "always";

export interface RedirectHop {
  hop: number;
  method: string;
  url: string;
  proto?: string;
  statusCode: number;
  location?: string;
  durationMs: number;
  respHeaders?: Record<string, string[]>;
  respRaw?: string;
  blockedReason?: string;
}

export interface FlowView {
  id: number;
  scheme: string;
  method: string;
  host: string;
  path: string;
  url: string;
  statusCode: number;
  durationMs: number;
  timings?: FlowTimings;
  redirectChain?: RedirectHop[];
  listener?: string;
  edited?: boolean;
  error?: string;
  reqHeaders: Record<string, string>;
  respHeaders: Record<string, string>;
  requestRaw: string;
  responseRaw: string;
  reqRawBase64?: string;
  respRawBase64?: string;
  isBinaryReq?: boolean;
  isBinaryResp?: boolean;
  respLength: number;
  mime: string;
  respEncoding?: string;
  previewNote?: string;
  proto?: string;
  altSvcH3?: boolean;
}

export interface HeldView {
  id: number;
  direction: "request" | "response";
  host: string;
  method: string;
  url: string;
  raw: string;
}

export interface ArmedIntercept { host: string; path: string; count: number; }

export interface InterceptRule {
  id: string;
  name?: string;
  enabled: boolean;
  direction: "request" | "response" | "both";
  field: "host" | "path" | "method" | "url" | "ext" | "header" | "body" | "status" | "mime";
  operator: "contains" | "not_contains" | "equals" | "regex" | "static_assets";
  value: string;
  action: "intercept" | "pass";
}

export interface OrganizerItem {
  id: number;
  flowId?: number;
  method: string;
  url: string;
  statusCode: number;
  title: string;
  notes: string;
  tags?: string[];
  priority: "info" | "low" | "medium" | "high" | "critical";
  status: "todo" | "in-progress" | "done";
  createdAt: string;
}

export interface RepeaterTab {
  id: number;
  name: string;
  scheme: string;
  host: string;
  raw: string;
  rawBase64?: string;
  isBinary?: boolean;
  group: string;
  notes?: string;
  protocol?: string;
  followRedirects?: boolean;
  redirectPolicy?: RedirectPolicy;
  maxRedirects?: number;
  preserveCL?: boolean;
}

export interface RepeaterFollowResult {
  tab: RepeaterTab;
  response: FlowView;
}

export interface RepeaterWorkspaceTab extends RepeaterTab {
  response?: FlowView | null;
  prevResponse?: FlowView | null;
}

export interface RepeaterSendSummary {
  index: number;
  statusCode: number;
  length: number;
  durationMs: number;
  method: string;
  path: string;
  error?: string;
}
export interface RepeaterSendPage { summaries: RepeaterSendSummary[]; total: number; offset: number; }

export interface ClientCertConfig {
  hostPattern: string;
  certPem: string;
  keyPem: string;
}

export interface NetworkSettings {
  listenerAddr: string;
  insecureUpstream: boolean;
  upstreamProxy?: string;
  enableHttp2?: boolean;
  invisibleProxy?: boolean;
  sslPassThrough?: string[];
  clientCerts?: ClientCertConfig[];
}

export interface ExtraListenerView {
  addr: string;
  invisibleProxy?: boolean;
  enableHttp2?: boolean;
}

export interface ResourcePoolSpec {
  id: string;
  name: string;
  concurrency: number;
  requestsPerSec: number;
}

export interface StoredCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  secure?: boolean;
  httpOnly?: boolean;
  expires?: string;
}

export interface MacroStep {
  name: string;
  scheme: string;
  host: string;
  raw: string;
  extractType?: "regex" | "json" | "header" | "cookie" | "";
  extractExpr?: string;
  targetType?: "header" | "cookie" | "query" | "body" | "";
  targetKey?: string;
}

export interface SessionRule {
  id: string;
  name: string;
  enabled: boolean;
  tools?: string[];
  scopeHost?: string;
  trigger: "before_send" | "on_status";
  matchStatuses?: number[];
  matchRegex?: string;
  macro: { steps: MacroStep[] };
}

export interface CrawlConfig {
  seedUrl: string;
  maxDepth: number;
  maxPages: number;
  concurrency: number;
  rateLimitMs?: number;
  autoThrottle?: boolean;
  excludePatterns?: string[];
  skipStatic?: boolean;
  parseRobots?: boolean;
  passiveOnly?: boolean;
  useBrowser: boolean;
  autoBrowser?: boolean;
}

export interface CrawlProgress {
  visited: number;
  queued: number;
  found: number;
  rateLimited?: number;
  current: string;
  status: string;
  mode: string;
  error?: string;
}

export interface DiscoveryConfig {
  baseUrl: string;
  preset: string;
  wordlistPath?: string;
  customPaths?: string[];
  extensions?: string[];
  hideStatuses?: number[];
  followRedirects?: boolean;
  concurrency: number;
  rateLimitMs?: number;
  autoThrottle?: boolean;
  maxRequests?: number;
}

export interface DiscoveryProgress {
  running: boolean;
  done: number;
  total: number;
  found: number;
  rateLimited: number;
  status: string;
}

export interface TaskFlowSummary {
  id: number;
  time: number;
  method: string;
  url: string;
  path: string;
  kind: string;
  statusCode: number;
  length: number;
  durationMs: number;
  contentType: string;
  linksFound?: number;
  flowId?: number;
  error?: string;
}

export interface TaskFlowDetail extends TaskFlowSummary {
  requestRaw: string;
  responseRaw: string;
}

export interface WordlistSearchResult {
  items: WordlistFileInfo[];
  totalMatched: number;
  totalIndexed: number;
}

export interface WordlistFileInfo {
  name: string;
  relPath: string;
  path: string;
  category: string;
  sizeKb: number;
}

export interface DiscoveryHit {
  flowId?: number;
  path: string;
  url: string;
  statusCode: number;
  length: number;
  durationMs: number;
  contentType: string;
}

export interface BCheck {
  id: string;
  name: string;
  enabled: boolean;
  severity: Severity;
  detail: string;
  method?: string;
  pathSuffix?: string;
  addHeaders?: Record<string, string>;
  queryParam?: string;
  queryValue?: string;
  body?: string;
  matchStatus?: number;
  matchRegex?: string;
  matchTimeMs?: number;
}

export interface OASTResponderConfig {
  enabled: boolean;
  httpAddr: string;
  dnsAddr?: string;
  statusCode: number;
  headers?: Record<string, string>;
  body: string;
}

export interface OASTLocalStatus {
  running: boolean;
  httpAddr: string;
  dnsAddr?: string;
}

export type AttackType =
  | "sniper"
  | "battering_ram"
  | "pitchfork"
  | "cluster_bomb";

export type Processor =
  | "url"
  | "urldecode"
  | "base64"
  | "base64decode"
  | "hex"
  | "hexdecode"
  | "lower"
  | "upper"
  | "reverse"
  | "md5"
  | "sha1"
  | "sha256";

export interface NumberRange {
  from: number;
  to: number;
  step: number;
  pad: number;
}

export interface ProcessorStep {
  op: string;
  arg1?: string;
  arg2?: string;
}

export interface CustomIteratorSpec {
  separator: string;
  sets: string[][];
}

export interface UsernameGenSpec {
  first: string;
  last: string;
}

export interface BruteForceSpec {
  charset: string;
  minLen: number;
  maxLen: number;
}

export interface DateRangeSpec {
  from: string;
  to: string;
  format?: string;
  stepDays?: number;
}

export interface PayloadSpec {
  list: string[];
  numbers?: NumberRange | null;
  iterator?: CustomIteratorSpec;
  bruteForce?: BruteForceSpec;
  dates?: DateRangeSpec;
  frobberSource?: string;
  usernameGen?: UsernameGenSpec;
  nullCount?: number;
  charBlocks?: { char: string; start: number; end: number; step: number };
  processors?: Processor[];
  processorSteps?: ProcessorStep[];
}

export interface ExtractRule {
  name: string;
  type?: "regex" | "delim";
  regex?: string;
  startDelim?: string;
  endDelim?: string;
}

export interface RecursiveChain {
  enabled: boolean;
  extractIndex: number;
  targetPos: number;
  initialValue?: string;
}

export interface IntruderConfig {
  type: AttackType;
  scheme: string;
  host: string;
  template: string;
  marker: string;
  payloads: string[][];
  specs?: PayloadSpec[];
  grepMatch: string;
  extractGrep: string;
  extractGreps?: string[];
  extractRules?: ExtractRule[];
  chaining?: RecursiveChain;
  threads: number;
  delayMs: number;
  followRedirects?: boolean;
  redirectPolicy?: RedirectPolicy;
  maxRedirects?: number;
  retryOnRateLimit?: boolean;
  protocol?: string;
  includeBaseline?: boolean;
  maxRequests?: number;
  poolId?: string;
  encoder?: string;
  payloadFlags?: number[];
  insertionContext?: string;
}

export interface IntruderPreview {
  positions: number;
  requests: number;
  /** true when the combination space exceeded the server cap and was cut. */
  capped: boolean;
}

export interface IntruderRunMeta {
  id: number;
  seq: number;
  name: string;
  status: string;
  total: number;
  planned: number;
  startedAt: number;
  config: IntruderConfig;
}

export interface IntruderSearchFilter {
  query: string;
  regex?: boolean;
  scope?: "all" | "payload" | "request" | "response" | "extracted";
  matchOnly?: boolean;
  hasExtract?: boolean;
  statusExpr?: string;
}

export interface JwtToken {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  /** Decoded JSON exactly as it appeared in the token; use these for editing
   *  and re-signing so 64-bit numbers (sub, exp, nonces) stay exact in JS. */
  headerJson: string;
  payloadJson: string;
  alg: string;
  unsigned: boolean;
}

export interface JwtAttackVariant {
  name: string;
  alg: string;
  description: string;
  token: string;
}

export interface JwtCrackResult {
  found: boolean;
  secret?: string;
}

export interface ScopeRule {
  id: string;
  enabled: boolean;
  protocol?: string;
  host: string;
  port?: string;
  file?: string;
  regex?: boolean;
}

export interface ScopeTestResult {
  inScope: boolean;
  reason: string;
  ruleId?: string;
}

/** hosts are the targets (the only hosts VEXAR scans); enabled also limits
 * recording to them. */
export interface ScopeConfig {
  enabled: boolean;
  advanced?: boolean;
  hosts: string[];
  include?: ScopeRule[];
  exclude?: ScopeRule[];
}

export interface SiteScanPlan {
  host: string;
  safe: number;
  unsafe: number;
}

export interface SiteScanProgress {
  host: string;
  done: number;
  total: number;
  current: string;
  found: number;
  paused: boolean;
}

export interface SiteScanJob { id?: string; host: string; status: string; startedAt: number; finishedAt?: number; done: number; total: number; found: number; requests: number; errors: number; responses?: number; timeouts?: number; connectionErrors?: number; tlsErrors?: number; transportErrors?: number; skippedAttempts?: number; inconclusiveChecks?: number; skippedChecks?: number; circuitOpen?: boolean; current: string; }

export interface SiteAuditItem {
  flowId: number;
  method: string;
  url: string;
  statusCode: number;
  status: "queued" | "running" | "completed" | "partial" | "skipped" | "skipped-waf" | "error";
  requests: number;
  findings: number;
  reason?: string;
}

export interface LiveAuditConfig {
  name: string;
  toolsScope?: string[];
  urlScopeMode?: string;
  customHosts?: string[];
  dedup?: boolean;
  options: SiteScanOptions;
  poolId?: string;
}

export interface LiveAuditTask {
  id: string;
  name: string;
  status: string;
  capturing: boolean;
  createdAt: number;
  finishedAt?: number;
  toolsScope?: string[];
  urlScopeMode?: string;
  dedup?: boolean;
  poolId?: string;
  total: number;
  pending: number;
  inProgress: number;
  completed: number;
  requests: number;
  networkErrors: number;
  found: number;
  current?: string;
}

export interface LiveAuditItem {
  flowId: number;
  method: string;
  url: string;
  status: string;
  requests: number;
  findings: number;
  reason?: string;
  queuedAt: number;
  finishedAt?: number;
}

export interface CrawlAuditConfig {
  taskId?: string;
  seedUrl: string;
  maxDepth: number;
  maxPages: number;
  concurrency: number;
  rateLimitMs: number;
  useBrowser: boolean;
  autoBrowser?: boolean;
  parseRobots?: boolean;
  skipStatic?: boolean;
  excludePatterns?: string[];
  siteOpts: SiteScanOptions;
}

export interface CrawlAuditState {
  taskId: string;
  stage: "idle" | "crawling" | "paused" | "auditing" | "completed" | "stopped" | "error";
  seedUrl: string;
  host: string;
  message?: string;
}

export interface SingleScanOptions {
  aggressive: boolean;
  plus: boolean;
  skipQuery: boolean;
  skipBody: boolean;
  skipJson: boolean;
  maxParams: number;
  maxRequests: number;
  timeDelayMs: number;
  rateLimitMs: number;
  enabledChecks?: string[];
  poolId?: string;
}

export interface ScanProfile { name: string; options: SingleScanOptions; }

export interface ActiveScanJob {
  id?: string;
  flowId: number;
  url: string;
  aggressive: boolean;
  plus: boolean;
  status: "running" | "paused" | "stopping" | "completed" | "partial" | "stopped" | "error" | "limited";
  startedAt: number;
  finishedAt?: number;
  step: number;
  totalSteps: number;
  current: string;
  requests: number;
  found: number;
  responses?: number;
  timeouts?: number;
  connectionErrors?: number;
  tlsErrors?: number;
  transportErrors?: number;
  skippedAttempts?: number;
  completedChecks?: number;
  inconclusiveChecks?: number;
  skippedChecks?: number;
  circuitOpen?: boolean;
  baselineOutcome?: string;
  resumedChecks?: number;
  error?: string;
}

export interface ScanActivity {
  id: number;
  time: number;
  source: "request" | "site";
  jobId?: string;
  flowId?: number;
  message: string;
}

export interface ScanTrafficSummary {
  id: number;
  time: number;
  source: "request" | "site";
  jobId?: string;
  outcome?: string;
  flowId: number;
  check: string;
  method: string;
  url: string;
  statusCode: number;
  durationMs: number;
  requestBytes: number;
  responseBytes: number;
  error?: string;
}

export interface ScanTraffic extends ScanTrafficSummary {
  requestRaw: string;
  responseRaw: string;
  requestTruncated: boolean;
  responseTruncated: boolean;
}

export interface SiteScanDone {
  host: string;
  scanned: number;
  found: number;
  stopped: boolean;
  limited: boolean;
  errors: number;
  errorSample?: string;
  inconclusive?: number;
  timeouts?: number;
}

export interface SiteScanOptions {
  includeUnsafe: boolean;
  includeDelete: boolean;
  aggressive: boolean;
  /** run the ActiveScan++ checks, which also probe requests without parameters. */
  plus: boolean;
  skipQuery: boolean;
  skipBody: boolean;
  skipJson: boolean;
  rateLimitMs: number;
  enabledChecks?: string[];
  maxRequests: number;
  excludePaths?: string[];
  poolId?: string;
}

export interface PassiveAuditResult {
  flowsInspected: number;
  findingsBefore: number;
  findingsAfter: number;
  newFindings: number;
}

export type RulePhase = "request" | "response" | "ws_client" | "ws_server";
export type RulePart = "first_line" | "headers" | "body";

export interface Rule {
  id: number;
  name: string;
  enabled: boolean;
  phase: RulePhase;
  part: RulePart;
  match: string;
  replace: string;
  host?: string;
}
export interface RulePreview { output: string; steps: { name: string; enabled: boolean; changed: boolean }[]; }

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type FindingStatus = "new" | "confirmed" | "resolved" | "false-positive";

export interface Finding {
  id: number;
  ruleId?: string;
  confidence?: "observed" | "tentative" | "firm" | "certain";
  severity: Severity;
  title: string;
  detail: string;
  host: string;
  url: string;
  flowId: number;
  scanTrafficId?: number;
  evidenceIds?: number[];
  confidenceReason?: string;
  kind?: "observation" | "lead" | "issue";
  occurrences?: number;
  /** "ai" when an AI assistant reported it over MCP. */
  source?: string;
  /** triage state; absent means "new". */
  status?: FindingStatus;
}

export type MCPLevel = "read" | "readwrite";

export interface MCPActivity {
  flowId?: number;
  at: string;
  tool: string;
  action: string;
  result: string;
  error?: boolean;
}

export interface MCPStatus {
  enabled: boolean;
  running: boolean;
  level: MCPLevel;
  mask: boolean;
  fullRaw?: boolean;
  allowDelete: boolean;
  allowAllScope?: boolean;
  allowScopeMutation?: boolean;
  unlimitedBudget?: boolean;
  url: string;
  error?: string;
  sent: number;
  budget: number;
  maxBodyBytes?: number;
  claudeCode: string;
  codexCLI?: string;
  stdioCommand?: string;
  claudeDesktop: string;
  claudeDesktopPath: string;
  opencodeRemote?: string;
  opencodeLocal?: string;
  opencodeExport?: string;
  opencodeExportWin?: string;
}

export interface PerformanceSettings {
  preset: "low-end" | "balanced" | "heavy" | "custom";
  maxHistoryFlows: number;
  hotHistoryFlows: number;
  maxCaptureMb: number;
  diskSpool: boolean;
  scanRetention: number;
  scanActivityLimit: number;
  intruderFlowLimit: number;
  wsFrameLimit: number;
}

export interface HistoryStats {
  total: number;
  maxFlows: number;
  hotFlows: number;
  compressed: number;
  spooled: number;
  spoolBytes: number;
}

export interface IntruderSignal {
  kind: string;
  severity: string;
  confidence: string;
  detail?: string;
}

export interface IntruderResult {
  index: number;
  payloads: string[];
  statusCode: number;
  length: number;
  durationMs: number;
  matched: boolean;
  extracted?: string;
  extractedValues?: string[];
  extractedMap?: Record<string, string>;
  lengthDelta?: number;
  statusChanged?: boolean;
  isBaseline?: boolean;
  error?: string;
  signals?: IntruderSignal[];
  confidence?: string;
  confirmed?: boolean;
}

export interface IntruderSession { config: IntruderConfig; status: string; total: number; }
export interface IntruderResultsPage { results: IntruderResult[]; total: number; }

export interface WSFrameView {
  id: number;
  direction: "client->server" | "server->client";
  opcode: string;
  final: boolean;
  masked: boolean;
  length: number;
  text: string;
  isText: boolean;
  dataBase64?: string;
  truncated?: boolean;
  compressed?: boolean;
  note?: string;
  highlight?: string;
  at: string;
}

export interface WSSession {
  id: number;
  host: string;
  url: string;
  open: boolean;
  openedAt: string;
  closedAt?: string;
  frames: WSFrameView[] | null;
  handshakeRequest?: string;
  handshakeResponse?: string;
}

export interface HeldWSView {
  id: number;
  sessionId: number;
  direction: "client->server" | "server->client";
  host: string;
  url: string;
  opcode: string;
  text: string;
  dataBase64: string;
}

export interface DiffLine {
  op: "equal" | "insert" | "delete";
  text: string;
  aLine: number;
  bLine: number;
}

export interface DiffResult {
  lines: DiffLine[];
  stats: { added: number; removed: number };
}

export interface SiteMapNode {
  name: string;
  scheme: string;
  host: string;
  path: string;
  url?: string;
  method?: string;
  statusCode?: number;
  flowId?: number;
  count: number;
  children?: SiteMapNode[] | null;
}

// The shape Wails injects on window. Only the members we use are declared.
export interface IntruderPayloadMeta {
  id: string;
  label: string;
  category: string;
  subcategory: string;
  vulnClass: string;
  description: string;
  contexts: string[];
  safety: string;
  flags: number;
  placeholders?: string[];
  defaultEnabled: boolean;
  count: number;
}

interface WailsBackend {
  GetIntruderPayloadCatalog(): Promise<IntruderPayloadMeta[]>;
  GetIntruderPayloadList(id: string): Promise<string[]>;
  ConnectWebSocket(url: string, headers: Record<string, string>): Promise<number>;
  DisconnectWebSocket(id: number): Promise<void>;
  GetStatus(): Promise<ProxyStatus>;
  StartProxy(addr: string): Promise<ProxyStatus>;
  StopProxy(): Promise<void>;
  GetNetworkSettings(): Promise<NetworkSettings>;
  SetNetworkSettings(settings: NetworkSettings): Promise<NetworkSettings>;
  GetPerformanceSettings(): Promise<PerformanceSettings>;
  ApplyPerformancePreset(preset: string): Promise<PerformanceSettings>;
  SetPerformanceSettings(settings: PerformanceSettings): Promise<PerformanceSettings>;
  GetHistoryStats(): Promise<HistoryStats>;
  GetRootCAPEM(): Promise<string>;
  GetCAInfo(): Promise<CAInfo>;
  RegenerateCA(): Promise<CAInfo>;
  ExportRootCA(): Promise<string>;
  GetTrustStatus(): Promise<TrustStatus>;
  InstallCA(): Promise<TrustStatus>;
  RemoveCA(): Promise<TrustStatus>;
  ResponseSnapshot(document: string, open: boolean): Promise<string>;
  CapturedPreviewAssets(base: string, refs: string[]): Promise<Record<string,string>>;
  OpenBrowser(): Promise<string>;
  ExportExtension(): Promise<string>;
  GetScope(): Promise<ScopeConfig>;
  SetScope(cfg: ScopeConfig): Promise<void>;
  AddTarget(host: string): Promise<ScopeConfig>;
  AddScopeRule(exclude: boolean, raw: string): Promise<ScopeConfig>;
  RemoveTarget(hostOrPattern: string): Promise<ScopeConfig>;
  TestScopeURL(raw: string): Promise<ScopeTestResult>;
  GetSiteMapInScope(): Promise<SiteMapNode[]>;
  PlanSiteScan(host: string, opts: SiteScanOptions): Promise<SiteScanPlan>;
  ScanSite(host: string, opts: SiteScanOptions): Promise<void>;
  RunPassiveAudit(seedOrHost: string): Promise<PassiveAuditResult>;
  StopSiteScan(): Promise<void>;
  PauseSiteScan(paused: boolean): Promise<void>;
  SiteScanStatus(): Promise<SiteScanProgress | null>;
  GetSiteScanJob(): Promise<SiteScanJob | null>;
  GetSiteScanItems(): Promise<SiteAuditItem[]>;
  SkipSiteScanItem(flowId: number): Promise<boolean>;
  PrioritizeSiteScanItem(flowId: number): Promise<boolean>;
  StartCrawlAudit(cfg: CrawlAuditConfig): Promise<void>;
  ProceedCrawlToAudit(): Promise<boolean>;
  StopCrawlAudit(): Promise<void>;
  PauseCrawlAudit(paused: boolean): Promise<CrawlAuditState>;
  GetCrawlAuditState(): Promise<CrawlAuditState>;
  ListHistory(
    text: string,
    methods: string[],
    searchBodies: boolean,
    hideStatus: number[]
  ): Promise<Entry[]>;
  ListHistoryPage(query: HistoryQuery): Promise<HistoryPage>;
  ValidateHistoryQuery(query: string): Promise<string>;
  ListHistorySnapshot(query: HistoryQuery): Promise<Entry[]>;
  HistoryEntriesByID(ids: number[]): Promise<Entry[]>;
  ClearHistory(): Promise<void>;
  AnnotateFlow(id: number, comment: string, highlight: string): Promise<void>;
  GetFlow(id: number): Promise<FlowView>;
  GetRules(): Promise<Rule[]>;
  SetRules(rules: Rule[]): Promise<void>;
  PreviewRules(phase: RulePhase, host: string, raw: string, rules: Rule[]): Promise<RulePreview>;
  GetFindings(): Promise<Finding[]>;
  SetFindingStatus(id: number, status: FindingStatus): Promise<void>;
  ClearFindings(): Promise<void>;
  ActiveScan(flowId: number, aggressive: boolean, plus: boolean): Promise<void>;
  ActiveScanWithOptions(flowId: number, opts: SingleScanOptions): Promise<void>;
  GetActiveScanJobs(): Promise<ActiveScanJob[]>;
  GetScanActivity(): Promise<ScanActivity[]>;
  GetScanTraffic(): Promise<ScanTrafficSummary[]>;
  GetScanTrafficEntry(id: number): Promise<ScanTraffic>;
  StopActiveScan(flowId: number): Promise<void>;
  PauseActiveScan(flowId: number, paused: boolean): Promise<void>;
  StopActiveScanJob(jobId: string): Promise<void>;
  PauseActiveScanJob(jobId: string, paused: boolean): Promise<void>;
  GetScanDefaults(): Promise<SingleScanOptions>;
  SetScanDefaults(options: SingleScanOptions): Promise<SingleScanOptions>;
  GetScanProfiles(): Promise<ScanProfile[]>;
  SaveScanProfile(profile: ScanProfile): Promise<ScanProfile[]>;
  DeleteScanProfile(name: string): Promise<ScanProfile[]>;
  GetScanRetention(): Promise<number>;
  CreateLiveAuditTask(cfg: LiveAuditConfig): Promise<LiveAuditTask>;
  GetLiveAuditTasks(): Promise<LiveAuditTask[]>;
  PauseLiveAuditTask(id: string, paused: boolean): Promise<void>;
  StopLiveAuditTask(id: string): Promise<void>;
  DeleteLiveAuditTask(id: string): Promise<void>;
  GetLiveAuditItems(id: string): Promise<LiveAuditItem[]>;
  SetScanRetention(value: number): Promise<number>;
  ExportHAR(): Promise<void>;
  SaveProject(): Promise<void>;
  SaveProjectWithWorkspace(workspace: RepeaterTab[]): Promise<void>;
  LoadProject(): Promise<boolean>;
  MigrateLegacyProjectToSQLite(legacyPath: string): Promise<string>;
  GetWSSessions(): Promise<WSSession[]>;
  SendWSFrame(sessionId: number, opcode: string, dataBase64: string): Promise<void>;
  SendWSBurst(sessionId: number, opcode: string, dataBase64: string, count: number): Promise<number>;
  AnnotateWSFrame(sessionId: number, frameId: number, note: string, highlight: string): Promise<boolean>;
  SendWSBatch(sessionId: number, opcode: string, payloads: string[], delayMs: number): Promise<number>;
  SendWSBatchFuzz(sessionId: number, opcode: string, template: string, payloads: string[], delayMs: number): Promise<number>;
  SetWSIntercept(enabled: boolean): Promise<void>;
  GetWSIntercept(): Promise<boolean>;
  GetPendingWSFrames(): Promise<HeldWSView[]>;
  ForwardHeldWSFrame(id: number, opcode: string, dataBase64: string): Promise<void>;
  DropHeldWSFrame(id: number): Promise<void>;
  ClearWSSessions(): Promise<void>;
  ImportHAR(): Promise<void>;
  GetSiteMap(): Promise<SiteMapNode[]>;
  GetSiteMapEntries(scheme: string, host: string, path: string, descendants: boolean, offset: number, limit: number): Promise<HistoryPage>;
  DiffText(before: string, after: string): Promise<DiffResult>;
  DiffTextMode(before: string, after: string, mode: string): Promise<DiffResult>;
  SetIntercept(enabled: boolean): Promise<void>;
  SetInterceptResponses(enabled: boolean): Promise<void>;
  GetInterceptResponses(): Promise<boolean>;
  GetPendingHeld(): Promise<HeldView[]>;
  ArmInterceptForFlow(id: number): Promise<void>;
  GetArmedIntercepts(): Promise<ArmedIntercept[]>;
  CancelArmedIntercept(host: string, path: string): Promise<void>;
  ForwardHeld(id: number, raw: string): Promise<void>;
  ForwardHeldWithResponseIntercept(id: number, raw: string): Promise<void>;
  DropHeld(id: number): Promise<void>;
  ForwardAll(): Promise<void>;
  GetInterceptRules(): Promise<InterceptRule[]>;
  SetInterceptRules(rules: InterceptRule[]): Promise<void>;
  OrganizerList(): Promise<OrganizerItem[]>;
  OrganizerAdd(item: OrganizerItem): Promise<OrganizerItem>;
  OrganizerAddFlow(flowId: number, title: string, priority: string): Promise<OrganizerItem>;
  OrganizerUpdate(item: OrganizerItem): Promise<OrganizerItem>;
  OrganizerDelete(id: number): Promise<boolean>;
  OrganizerClear(): Promise<void>;
  RepeaterFromFlow(id: number): Promise<RepeaterTab>;
  RepeaterNewTab(scheme: string, host: string, raw: string): Promise<RepeaterTab>;
  RepeaterUpdate(id: number, scheme: string, host: string, raw: string): Promise<boolean>;
  RepeaterUpdateBase64(id: number, scheme: string, host: string, rawBase64: string): Promise<boolean>;
  RepeaterUpdateMeta(
    id: number,
    name: string,
    group: string,
    notes: string,
    protocol: string,
    followRedirects: boolean,
    preserveCL: boolean
  ): Promise<boolean>;
  RepeaterUpdateConfig(
    id: number,
    name: string,
    group: string,
    notes: string,
    protocol: string,
    redirectPolicy: RedirectPolicy,
    maxRedirects: number,
    preserveCL: boolean
  ): Promise<boolean>;
  RepeaterSend(id: number): Promise<FlowView>;
  RepeaterSendWithOptions(
    id: number,
    protocol: string,
    followRedirects: boolean,
    preserveCL: boolean
  ): Promise<FlowView>;
  RepeaterSendConfigured(
    id: number,
    protocol: string,
    redirectPolicy: RedirectPolicy,
    maxRedirects: number,
    preserveCL: boolean
  ): Promise<FlowView>;
  RepeaterFollowRedirect(id: number): Promise<RepeaterFollowResult>;
  RepeaterSendGroup(ids: number[], inParallel: boolean): Promise<FlowView[]>;
  RepeaterSendGroupMode(ids: number[], mode: "parallel" | "sequence" | "single_packet" | "last_byte_h1"): Promise<FlowView[]>;
  RepeaterAbort(id: number): Promise<void>;
  RepeaterAbortAll(): Promise<void>;
  RepeaterClose(id: number): Promise<void>;
  GetRepeaterWorkspace(): Promise<RepeaterWorkspaceTab[]>;
  GetRepeaterSendSummaries(id: number): Promise<RepeaterSendSummary[]>;
  GetRepeaterSendPage(id: number, offset: number, limit: number): Promise<RepeaterSendPage>;
  GetRepeaterSend(id: number, index: number): Promise<FlowView>;
  PreviewIntruder(cfg: IntruderConfig): Promise<IntruderPreview>;
  StartIntruder(cfg: IntruderConfig): Promise<void>;
  StartIntruderAttack(cfg: IntruderConfig): Promise<IntruderRunMeta>;
  ListIntruderRuns(): Promise<IntruderRunMeta[]>;
  PauseIntruder(paused: boolean): Promise<void>;
  PauseIntruderRun(runId: number, paused: boolean): Promise<void>;
  StopIntruder(): Promise<void>;
  StopIntruderRun(runId: number): Promise<void>;
  CloseIntruderRun(runId: number): Promise<void>;
  GetIntruderFlow(index: number): Promise<FlowView>;
  GetIntruderRunFlow(runId: number, index: number): Promise<FlowView>;
  FilterIntruderRun(runId: number, filter: IntruderSearchFilter): Promise<number[]>;
  GetIntruderSession(): Promise<IntruderSession>;
  GetIntruderResultsPage(offset: number, limit: number): Promise<IntruderResultsPage>;
  GetIntruderRunResultsPage(runId: number, offset: number, limit: number): Promise<IntruderResultsPage>;
  LoadIntruderWordlistFile(): Promise<string[]>;
  GetIntruderWordlistPresets(): Promise<Record<string, string[]>>;
  DecodeJWT(token: string): Promise<JwtToken>;
  SignJWT(
    header: string,
    payload: string,
    alg: string,
    secret: string
  ): Promise<string>;
  VerifyJWT(token: string, secret: string): Promise<boolean>;
  JWTAttackVariants(token: string, publicPEM: string): Promise<JwtAttackVariant[]>;
  JWTCrackHMAC(token: string, candidates: string[]): Promise<JwtCrackResult>;
  GetMCPStatus(): Promise<MCPStatus>;
  SetMCPSettings(
    enabled: boolean,
    level: MCPLevel,
    mask: boolean,
    allowDelete: boolean
  ): Promise<MCPStatus>;
  SetMCPAutomationSettings(
    fullRaw: boolean,
    budget: number,
    unlimitedBudget: boolean,
    maxBodyBytes: number,
    allowAllScope: boolean
  ): Promise<MCPStatus>;
  SetMCPScopeMutation(allow: boolean): Promise<MCPStatus>;
  RegenerateMCPToken(): Promise<MCPStatus>;
  GetMCPActivity(): Promise<MCPActivity[]>;
  AddToClaudeDesktop(): Promise<string>;
  OASTGetInteractions(): Promise<OASTInteraction[]>;
  OASTGeneratePayload(ruleId: string): Promise<OASTPayloadView>;
  OASTGetPayloads(): Promise<OASTPayloadRecord[]>;
  OASTClear(): Promise<void>;
  OASTGetStatus(): Promise<OASTStatusView>;
  OASTPoll(): Promise<number>;
  OASTConfigure(serverURL: string, token: string, autoPoll: boolean): Promise<void>;
  TamperSetScript(code: string): Promise<void>;
  TamperGetScript(): Promise<TamperState>;
  TamperSetEnabled(enabled: boolean): Promise<void>;
  TamperGetLogs(): Promise<TamperLogEntry[]>;
  TamperClearLogs(): Promise<void>;
  TamperTestRun(): Promise<TamperLogEntry[]>;
  TamperGetLibrary(): Promise<TamperScriptItem[]>;
  TamperSetLibrary(items: TamperScriptItem[]): Promise<void>;
  ExtractTargetDiscovery(): Promise<DiscoveryItem[]>;
  ImportOpenAPIToRepeater(specJSON: string): Promise<RepeaterTab[]>;
  PreviewAPISchema(schema: string, isGraphQL: boolean, endpointURL: string): Promise<APISchemaSeed[]>;
  SeedSiteMapFromSchema(schema: string, isGraphQL: boolean, endpointURL: string): Promise<number>;
  SiteScanFromSchema(schemaJSON: string, isGraphQL: boolean, endpointURL: string, opts: SiteScanOptions): Promise<number>;
  SequencerStatus(): Promise<SequencerStatusView>;
  SequencerStartLive(rawReq: string, protocol: string, cfg: SequencerExtractConfig, count: number, concurrency: number): Promise<void>;
  SequencerStop(): Promise<void>;
  SequencerClear(): Promise<SequencerStatusView>;
  SequencerImportSamples(samplesText: string, appendExisting: boolean): Promise<SequencerStatusView>;
  SequencerExtractFromHistory(flowIDs: number[], cfg: SequencerExtractConfig, appendExisting: boolean): Promise<SequencerStatusView>;
  SequencerAnalyze(): Promise<SequencerStatusView>;
  SequencerExport(format: "json" | "csv"): Promise<string>;
  RunAuthCompare(roles: AuthRoleSpec[], flowIDs: number[]): Promise<AuthCompareRow[]>;
  RunIDORProbe(flowIDs: number[]): Promise<number>;
  GetCustomScanRules(): Promise<CustomScanRule[]>;
  SetCustomScanRules(rules: CustomScanRule[]): Promise<void>;
  ExportScanReport(format: "html" | "markdown" | "sarif"): Promise<string>;
  GetSessionRules(): Promise<SessionRule[]>;
  SetSessionRules(rules: SessionRule[]): Promise<void>;
  RunSessionMacro(macro: { steps: MacroStep[] }, targetRaw: string): Promise<{ variables: Record<string, string>; updatedRaw: string }>;
  GetCookieJarEnabled(): Promise<boolean>;
  SetCookieJarEnabled(enabled: boolean): Promise<void>;
  GetCookieJar(): Promise<StoredCookie[]>;
  SetCookieJar(cookies: StoredCookie[]): Promise<void>;
  ClearCookieJar(): Promise<void>;
  StartCrawl(cfg: CrawlConfig): Promise<void>;
  StartCrawlTask(taskId: string, cfg: CrawlConfig): Promise<void>;
  PauseCrawlTask(taskId: string, paused: boolean): Promise<CrawlProgress>;
  StopCrawl(): Promise<void>;
  StopCrawlTask(taskId: string): Promise<void>;
  GetCrawlProgress(): Promise<CrawlProgress>;
  GetCrawlTaskProgress(taskId: string): Promise<CrawlProgress>;
  GetCrawlEntries(): Promise<TaskFlowSummary[]>;
  GetCrawlTaskEntries(taskId: string): Promise<TaskFlowSummary[]>;
  GetCrawlEntry(id: number): Promise<TaskFlowDetail>;
  GetCrawlTaskEntry(taskId: string, id: number): Promise<TaskFlowDetail>;
  ClearCrawlLog(): Promise<void>;
  ClearCrawlTaskLog(taskId: string): Promise<void>;
  RunContentDiscovery(cfg: DiscoveryConfig): Promise<DiscoveryHit[]>;
  RunContentDiscoveryTask(taskId: string, cfg: DiscoveryConfig): Promise<DiscoveryHit[]>;
  PauseContentDiscoveryTask(taskId: string, paused: boolean): Promise<DiscoveryProgress>;
  StopContentDiscovery(): Promise<void>;
  StopContentDiscoveryTask(taskId: string): Promise<void>;
  GetDiscoveryProgress(): Promise<DiscoveryProgress>;
  GetDiscoveryTaskProgress(taskId: string): Promise<DiscoveryProgress>;
  GetDiscoveryEntries(): Promise<TaskFlowSummary[]>;
  GetDiscoveryTaskEntries(taskId: string): Promise<TaskFlowSummary[]>;
  GetDiscoveryEntry(id: number): Promise<TaskFlowDetail>;
  GetDiscoveryTaskEntry(taskId: string, id: number): Promise<TaskFlowDetail>;
  ClearDiscoveryLog(): Promise<void>;
  ClearDiscoveryTaskLog(taskId: string): Promise<void>;
  GetDiscoveryPresets(): Promise<Record<string, string[]>>;
  DetectWordlistsFolders(): Promise<string[]>;
  ChooseWordlistsFolder(): Promise<string>;
  ScanWordlistsFolder(root: string, query: string): Promise<WordlistFileInfo[]>;
  SearchWordlists(root: string, category: string, query: string, refresh: boolean): Promise<WordlistSearchResult>;
  LoadWordlistFileLines(path: string, maxLines: number): Promise<string[]>;
  PreviewWordlistFile(path: string): Promise<string[]>;
  LoadDiscoveryWordlistFile(): Promise<string[]>;
  GetBChecks(): Promise<BCheck[]>;
  SetBChecks(rules: BCheck[]): Promise<void>;
  ParseBCheckYAML(yamlSource: string): Promise<BCheck[]>;
  ImportGraphQLToRepeater(schemaJSON: string, endpointURL: string): Promise<RepeaterTab[]>;
  GetResourcePools(): Promise<ResourcePoolSpec[]>;
  SetResourcePools(specs: ResourcePoolSpec[]): Promise<void>;
  ValidateBambda(filterExpr: string, colExpr: string): Promise<string>;
  GetBambdaRules(): Promise<BambdaRule[]>;
  SetBambdaRules(rules: BambdaRule[]): Promise<void>;
  GetExtraListeners(): Promise<ExtraListenerView[]>;
  StartExtraListener(addr: string, invisible: boolean, enableHTTP2: boolean): Promise<void>;
  StopExtraListener(addr: string): Promise<void>;
  StartOASTLocal(cfg: OASTResponderConfig): Promise<OASTLocalStatus>;
  StopOASTLocal(): Promise<void>;
  GetOASTLocalStatus(): Promise<OASTLocalStatus>;
  SetOASTResponder(cfg: OASTResponderConfig): Promise<void>;
  GetOASTResponder(): Promise<OASTResponderConfig>;
  ParseJWKSToPEM(input: string): Promise<string[]>;
}

interface WailsRuntime {
  EventsOn(event: string, cb: (...data: any[]) => void): () => void;
  EventsOff(event: string): void;
  ClipboardGetText?(): Promise<string>;
  ClipboardSetText?(text: string): Promise<boolean>;
}

declare global {
  interface Window {
    go?: { main?: { App?: WailsBackend } };
    runtime?: WailsRuntime;
  }
}

function backend(): WailsBackend {
  const b = window.go?.main?.App;
  if (!b) {
    throw new Error(
      "Wails backend not available. Run this UI through `wails dev` or a `wails build` binary."
    );
  }
  return b;
}

// Wails serializes a nil Go slice as null. Keep list consumers on an array contract.
export function asList<T>(value: T[] | null | undefined): T[] {
  return Array.isArray(value) ? value : [];
}

function asHistoryPage(value: HistoryPage | null | undefined): HistoryPage {
  return { entries: asList(value?.entries), total: value?.total ?? 0 };
}

type ApiKeyOf<K extends keyof WailsBackend> = K extends "GetRootCAPEM"
  ? "getRootCA"
  : K extends `JWT${infer R}`
    ? `jwt${R}`
    : K extends `OAST${infer R}`
      ? `oast${R}`
      : Uncapitalize<K & string>;

type ApiMethodMap = {
  [K in keyof WailsBackend as ApiKeyOf<K>]: WailsBackend[K];
};

export type VexarApi = Omit<
  ApiMethodMap,
  "organizerAddFlow" | "oastGeneratePayload" | "searchWordlists" | "loadWordlistFileLines"
> & {
  organizerAddFlow: (flowId: number, title: string, priority?: string) => Promise<OrganizerItem>;
  oastGeneratePayload: (ruleId?: string) => Promise<OASTPayloadView>;
  searchWordlists: (
    root: string,
    category: string,
    query: string,
    refresh?: boolean
  ) => Promise<WordlistSearchResult>;
  loadWordlistFileLines: (path: string, maxLines?: number) => Promise<string[]>;
};

const LIST_METHODS = new Set([
  "getSiteScanItems",
  "listHistory",
  "listHistorySnapshot",
  "historyEntriesByID",
  "getRules",
  "getFindings",
  "getActiveScanJobs",
  "getScanActivity",
  "getScanTraffic",
  "getScanProfiles",
  "getWSSessions",
  "getPendingWSFrames",
  "getSiteMap",
  "getSiteMapInScope",
  "getPendingHeld",
  "getArmedIntercepts",
  "getInterceptRules",
  "organizerList",
  "getRepeaterWorkspace",
  "getRepeaterSendSummaries",
  "listIntruderRuns",
  "filterIntruderRun",
  "loadIntruderWordlistFile",
  "jwtAttackVariants",
  "getMCPActivity",
  "oastGetInteractions",
  "oastGetPayloads",
  "tamperGetLogs",
  "tamperTestRun",
  "tamperGetLibrary",
  "extractTargetDiscovery",
  "importOpenAPIToRepeater",
  "previewAPISchema",
  "runAuthCompare",
  "getCustomScanRules",
  "getSessionRules",
  "getCookieJar",
  "getCrawlEntries",
  "getCrawlTaskEntries",
  "runContentDiscovery",
  "runContentDiscoveryTask",
  "getDiscoveryEntries",
  "getDiscoveryTaskEntries",
  "detectWordlistsFolders",
  "scanWordlistsFolder",
  "loadWordlistFileLines",
  "previewWordlistFile",
  "loadDiscoveryWordlistFile",
  "getBChecks",
  "parseBCheckYAML",
  "importGraphQLToRepeater",
  "getResourcePools",
  "getBambdaRules",
  "getExtraListeners",
  "parseJWKSToPEM",
  "getIntruderPayloadCatalog",
  "getIntruderPayloadList",
]);

const PAGE_METHODS = new Set(["listHistoryPage", "getSiteMapEntries"]);

const CUSTOM_API: Partial<VexarApi> = {
  organizerAddFlow: (flowId: number, title: string, priority = "medium") =>
    backend().OrganizerAddFlow(flowId, title, priority),
  oastGeneratePayload: (ruleId = "manual") => backend().OASTGeneratePayload(ruleId),
  searchWordlists: async (
    root: string,
    category: string,
    query: string,
    refresh = false
  ): Promise<WordlistSearchResult> => {
    const res = await backend().SearchWordlists(root, category, query, refresh);
    return {
      items: asList(res?.items),
      totalMatched: res?.totalMatched ?? 0,
      totalIndexed: res?.totalIndexed ?? 0,
    };
  },
  loadWordlistFileLines: (path: string, maxLines = 50000) =>
    backend().LoadWordlistFileLines(path, maxLines).then(asList),
};

function toBackendMethod(prop: string): keyof WailsBackend {
  if (prop === "getRootCA") return "GetRootCAPEM";
  if (prop.startsWith("oast")) return ("OAST" + prop.slice(4)) as keyof WailsBackend;
  if (prop.startsWith("jwt")) return ("JWT" + prop.slice(3)) as keyof WailsBackend;
  return (prop[0].toUpperCase() + prop.slice(1)) as keyof WailsBackend;
}

export const api: VexarApi = new Proxy({} as VexarApi, {
  get(_target, prop) {
    if (typeof prop !== "string" || prop === "then") return undefined;
    const custom = (CUSTOM_API as Record<string, unknown>)[prop];
    if (custom) return custom;
    const methodName = toBackendMethod(prop);
    return (...args: unknown[]) => {
      const fn = (backend() as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>)[methodName as string];
      const promise = fn(...args);
      if (LIST_METHODS.has(prop)) return promise.then(asList as (v: unknown) => unknown);
      if (PAGE_METHODS.has(prop)) return promise.then(asHistoryPage as (v: unknown) => unknown);
      return promise;
    };
  },
});

/** on subscribes to a Wails runtime event and returns an unsubscribe fn. */
export function on(event: string, cb: (...data: any[]) => void): () => void {
  if (!window.runtime) return () => {};
  return window.runtime.EventsOn(event, cb);
}

/** isNotTarget reports whether an error says a host must be added as a target. */
export function isNotTarget(e: unknown): boolean {
  return String((e as any)?.message ?? e).includes("not one of your targets");
}

/** copyText copies to the clipboard, falling back to a hidden textarea when
 *  the async clipboard API is unavailable (e.g. insecure context). It
 *  returns false instead of throwing when everything fails. */
export async function copyText(text: string): Promise<boolean> {
  try {
    if (await window.runtime?.ClipboardSetText?.(text)) return true;
  } catch {
    // Continue with the browser clipboard when the desktop bridge is unavailable.
  }
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}
export function hostOf(authority: string): string {
  const m = authority.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (m) return m[1];
  const i = authority.lastIndexOf(":");
  return i > 0 && authority.indexOf(":") === i ? authority.slice(0, i) : authority;
}

/** matchesTarget mirrors VEXAR's target rules: exact host, parent domain
 * ("example.com" covers "api.example.com"), or "*.example.com" for subdomains. */
export function matchesTarget(host: string, targets: string[]): boolean {
  const h = host.toLowerCase();
  return targets.some((t) =>
    t.startsWith("*.") ? h.endsWith(t.slice(1)) : h === t || h.endsWith("." + t)
  );
}

export function downloadFile(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function exportFlowsToCSV(entries: Entry[]): string {
  const headers = ["#", "Method", "Host", "Path", "Status", "Length", "Duration(ms)", "MIME", "Comment", "Highlight"];
  const escapeCsv = (val: any) => {
    const s = String(val ?? "");
    if (s.includes(",") || s.includes('"') || s.includes("\n") || s.includes("\r")) {
      return `"${s.replace(/"/g, '""')}"`;
    }
    return s;
  };
  const rows = entries.map((e) => [
    e.id,
    e.method,
    e.host,
    e.path,
    e.statusCode || (e.error ? "ERR" : "—"),
    e.length,
    e.durationMs,
    e.mime,
    e.comment || "",
    e.highlight || "",
  ].map(escapeCsv).join(","));
  return [headers.join(","), ...rows].join("\r\n");
}

export function exportFlowsToRawHTTP(flows: FlowView[]): string {
  return flows
    .map((f) => {
      const banner = `================================================================================\n#${f.id} ${f.method} ${f.url} [Status: ${f.statusCode || (f.error ? "ERR" : "—")} | ${f.durationMs}ms | ${f.respLength}B]\n================================================================================`;
      return `${banner}\n\n--- REQUEST ---\n${f.requestRaw}\n\n--- RESPONSE ---\n${f.responseRaw || (f.error ? `Error: ${f.error}` : "(No response received)")}\n`;
    })
    .join("\n\n");
}

export function exportFlowsToJSON(flows: FlowView[]): string {
  return JSON.stringify(flows, null, 2);
}

export function exportFlowsToHAR(flows: FlowView[]): string {
  const entries = flows.map((f) => {
    const reqSep = f.requestRaw.indexOf("\r\n\r\n");
    const reqBody = reqSep >= 0 ? f.requestRaw.slice(reqSep + 4) : "";
    const respSep = f.responseRaw.indexOf("\r\n\r\n");
    const respBody = respSep >= 0 ? f.responseRaw.slice(respSep + 4) : "";

    return {
      startedDateTime: new Date().toISOString(),
      time: f.durationMs,
      request: {
        method: f.method,
        url: f.url,
        httpVersion: "HTTP/1.1",
        headers: Object.entries(f.reqHeaders || {}).map(([name, value]) => ({ name, value })),
        queryString: [],
        cookies: [],
        headersSize: reqSep >= 0 ? reqSep : f.requestRaw.length,
        bodySize: reqBody.length,
        postData: reqBody ? { mimeType: f.reqHeaders["Content-Type"] || "application/octet-stream", text: reqBody } : undefined,
      },
      response: {
        status: f.statusCode || 0,
        statusText: "",
        httpVersion: "HTTP/1.1",
        headers: Object.entries(f.respHeaders || {}).map(([name, value]) => ({ name, value })),
        cookies: [],
        content: {
          size: f.respLength,
          mimeType: f.mime || "application/octet-stream",
          text: respBody,
        },
        redirectURL: f.respHeaders["Location"] || "",
        headersSize: respSep >= 0 ? respSep : f.responseRaw.length,
        bodySize: f.respLength,
      },
      cache: {},
      timings: {
        send: 0,
        wait: f.durationMs,
        receive: 0,
      },
    };
  });

  return JSON.stringify(
    {
      log: {
        version: "1.2",
        creator: { name: "VEXAR Professional", version: "2.6.1" },
        entries,
      },
    },
    null,
    2
  );
}

// ---- Enterprise OAST and Tampering -----------------------------------------

export interface OASTPayloadView {
  domain: string;
  correlation: string;
}

export interface OASTStatusView {
  running: boolean;
  serverUrl: string;
  statusMessage: string;
  activePayload: string;
  count: number;
}

export interface OASTInteraction {
  id: string;
  correlationId?: string;
  protocol: string;
  flowId?: number;
  ruleId?: string;
  clientIp?: string;
  remoteAddr?: string;
  timestamp: string;
  queryType?: string;
  qType?: string;
  rawQuery?: string;
  qName?: string;
  decodedData?: string;
  rawRequest?: string;
  rawResponse?: string;
  smtpFrom?: string;
}

export interface OASTPayloadRecord {
  domain: string;
  ruleId: string;
  flowId?: number;
  createdAt: string;
}

export interface TamperState {
  script: string;
  enabled: boolean;
}

export interface TamperLogEntry {
  timestamp: string;
  level: "INFO" | "WARN" | "ERROR";
  message: string;
}

export interface TamperScriptItem {
  id: string;
  name: string;
  enabled: boolean;
  code: string;
  tools?: string[];
}

export interface DiscoveryItem {
  kind: "endpoint" | "secret" | "comment";
  label: string;
  value: string;
  host: string;
  flowId: number;
}

export interface APISchemaSeed {
  name: string;
  method: string;
  url: string;
  scheme: string;
  host: string;
  raw: string;
  group: string;
}

export interface AuthRoleSpec {
  name: string;
  cookie?: string;
  authorization?: string;
  headers?: Record<string, string>;
  stripHeaders?: string[];
  unauthenticated?: boolean;
}

export interface RoleOutcome {
  roleName: string;
  statusCode: number;
  length: number;
  deltaLen: number;
  verdict: "SAME_ACCESS" | "DENIED" | "DIFF" | "ERROR";
  reason?: string;
  responsePreview?: string;
  error?: string;
}

export interface AuthCompareRow {
  flowId: number;
  method: string;
  url: string;
  baselineStatus: number;
  baselineLen: number;
  baselinePreview?: string;
  outcomes: RoleOutcome[];
}

export interface BambdaRule {
  id: string;
  name: string;
  enabled: boolean;
  script: string;
  highlight?: string;
  comment?: string;
}

export interface CustomScanRule {
  id: string;
  name: string;
  enabled: boolean;
  severity: Severity;
  bodyRegex: string;
  headerName?: string;
  detail?: string;
}

export interface SequencerExtractConfig {
  mode: "cookie" | "header" | "json" | "regex";
  param: string;
  target?: "response" | "headers" | "body";
}

export interface SequencerReport {
  sampleCount: number;
  uniqueCount: number;
  duplicateCount: number;
  minLength: number;
  maxLength: number;
  avgLength: number;
  uniqueChars: number;
  charset: string;
  shannonBitsPerChar: number;
  estimatedTotalEntropyBits: number;
  monobitRatio: number;
  monobitZScore: number;
  monobitPass: boolean;
  runsRatio: number;
  runsPass: boolean;
  byteChiSquared: number;
  chiSquaredUniform: boolean;
  confidence: string;
  summary: string;
  limitations: string;
  topDuplicates?: { token: string; count: number }[];
  topChars?: { char: string; count: number }[];
}

export interface SequencerStatusView {
  running: boolean;
  collected: number;
  target: number;
  errors: number;
  lastError?: string;
  samples: string[];
  report: SequencerReport;
}

