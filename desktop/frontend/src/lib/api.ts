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
  offset: number;
  limit: number;
}

export interface HistoryPage { entries: Entry[]; total: number; }

export interface FlowView {
  id: number;
  scheme: string;
  method: string;
  host: string;
  path: string;
  url: string;
  statusCode: number;
  durationMs: number;
  listener?: string;
  edited?: boolean;
  error?: string;
  reqHeaders: Record<string, string>;
  respHeaders: Record<string, string>;
  requestRaw: string;
  responseRaw: string;
  respLength: number;
  mime: string;
  respEncoding?: string;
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

export interface RepeaterTab {
  id: number;
  name: string;
  scheme: string;
  host: string;
  raw: string;
  group: string;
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

export interface NetworkSettings {
  listenerAddr: string;
  insecureUpstream: boolean;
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

export interface PayloadSpec {
  list: string[];
  numbers?: NumberRange | null;
  processors?: Processor[];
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
}

export interface IntruderPreview {
  positions: number;
  requests: number;
  /** true when the combination space exceeded the server cap and was cut. */
  capped: boolean;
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

export interface SiteScanJob { host: string; status: string; startedAt: number; finishedAt?: number; done: number; total: number; found: number; requests: number; errors: number; current: string; }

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
}

export interface ScanProfile { name: string; options: SingleScanOptions; }

export interface ActiveScanJob {
  flowId: number;
  url: string;
  aggressive: boolean;
  plus: boolean;
  status: "running" | "paused" | "stopping" | "completed" | "stopped" | "error" | "limited";
  startedAt: number;
  finishedAt?: number;
  step: number;
  totalSteps: number;
  current: string;
  requests: number;
  found: number;
  error?: string;
}

export interface ScanActivity {
  id: number;
  time: number;
  source: "request" | "site";
  flowId?: number;
  message: string;
}

export interface ScanTrafficSummary {
  id: number;
  time: number;
  source: "request" | "site";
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
}

export type RulePhase = "request" | "response";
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

export type Severity = "info" | "low" | "medium" | "high";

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
  allowDelete: boolean;
  url: string;
  error?: string;
  sent: number;
  budget: number;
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
  error?: string;
}

export interface IntruderSession { config: IntruderConfig; status: string; total: number; }
export interface IntruderResultsPage { results: IntruderResult[]; total: number; }

export interface WSFrameView {
  direction: "client->server" | "server->client";
  opcode: string;
  final: boolean;
  masked: boolean;
  length: number;
  text: string;
  isText: boolean;
  dataBase64?: string;
  truncated?: boolean;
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
interface WailsBackend {
  GetStatus(): Promise<ProxyStatus>;
  StartProxy(addr: string): Promise<ProxyStatus>;
  StopProxy(): Promise<void>;
  GetNetworkSettings(): Promise<NetworkSettings>;
  SetNetworkSettings(settings: NetworkSettings): Promise<NetworkSettings>;
  GetRootCAPEM(): Promise<string>;
  GetCAInfo(): Promise<CAInfo>;
  RegenerateCA(): Promise<CAInfo>;
  ExportRootCA(): Promise<string>;
  GetTrustStatus(): Promise<TrustStatus>;
  InstallCA(): Promise<TrustStatus>;
  RemoveCA(): Promise<TrustStatus>;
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
  StopSiteScan(): Promise<void>;
  PauseSiteScan(paused: boolean): Promise<void>;
  SiteScanStatus(): Promise<SiteScanProgress | null>;
  GetSiteScanJob(): Promise<SiteScanJob | null>;
  ListHistory(
    text: string,
    methods: string[],
    searchBodies: boolean,
    hideStatus: number[]
  ): Promise<Entry[]>;
  ListHistoryPage(query: HistoryQuery): Promise<HistoryPage>;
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
  GetScanDefaults(): Promise<SingleScanOptions>;
  SetScanDefaults(options: SingleScanOptions): Promise<SingleScanOptions>;
  GetScanProfiles(): Promise<ScanProfile[]>;
  SaveScanProfile(profile: ScanProfile): Promise<ScanProfile[]>;
  DeleteScanProfile(name: string): Promise<ScanProfile[]>;
  GetScanRetention(): Promise<number>;
  SetScanRetention(value: number): Promise<number>;
  ExportHAR(): Promise<void>;
  SaveProject(): Promise<void>;
  SaveProjectWithWorkspace(workspace: RepeaterTab[]): Promise<void>;
  LoadProject(): Promise<boolean>;
  GetWSSessions(): Promise<WSSession[]>;
  SendWSFrame(sessionId: number, opcode: string, dataBase64: string): Promise<void>;
  ClearWSSessions(): Promise<void>;
  ImportHAR(): Promise<void>;
  GetSiteMap(): Promise<SiteMapNode[]>;
  GetSiteMapEntries(scheme: string, host: string, path: string, descendants: boolean, offset: number, limit: number): Promise<HistoryPage>;
  DiffText(before: string, after: string): Promise<DiffResult>;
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
  RepeaterFromFlow(id: number): Promise<RepeaterTab>;
  RepeaterNewTab(scheme: string, host: string, raw: string): Promise<RepeaterTab>;
  RepeaterUpdate(id: number, scheme: string, host: string, raw: string): Promise<boolean>;
  RepeaterSend(id: number): Promise<FlowView>;
  RepeaterSendGroup(ids: number[], inParallel: boolean): Promise<FlowView[]>;
  RepeaterSendGroupMode(ids: number[], mode: "parallel" | "sequence" | "single_packet"): Promise<FlowView[]>;
  RepeaterAbort(id: number): Promise<void>;
  RepeaterAbortAll(): Promise<void>;
  RepeaterClose(id: number): Promise<void>;
  GetRepeaterWorkspace(): Promise<RepeaterWorkspaceTab[]>;
  GetRepeaterSendSummaries(id: number): Promise<RepeaterSendSummary[]>;
  GetRepeaterSendPage(id: number, offset: number, limit: number): Promise<RepeaterSendPage>;
  GetRepeaterSend(id: number, index: number): Promise<FlowView>;
  PreviewIntruder(cfg: IntruderConfig): Promise<IntruderPreview>;
  StartIntruder(cfg: IntruderConfig): Promise<void>;
  PauseIntruder(paused: boolean): Promise<void>;
  StopIntruder(): Promise<void>;
  GetIntruderFlow(index: number): Promise<FlowView>;
  GetIntruderSession(): Promise<IntruderSession>;
  GetIntruderResultsPage(offset: number, limit: number): Promise<IntruderResultsPage>;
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
  GetMCPStatus(): Promise<MCPStatus>;
  SetMCPSettings(
    enabled: boolean,
    level: MCPLevel,
    mask: boolean,
    allowDelete: boolean
  ): Promise<MCPStatus>;
  RegenerateMCPToken(): Promise<MCPStatus>;
  GetMCPActivity(): Promise<MCPActivity[]>;
  AddToClaudeDesktop(): Promise<string>;
  OASTGetInteractions(): Promise<OASTInteraction[]>;
  OASTGeneratePayload(ruleId: string): Promise<OASTPayloadView>;
  OASTClear(): Promise<void>;
  OASTGetStatus(): Promise<OASTStatusView>;
  OASTPoll(): Promise<number>;
  OASTConfigure(serverURL: string, token: string, autoPoll: boolean): Promise<void>;
  TamperSetScript(code: string): Promise<void>;
  TamperGetScript(): Promise<[string, boolean]>;
  TamperSetEnabled(enabled: boolean): Promise<void>;
  TamperGetLogs(): Promise<TamperLogEntry[]>;
  TamperClearLogs(): Promise<void>;
  TamperTestRun(): Promise<TamperLogEntry[]>;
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

export const api = {
  getStatus: () => backend().GetStatus(),
  startProxy: (addr: string) => backend().StartProxy(addr),
  stopProxy: () => backend().StopProxy(),
  getNetworkSettings: () => backend().GetNetworkSettings(),
  setNetworkSettings: (settings: NetworkSettings) => backend().SetNetworkSettings(settings),
  getRootCA: () => backend().GetRootCAPEM(),
  getCAInfo: () => backend().GetCAInfo(),
  regenerateCA: () => backend().RegenerateCA(),
  exportRootCA: () => backend().ExportRootCA(),
  getTrustStatus: () => backend().GetTrustStatus(),
  installCA: () => backend().InstallCA(),
  removeCA: () => backend().RemoveCA(),
  openBrowser: () => backend().OpenBrowser(),
  exportExtension: () => backend().ExportExtension(),
  getScope: () => backend().GetScope(),
  setScope: (cfg: ScopeConfig) => backend().SetScope(cfg),
  addTarget: (host: string) => backend().AddTarget(host),
  addScopeRule: (exclude: boolean, raw: string) => backend().AddScopeRule(exclude, raw),
  removeTarget: (hostOrPattern: string) => backend().RemoveTarget(hostOrPattern),
  testScopeURL: (raw: string) => backend().TestScopeURL(raw),
  planSiteScan: (host: string, opts: SiteScanOptions) =>
    backend().PlanSiteScan(host, opts),
  scanSite: (host: string, opts: SiteScanOptions) =>
    backend().ScanSite(host, opts),
  stopSiteScan: () => backend().StopSiteScan(),
  pauseSiteScan: (paused: boolean) => backend().PauseSiteScan(paused),
  siteScanStatus: () => backend().SiteScanStatus(),
  getSiteScanJob: () => backend().GetSiteScanJob(),
  listHistory: (text: string, methods: string[], searchBodies: boolean, hideStatus: number[]) =>
    backend().ListHistory(text, methods, searchBodies, hideStatus).then(asList),
  listHistoryPage: (query: HistoryQuery) => backend().ListHistoryPage(query).then(asHistoryPage),
  listHistorySnapshot: (query: HistoryQuery) => backend().ListHistorySnapshot(query).then(asList),
  historyEntriesByID: (ids: number[]) => backend().HistoryEntriesByID(ids).then(asList),
  clearHistory: () => backend().ClearHistory(),
  annotateFlow: (id: number, comment: string, highlight: string) =>
    backend().AnnotateFlow(id, comment, highlight),
  getFlow: (id: number) => backend().GetFlow(id),
  getRules: () => backend().GetRules().then(asList),
  setRules: (rules: Rule[]) => backend().SetRules(rules),
  previewRules: (phase: RulePhase, host: string, raw: string, rules: Rule[]) => backend().PreviewRules(phase, host, raw, rules),
  getFindings: () => backend().GetFindings().then(asList),
  setFindingStatus: (id: number, status: FindingStatus) =>
    backend().SetFindingStatus(id, status),
  clearFindings: () => backend().ClearFindings(),
  activeScan: (flowId: number, aggressive: boolean, plus: boolean) =>
    backend().ActiveScan(flowId, aggressive, plus),
  activeScanWithOptions: (flowId: number, opts: SingleScanOptions) => backend().ActiveScanWithOptions(flowId, opts),
  getActiveScanJobs: () => backend().GetActiveScanJobs().then(asList),
  getScanActivity: () => backend().GetScanActivity().then(asList),
  getScanTraffic: () => backend().GetScanTraffic().then(asList),
  getScanTrafficEntry: (id: number) => backend().GetScanTrafficEntry(id),
  stopActiveScan: (flowId: number) => backend().StopActiveScan(flowId),
  pauseActiveScan: (flowId: number, paused: boolean) => backend().PauseActiveScan(flowId, paused),
  getScanDefaults: () => backend().GetScanDefaults(),
  setScanDefaults: (options: SingleScanOptions) => backend().SetScanDefaults(options),
  getScanProfiles: () => backend().GetScanProfiles().then(asList),
  saveScanProfile: (profile: ScanProfile) => backend().SaveScanProfile(profile),
  deleteScanProfile: (name: string) => backend().DeleteScanProfile(name),
  getScanRetention: () => backend().GetScanRetention(),
  setScanRetention: (value: number) => backend().SetScanRetention(value),
  exportHAR: () => backend().ExportHAR(),
  saveProject: () => backend().SaveProject(),
  saveProjectWithWorkspace: (workspace: RepeaterTab[]) => backend().SaveProjectWithWorkspace(workspace),
  loadProject: () => backend().LoadProject(),
  getWSSessions: () => backend().GetWSSessions().then(asList),
  sendWSFrame: (sessionId: number, opcode: string, dataBase64: string) => backend().SendWSFrame(sessionId, opcode, dataBase64),
  clearWSSessions: () => backend().ClearWSSessions(),
  importHAR: () => backend().ImportHAR(),
  getSiteMap: () => backend().GetSiteMap().then(asList),
  getSiteMapInScope: () => backend().GetSiteMapInScope().then(asList),
  getSiteMapEntries: (scheme: string, host: string, path: string, descendants: boolean, offset: number, limit: number) => backend().GetSiteMapEntries(scheme, host, path, descendants, offset, limit).then(asHistoryPage),
  diffText: (before: string, after: string) => backend().DiffText(before, after),
  setIntercept: (on: boolean) => backend().SetIntercept(on),
  setInterceptResponses: (on: boolean) => backend().SetInterceptResponses(on),
  getInterceptResponses: () => backend().GetInterceptResponses(),
  getPendingHeld: () => backend().GetPendingHeld().then(asList),
  armInterceptForFlow: (id: number) => backend().ArmInterceptForFlow(id),
  getArmedIntercepts: () => backend().GetArmedIntercepts().then(asList),
  cancelArmedIntercept: (host: string, path: string) => backend().CancelArmedIntercept(host, path),
  forwardHeld: (id: number, raw: string) => backend().ForwardHeld(id, raw),
  forwardHeldWithResponseIntercept: (id: number, raw: string) => backend().ForwardHeldWithResponseIntercept(id, raw),
  dropHeld: (id: number) => backend().DropHeld(id),
  forwardAll: () => backend().ForwardAll(),
  repeaterFromFlow: (id: number) => backend().RepeaterFromFlow(id),
  repeaterNewTab: (scheme: string, host: string, raw: string) =>
    backend().RepeaterNewTab(scheme, host, raw),
  repeaterUpdate: (id: number, scheme: string, host: string, raw: string) =>
    backend().RepeaterUpdate(id, scheme, host, raw),
  repeaterSend: (id: number) => backend().RepeaterSend(id),
  repeaterSendGroup: (ids: number[], inParallel: boolean) =>
    backend().RepeaterSendGroup(ids, inParallel),
  repeaterSendGroupMode: (ids: number[], mode: "parallel" | "sequence" | "single_packet") =>
    backend().RepeaterSendGroupMode(ids, mode),
  repeaterAbort: (id: number) => backend().RepeaterAbort(id),
  repeaterAbortAll: () => backend().RepeaterAbortAll(),
  repeaterClose: (id: number) => backend().RepeaterClose(id),
  getRepeaterWorkspace: () => backend().GetRepeaterWorkspace().then(asList),
  getRepeaterSendSummaries: (id: number) => backend().GetRepeaterSendSummaries(id).then(asList),
  getRepeaterSendPage: (id: number, offset: number, limit: number) => backend().GetRepeaterSendPage(id, offset, limit),
  getRepeaterSend: (id: number, index: number) => backend().GetRepeaterSend(id, index),
  previewIntruder: (cfg: IntruderConfig) => backend().PreviewIntruder(cfg),
  startIntruder: (cfg: IntruderConfig) => backend().StartIntruder(cfg),
  pauseIntruder: (paused: boolean) => backend().PauseIntruder(paused),
  stopIntruder: () => backend().StopIntruder(),
  getIntruderFlow: (index: number) => backend().GetIntruderFlow(index),
  getIntruderSession: () => backend().GetIntruderSession(),
  getIntruderResultsPage: (offset: number, limit: number) => backend().GetIntruderResultsPage(offset, limit),
  loadIntruderWordlistFile: () => backend().LoadIntruderWordlistFile().then(asList),
  getIntruderWordlistPresets: () => backend().GetIntruderWordlistPresets(),
  decodeJWT: (token: string) => backend().DecodeJWT(token),
  signJWT: (header: string, payload: string, alg: string, secret: string) =>
    backend().SignJWT(header, payload, alg, secret),
  verifyJWT: (token: string, secret: string) => backend().VerifyJWT(token, secret),
  getMCPStatus: () => backend().GetMCPStatus(),
  setMCPSettings: (
    enabled: boolean,
    level: MCPLevel,
    mask: boolean,
    allowDelete: boolean
  ) => backend().SetMCPSettings(enabled, level, mask, allowDelete),
  regenerateMCPToken: () => backend().RegenerateMCPToken(),
  getMCPActivity: () => backend().GetMCPActivity().then(asList),
  addToClaudeDesktop: () => backend().AddToClaudeDesktop(),
  oastGetInteractions: () => backend().OASTGetInteractions().then(asList),
  oastGeneratePayload: (ruleId = "manual") => backend().OASTGeneratePayload(ruleId),
  oastClear: () => backend().OASTClear(),
  oastGetStatus: () => backend().OASTGetStatus(),
  oastPoll: () => backend().OASTPoll(),
  oastConfigure: (serverURL: string, token: string, autoPoll: boolean) => backend().OASTConfigure(serverURL, token, autoPoll),
  tamperSetScript: (code: string) => backend().TamperSetScript(code),
  tamperGetScript: () => backend().TamperGetScript(),
  tamperSetEnabled: (enabled: boolean) => backend().TamperSetEnabled(enabled),
  tamperGetLogs: () => backend().TamperGetLogs().then(asList),
  tamperClearLogs: () => backend().TamperClearLogs(),
  tamperTestRun: () => backend().TamperTestRun().then(asList),
};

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

export function exportFlowsToCurl(flows: FlowView[]): string {
  const sh = (s: string) => "'" + s.replace(/'/g, "'\\''") + "'";
  return flows
    .map((f) => {
      const sep = f.requestRaw.indexOf("\r\n\r\n");
      const head = sep >= 0 ? f.requestRaw.slice(0, sep) : f.requestRaw;
      const body = sep >= 0 ? f.requestRaw.slice(sep + 4) : "";
      const lines = head.split("\r\n");
      const method = (lines[0]?.split(" ")[0] || f.method).toUpperCase();
      const parts = [`curl -i -sS -X ${method} ${sh(f.url)}`];
      for (const line of lines.slice(1)) {
        if (!line) continue;
        const i = line.indexOf(":");
        if (i < 0) continue;
        const name = line.slice(0, i).trim();
        if (/^(content-length|connection|accept-encoding|proxy-connection)$/i.test(name)) continue;
        parts.push(`  -H ${sh(line.trim())}`);
      }
      if (body) parts.push(`  --data-raw ${sh(body)}`);
      return `# Request #${f.id} (${f.method} ${f.url})\n` + parts.join(" \\\n");
    })
    .join("\n\n");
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
        creator: { name: "VEXAR Professional", version: "1.0.6" },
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
  rawRequest?: string;
  rawResponse?: string;
  smtpFrom?: string;
}

export interface TamperLogEntry {
  timestamp: string;
  level: "INFO" | "WARN" | "ERROR";
  message: string;
}

