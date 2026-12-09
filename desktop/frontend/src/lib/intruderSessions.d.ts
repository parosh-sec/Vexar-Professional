import type { AttackType, Processor, ProcessorStep, RedirectPolicy } from "./api";

export type PayloadSourceMode =
  | "list"
  | "numbers"
  | "null_payloads"
  | "char_blocks"
  | "bruteforce"
  | "dates"
  | "custom_iterator"
  | "char_frobber"
  | "username_gen";

export type ResourceMode = "manual" | "low-noise" | "standard" | "burst" | "pool";

export interface PSet {
  mode: PayloadSourceMode;
  list: string;
  from: number;
  to: number;
  step: number;
  pad: number;
  nullCount: number;
  charBase: string;
  charFrom: number;
  charTo: number;
  charStep: number;
  bruteCharset: string;
  bruteMin: number;
  bruteMax: number;
  dateFrom: string;
  dateTo: string;
  dateFormat: string;
  dateStepDays: number;
  iterSeparator: string;
  iterSet1: string;
  iterSet2: string;
  frobberSource: string;
  userFirst: string;
  userLast: string;
  processors: Processor[];
  processorSteps: ProcessorStep[];
  flags?: number;
}

export interface IntruderTabSession {
  id: string;
  name: string;
  group: string;
  scheme: string;
  template: string;
  marker: string;
  type: AttackType;
  resourceMode: ResourceMode;
  threads: number;
  delayMs: number;
  poolId: string;
  retryRateLimit: boolean;
  protocol: string;
  encoder: string;
  redirectPolicy: RedirectPolicy;
  maxRedirects: number;
  includeBaseline: boolean;
  maxRequests: number;
  grep: string;
  extract: string;
  chainEnabled: boolean;
  chainTargetPos: number;
  chainExtractIdx: number;
  chainInitialVal: string;
  payloadSets: PSet[];
  payloadSetIndex: number;
  subView: "setup" | "results";
  runId?: number;
}

export function newPayloadSet(list?: string): PSet;
export function createIntruderSession(
  seq: number,
  overrides?: Partial<IntruderTabSession>
): IntruderTabSession;
export function duplicateIntruderSession(
  source: IntruderTabSession,
  nextSeq: number
): IntruderTabSession;
export function applyResourcePreset(
  session: IntruderTabSession,
  mode: ResourceMode
): IntruderTabSession;
export function cleanPayloadLines(
  rawList: string,
  opts?: { trim?: boolean; dedupe?: boolean; sort?: boolean }
): string;
