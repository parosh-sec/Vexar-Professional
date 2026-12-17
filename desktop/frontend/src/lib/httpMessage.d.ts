export interface HttpPair {
  name: string;
  value: string;
}

export interface MultipartPart extends HttpPair {
  filename?: string;
  headerBlock?: string;
}

export interface ParsedHttpMessage {
  isRequest: boolean;
  method: string;
  target: string;
  path: string;
  query: string;
  version: string;
  statusCode: number;
  reason: string;
  headers: HttpPair[];
  cookies: HttpPair[];
  queryParams: HttpPair[];
  bodyParams: HttpPair[];
  body: string;
  bodyFormat: "json" | "urlencoded" | "multipart" | "empty" | "raw";
  multipartBoundary?: string;
  multipartParts?: MultipartPart[];
  lineEnding: "\r\n" | "\n";
  url: string;
}

export function parseRawHttp(raw: string, fallbackUrl?: string): ParsedHttpMessage;
export function buildRequestUrl(raw: string, fallbackUrl?: string): string;
export function serializeRawHttp(
  msg: Partial<ParsedHttpMessage>,
  opts?: { preserveContentLength?: boolean; rebuildTarget?: boolean; lineEnding?: "\r\n" | "\n" }
): string;
export function applyInspectorEdits(
  raw: string,
  edits: {
    method?: string;
    path?: string;
    queryParams?: HttpPair[];
    headers?: HttpPair[];
    cookies?: HttpPair[];
    bodyParams?: HttpPair[];
    body?: string;
  }
): string;
export interface ContentLengthAnalysis {
  method: string;
  clCount: number;
  hasTransferEncoding: boolean;
  hasConflict: boolean;
  bodyBytes: number;
  totalBytes: number;
  lineEnding: "CRLF" | "LF";
  declared: string | null;
  mismatch: boolean;
}

export function analyzeContentLength(raw: string): ContentLengthAnalysis;
export function applyAutoContentLength(raw: string): string;
export function updateRawContentLength(raw: string): string;
export function setRequestHttpVersion(raw: string, nextVersion: string): string;
export function convertHttpMethod(raw: string): string;
export function setHttpMethod(raw: string, targetMethod: string): string;
export function convertBodyFormat(raw: string, targetFormat?: "urlencoded" | "json" | "multipart" | "xml" | "graphql" | "plain"): string;
export function requestToCurl(raw: string, urlOverride?: string): string;
export function exportFlowsToCurl(flows: { id: number; method: string; url: string; requestRaw: string }[]): string;
export function requestToPython(raw: string, urlOverride?: string): string;
export function requestToFetch(raw: string, urlOverride?: string): string;
export function requestToGo(raw: string, urlOverride?: string): string;
