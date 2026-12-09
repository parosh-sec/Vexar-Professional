export const LARGE_BODY_BYTES: number;

export function statusClass(code: number, err?: string): string;

export function toCsv(columns: string[], rows: unknown[][]): string;

export function splitRawHeadersBody(raw: string): {
  headersRaw: string;
  body: string;
  sep: string;
  headerLines: string[];
};

export function detectBodyLanguage(
  headersRaw: string,
  body: string
): "json" | "html" | "xml" | "javascript" | "plain";

export function toEditorLF(raw: string): string;

export function fromEditorLF(docLF: string, editLineEndings?: "lf" | "crlf"): string;

export function decodeBase64ToUint8Array(b64: string): Uint8Array;

export function base64ToHexDump(b64: string, maxBytes?: number): string;

export function containsBinaryBytes(str: string): boolean;

export function computeMinimalDiffAndMapSelection(
  prevText: string,
  nextText: string,
  anchor: number,
  head: number
): { from: number; to: number; insert: string; anchor: number; head: number };
