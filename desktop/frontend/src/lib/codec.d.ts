export interface SelectionTransformDef {
  id: string;
  label: string;
}

export const SELECTION_TRANSFORMS: SelectionTransformDef[];

export function rot13(s: string): string;
export function toBinary(s: string): string;
export function fromBinary(s: string): string;
export function encodeHtmlEntities(s: string): string;
export function decodeHtmlEntities(s: string): string;
export function md5(str: string): string;
export function subtleHash(alg: "SHA-1" | "SHA-256" | "SHA-512", text: string): Promise<string>;
export function base64Encode(s: string): string;
export function base64Decode(s: string): string;
export function b64UrlEncode(s: string): string;
export function b64UrlDecode(s: string): string;
export function hexEncode(s: string): string;
export function hexDecode(s: string): string;
export function urlEncode(s: string): string;
export function urlDecode(s: string): string;
export function doubleUrlEncode(s: string): string;
export function doubleUrlDecode(s: string): string;
export function unicodeEscape(s: string): string;
export function unicodeUnescape(s: string): string;
export function gzipCompressB64(s: string): Promise<string>;
export function gzipDecompressB64(s: string): Promise<string>;
export function toHexDump(str: string, maxLen?: number): string;
export function encodeCharCodeSQL(s: string): string;
export function encodeCharCodeJS(s: string): string;
export function decodeTimestamps(raw: string): string;
export function parseSSEStream(bodyText: string): Array<{ event: string; id?: string; retry?: number; data: string }>;
export function decodeProtobufWire(input: string): string;
export function applySyncTransform(op: string, val: string): string;
export function applyTransform(op: string, val: string): Promise<string>;
