export function resolveIntruderRequest(template: string, marker: string):
  | { host: string; raw: string; error?: never }
  | { host?: never; raw?: never; error: string };

export function stripIntruderMarkersWithSelection(
  text: string,
  marker?: string,
  selStart?: number,
  selEnd?: number
): { text: string; start: number; end: number };

export function findEnclosingMarkerRange(
  text: string,
  pos: number,
  marker?: string
): { openStart: number; innerStart: number; innerEnd: number; closeEnd: number } | null;

export function detectValueRangeAtCursor(
  text: string,
  pos: number
): { start: number; end: number; kind: string } | null;

export function autoMarkIntruderTemplate(
  template: string,
  marker?: string
): { raw: string; count: number };
