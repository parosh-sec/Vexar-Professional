export function resolveIntruderRequest(template: string, marker: string):
  | { host: string; raw: string; error?: never }
  | { host?: never; raw?: never; error: string };

export function stripIntruderMarkersWithSelection(
  text: string,
  marker?: string,
  selStart?: number,
  selEnd?: number
): { text: string; start: number; end: number };
