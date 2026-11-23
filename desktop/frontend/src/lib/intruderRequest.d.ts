export function resolveIntruderRequest(template: string, marker: string):
  | { host: string; raw: string; error?: never }
  | { host?: never; raw?: never; error: string };
