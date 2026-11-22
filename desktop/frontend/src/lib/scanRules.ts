export const SCAN_RULES = [
  { key: "reflection", label: "Reflection / XSS", mode: "standard" },
  { key: "sql_error", label: "SQL errors", mode: "standard" },
  { key: "traversal", label: "Path traversal", mode: "standard" },
  { key: "redirect", label: "Open redirects", mode: "standard" },
  { key: "ssti", label: "Template injection", mode: "standard" },
  { key: "crlf", label: "Header injection", mode: "standard" },
  { key: "boolean_sql", label: "Boolean SQL", mode: "aggressive" },
  { key: "timing", label: "Timing checks", mode: "aggressive" },
  { key: "ssrf", label: "SSRF checks", mode: "aggressive" },
  { key: "plus_host", label: "Extended host checks", mode: "plus" },
  { key: "plus_request", label: "Extended request checks", mode: "plus" },
  { key: "plus_param", label: "Extended parameter checks", mode: "plus" },
] as const;

export function toggleScanRule(current: string[] | undefined, key: string): string[] {
  const next = new Set(current ?? SCAN_RULES.map((rule) => rule.key));
  if (next.has(key)) next.delete(key); else next.add(key);
  return SCAN_RULES.map((rule) => rule.key).filter((item) => next.has(item));
}
