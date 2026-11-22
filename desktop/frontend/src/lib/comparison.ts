export type ComparisonMode = "text" | "headers" | "json";

function parts(text: string): { start: string; headers: string[]; body: string } | null {
  const normalized = text.replace(/\r\n/g, "\n");
  const cut = normalized.indexOf("\n\n");
  if (cut < 0) return null;
  const lines = normalized.slice(0, cut).split("\n");
  if (!/^(?:HTTP\/\d|[A-Z]+\s+\S+\s+HTTP\/\d)/.test(lines[0] || "")) return null;
  return { start: lines[0], headers: lines.slice(1), body: normalized.slice(cut + 2) };
}

function orderedJSON(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(orderedJSON);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([key, item]) => [key, orderedJSON(item)]));
  }
  return value;
}

export function prepareComparison(text: string, mode: ComparisonMode): string {
  if (mode === "text") return text;
  const message = parts(text);
  if (mode === "json") {
    const source = message ? message.body : text;
    try { return JSON.stringify(orderedJSON(JSON.parse(source)), null, 2); }
    catch { throw new Error("JSON comparison needs valid JSON in both panes (or in each HTTP body).") }
  }
  if (!message) throw new Error("Header comparison needs a complete HTTP message in both panes.");
  const headers = message.headers.filter((line) => line.includes(":"))
    .map((line) => { const at = line.indexOf(":"); return `${line.slice(0, at).trim().toLowerCase()}: ${line.slice(at + 1).trim()}`; })
    .sort((a, b) => a.localeCompare(b));
  return [message.start, ...headers].join("\n");
}
