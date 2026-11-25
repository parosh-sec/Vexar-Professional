// Non-destructive DOM & postMessage sink scanner helper packaged cleanly in extension/lib.
// Can be triggered on demand when auditing an authorized local or staged web origin.

export const DEFAULT_CANARY = "vexar_canary_probe";

export function scanDocumentSinks(docText, canary = DEFAULT_CANARY) {
  const text = String(docText || "");
  const hits = [];
  if (canary && text.includes(canary)) {
    hits.push({ kind: "canary_reflection", detail: `Canary ${canary} appeared in rendered DOM` });
  }
  const sinkPatterns = [
    { kind: "postmessage_listener", re: /addEventListener\s*\(\s*["']message["']/gi },
    { kind: "innerhtml_sink", re: /\.innerHTML\s*=|insertAdjacentHTML\s*\(/gi },
    { kind: "eval_sink", re: /\b(?:eval|Function)\s*\(/gi },
    { kind: "location_sink", re: /(?:location\.href|location\.assign|location\.replace)\s*=/gi },
  ];
  for (const p of sinkPatterns) {
    const m = text.match(p.re);
    if (m && m.length > 0) {
      hits.push({ kind: p.kind, count: m.length, detail: `Detected ${m.length} potential ${p.kind} pattern(s)` });
    }
  }
  return hits;
}
