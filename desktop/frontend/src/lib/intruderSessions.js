/**
 * Pure session & payload helpers for independent multi-tab Intruder attacks.
 */

export function newPayloadSet(list = "") {
  return {
    mode: "list",
    list,
    from: 1,
    to: 100,
    step: 1,
    pad: 0,
    nullCount: 50,
    charBase: "A",
    charFrom: 10,
    charTo: 100,
    charStep: 10,
    bruteCharset: "abcdefghijklmnopqrstuvwxyz0123456789",
    bruteMin: 1,
    bruteMax: 3,
    dateFrom: new Date().toISOString().slice(0, 10),
    dateTo: new Date(Date.now() + 30 * 86400000).toISOString().slice(0, 10),
    dateFormat: "YYYY-MM-DD",
    dateStepDays: 1,
    iterSeparator: ":",
    iterSet1: "admin\nuser",
    iterSet2: "123\n456",
    frobberSource: "session_token",
    userFirst: "Jane",
    userLast: "Doe",
    processors: [],
    processorSteps: [],
  };
}

export function createIntruderSession(seq, overrides = {}) {
  const payloadSets = overrides.payloadSets
    ? overrides.payloadSets.map((s) => ({
        ...s,
        processors: [...(s.processors || [])],
        processorSteps: (s.processorSteps || []).map((st) => ({ ...st })),
      }))
    : [newPayloadSet("admin\nroot\ntest\nguest")];

  return {
    id: overrides.id || `attack-${seq}-${Date.now()}`,
    name: overrides.name || `Attack ${seq}`,
    group: overrides.group || "",
    scheme: overrides.scheme || "https",
    template: overrides.template || "GET /?q=§1§ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    marker: overrides.marker || "§",
    type: overrides.type || "sniper",
    resourceMode: overrides.resourceMode || "standard",
    threads: overrides.threads ?? 10,
    delayMs: overrides.delayMs ?? 0,
    poolId: overrides.poolId ?? "",
    retryRateLimit: overrides.retryRateLimit ?? false,
    protocol: overrides.protocol || "auto",
    encoder: overrides.encoder || "none",
    redirectPolicy: overrides.redirectPolicy || "never",
    maxRedirects: overrides.maxRedirects ?? 10,
    includeBaseline: overrides.includeBaseline ?? true,
    maxRequests: overrides.maxRequests ?? 0,
    grep: overrides.grep || "",
    extract: overrides.extract || "",
    chainEnabled: overrides.chainEnabled ?? false,
    chainTargetPos: overrides.chainTargetPos ?? 0,
    chainExtractIdx: overrides.chainExtractIdx ?? 0,
    chainInitialVal: overrides.chainInitialVal || "",
    payloadSets,
    payloadSetIndex: overrides.payloadSetIndex ?? 0,
    subView: overrides.subView || "setup",
    runId: overrides.runId,
  };
}

export function duplicateIntruderSession(source, nextSeq) {
  return createIntruderSession(nextSeq, {
    ...source,
    id: undefined,
    name: `${source.name} (Copy)`,
    subView: "setup",
    runId: undefined,
  });
}

export function applyResourcePreset(session, mode) {
  switch (mode) {
    case "low-noise":
      return {
        ...session,
        resourceMode: "low-noise",
        poolId: "",
        threads: 2,
        delayMs: 500,
        retryRateLimit: true,
      };
    case "standard":
      return {
        ...session,
        resourceMode: "standard",
        poolId: "",
        threads: 10,
        delayMs: 0,
      };
    case "burst":
      return {
        ...session,
        resourceMode: "burst",
        poolId: "",
        threads: 30,
        delayMs: 0,
      };
    case "pool":
      return {
        ...session,
        resourceMode: "pool",
      };
    default:
      return {
        ...session,
        resourceMode: "manual",
        poolId: "",
      };
  }
}

export function cleanPayloadLines(rawList, { trim = true, dedupe = true, sort = false } = {}) {
  let lines = String(rawList || "")
    .split(/\r?\n/)
    .map((l) => (trim ? l.trim() : l))
    .filter((l) => l.length > 0);
  if (dedupe) {
    lines = Array.from(new Set(lines));
  }
  if (sort) {
    lines = [...lines].sort((a, b) => a.localeCompare(b));
  }
  return lines.join("\n");
}
