import { downloadFile, WSFrameView, WSSession } from "../../lib/api";
import { base64Encode, decodeProtobufWire, toHexDump } from "../../lib/codec";

export type WsMainTab = "traffic" | "composer" | "fuzzer" | "intercept";
export type WsFormatView = "text" | "json" | "protocol" | "hex" | "protobuf";

export const wsPathOf = (rawUrl: string): string => {
  try {
    return new URL(rawUrl).pathname || "/";
  } catch {
    return rawUrl;
  }
};

export const wsTime = (at?: string): string => {
  if (!at) return "—";
  const d = new Date(at);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleTimeString();
};

export const wsSourceOf = (s: WSSession): "proxy" | "direct" =>
  s.source === "direct" ? "direct" : "proxy";

export const wsSessionOptionLabel = (s: WSSession): string => {
  const src = wsSourceOf(s) === "direct" ? "direct" : "proxy";
  const state = s.open ? "OPEN" : "closed";
  return `#${s.id} · ${s.host}${wsPathOf(s.url)} · ${state} [${src}]`;
};

export const frameBytes = (frame: WSFrameView): Uint8Array => {
  if (frame.dataBase64) {
    return Uint8Array.from(atob(frame.dataBase64), (c) => c.charCodeAt(0));
  }
  return new TextEncoder().encode(frame.text || "");
};

/**
 * Returns the exact opcode to pass to SendWSFrame when replaying a captured
 * frame, preserving ping/pong control frames as well as text/binary.
 */
export const safeReplayOpcode = (frame: WSFrameView): "text" | "binary" | "ping" | "pong" => {
  if (frame.opcode === "ping" || frame.opcode === "pong") return frame.opcode;
  return frame.isText ? "text" : "binary";
};

export const frameReplayBase64 = (frame: WSFrameView): string => {
  if (frame.opcode === "ping" || frame.opcode === "pong") {
    return frame.dataBase64 || "";
  }
  if ((frame.compressed || !frame.dataBase64) && frame.text) {
    return base64Encode(frame.text);
  }
  return frame.dataBase64 || "";
};

export const renderFormattedPayload = (frame: WSFrameView, formatView: WsFormatView): string => {
  const text = frame.text || "";
  if (formatView === "protocol") {
    const trimmed = text.replace(/\x1e$/, "");
    const sio = trimmed.match(/^(\d+)([^[\{]*)(.*)$/s);
    if (sio && (sio[3].startsWith("[") || sio[3].startsWith("{"))) {
      try {
        const parsed = JSON.parse(sio[3]);
        return `Protocol: Socket.IO / Engine.IO (code ${sio[1]}${sio[2] ? `, ns ${sio[2]}` : ""})\n\n${JSON.stringify(parsed, null, 2)}`;
      } catch {}
    }
    try {
      const obj = JSON.parse(trimmed);
      if (obj && typeof obj === "object") {
        if (typeof obj.type === "string" && (obj.payload !== undefined || obj.id !== undefined)) {
          return `Protocol: GraphQL-WS (type: ${obj.type}${obj.id ? `, id: ${obj.id}` : ""})\n\n${JSON.stringify(obj, null, 2)}`;
        }
        if (typeof obj.target === "string" && Array.isArray(obj.arguments)) {
          return `Protocol: SignalR (target: ${obj.target})\n\n${JSON.stringify(obj, null, 2)}`;
        }
      }
      return JSON.stringify(obj, null, 2);
    } catch {
      return text;
    }
  }
  if (formatView === "json") {
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch {
      return text;
    }
  }
  if (formatView === "hex") {
    if (frame.isText) return toHexDump(text, 8192);
    const bytes = frameBytes(frame);
    return toHexDump(Array.from(bytes, (b) => String.fromCharCode(b)).join(""), 8192);
  }
  if (formatView === "protobuf") {
    try {
      const b64 = frame.dataBase64 || btoa(text);
      return decodeProtobufWire(b64);
    } catch (e: unknown) {
      return `Protobuf decode unavailable: ${e instanceof Error ? e.message : String(e)}`;
    }
  }
  return frame.isText
    ? text
    : `[Binary frame: ${frame.length} bytes${frame.truncated ? ", first 64 KiB captured" : ""}. Switch to Hex or export the session for base64 data.]`;
};

export interface ParsedReconnectSpec {
  url: string;
  subprotocol: string;
  headersText: string;
}

/**
 * Extracts editable URL, Sec-WebSocket-Protocol, and custom upgrade headers
 * from a session's captured handshake request (dropping hop-by-hop WS headers).
 */
export const parseHandshakeForReconnect = (session: WSSession | null): ParsedReconnectSpec => {
  if (!session) {
    return { url: "", subprotocol: "", headersText: "" };
  }
  if (!session.handshakeRequest) {
    return { url: session.url, subprotocol: "", headersText: "" };
  }
  const lines = session.handshakeRequest.split(/\r?\n/);
  const targetMatch = (lines[0] || "").match(/^[A-Z]+ (\S+) /);
  const hostLine = lines.find((l) => /^host:/i.test(l)) || "";
  const hostColon = hostLine.indexOf(":");
  const hostHeader = hostColon >= 0 ? hostLine.slice(hostColon + 1).trim() : session.host;
  const scheme = session.url.startsWith("wss") ? "wss" : "ws";
  const url = targetMatch && hostHeader ? `${scheme}://${hostHeader}${targetMatch[1]}` : session.url;

  let subprotocol = "";
  const extra: string[] = [];
  for (const line of lines.slice(1)) {
    if (!line.trim()) break;
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const k = line.slice(0, i).trim();
    const v = line.slice(i + 1).trim();
    if (/^sec-websocket-protocol$/i.test(k)) {
      subprotocol = v;
      continue;
    }
    if (/^(host|upgrade|connection|sec-websocket-(key|version|extensions))$/i.test(k)) {
      continue;
    }
    if (k && v) extra.push(`${k}: ${v}`);
  }
  return { url, subprotocol, headersText: extra.join("\n") };
};

export const parseHeaderText = (headersText: string, subprotocol?: string): Record<string, string> => {
  const hdrs: Record<string, string> = {};
  for (const line of headersText.split(/\r?\n/)) {
    const i = line.indexOf(":");
    if (i > 0) {
      const k = line.slice(0, i).trim();
      const v = line.slice(i + 1).trim();
      if (k && v) hdrs[k] = v;
    }
  }
  if (subprotocol?.trim()) {
    hdrs["Sec-WebSocket-Protocol"] = subprotocol.trim();
  }
  return hdrs;
};

export const exportSessionJSON = (session: WSSession): void => {
  downloadFile(
    `vexar-websocket-${session.id}.json`,
    JSON.stringify(
      {
        id: session.id,
        url: session.url,
        host: session.host,
        source: wsSourceOf(session),
        open: session.open,
        openedAt: session.openedAt,
        closedAt: session.closedAt,
        frames: session.frames,
      },
      null,
      2
    ),
    "application/json"
  );
};

export const tryPrettifyJSON = (text: string): { text: string; ok: boolean } => {
  try {
    return { text: JSON.stringify(JSON.parse(text), null, 2), ok: true };
  } catch {
    return { text, ok: false };
  }
};
