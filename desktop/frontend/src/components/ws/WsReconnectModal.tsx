import { useEffect, useState } from "react";
import { api } from "../../lib/api";
import { runToast } from "../../lib/toast";
import { parseHeaderText } from "./wsHelpers";

export interface WsReconnectSeed {
  title: string;
  url: string;
  subprotocol: string;
  headersText: string;
  /** Optional callback invoked with the newly created session ID after connecting. */
  onConnected?: (newSessionId: number) => void;
}

interface Props {
  seed: WsReconnectSeed | null;
  onClose: () => void;
  onConnected: (newSessionId: number) => void;
}

/**
 * Dialog for opening a direct WebSocket connection or cloning/reconnecting an
 * existing session with editable Origin, Cookie, Authorization, and subprotocol.
 */
export default function WsReconnectModal({ seed, onClose, onConnected }: Props) {
  const [url, setUrl] = useState("");
  const [subprotocol, setSubprotocol] = useState("");
  const [headersText, setHeadersText] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (seed) {
      setUrl(seed.url);
      setSubprotocol(seed.subprotocol);
      setHeadersText(seed.headersText);
    }
  }, [seed]);

  if (!seed) return null;

  const submit = async () => {
    const trimmed = url.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    let created: number | null = null;
    await runToast(async () => {
      const hdrs = parseHeaderText(headersText, subprotocol);
      const id = await api.connectWebSocket(trimmed, hdrs);
      created = id;
    });
    setBusy(false);
    if (created !== null) {
      seed.onConnected?.(created);
      onConnected(created);
      onClose();
    }
  };

  return (
    <div
      className="vexar-dialog-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={seed.title}
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="app-dialog modal glass-panel">
        <div className="msg-head row g8 p8-12 bb">
          <b>{seed.title}</b>
          <span className="grow" />
          <button type="button" onClick={onClose} disabled={busy}>
            Close
          </button>
        </div>
        <div className="col g10 p12">
          <label className="field">
            WebSocket Endpoint (ws:// or wss://)
            <input
              className="mono"
              autoFocus
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="wss://target.example/chat"
            />
          </label>
          <label className="field">
            Sec-WebSocket-Protocol (optional)
            <input
              className="mono"
              value={subprotocol}
              onChange={(e) => setSubprotocol(e.target.value)}
              placeholder="e.g. graphql-ws, json"
            />
          </label>
          <label className="field">
            Upgrade Headers (Name: Value per line — leave Cookie blank to use Session Jar)
            <textarea
              className="mono"
              rows={7}
              value={headersText}
              onChange={(e) => setHeadersText(e.target.value)}
              placeholder={"Origin: https://target.example\nCookie: session=...\nAuthorization: Bearer ..."}
            />
          </label>
          <div className="vexar-dialog-actions">
            <button type="button" onClick={onClose} disabled={busy}>
              Cancel
            </button>
            <button type="button" className="primary" onClick={() => void submit()} disabled={!url.trim() || busy}>
              {busy ? "Connecting…" : "Connect"}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
