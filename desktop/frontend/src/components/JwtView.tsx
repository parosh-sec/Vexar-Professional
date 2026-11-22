import { useState } from "react";
import { api, copyText, JwtToken } from "../lib/api";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import { notify } from "../lib/toast";

function parseClaimsInfo(payloadJson: string) {
  try {
    const obj = JSON.parse(payloadJson);
    const info: { exp?: string; iat?: string; expired?: boolean } = {};
    if (obj.exp && typeof obj.exp === "number") {
      const expDate = new Date(obj.exp * 1000);
      const now = new Date();
      info.expired = expDate < now;
      info.exp = expDate.toLocaleString();
    }
    if (obj.iat && typeof obj.iat === "number") {
      info.iat = new Date(obj.iat * 1000).toLocaleString();
    }
    return info;
  } catch {
    return null;
  }
}

/** JWT workbench: decode, edit the payload, re-sign (HMAC) or strip to
 *  "none", and verify against a secret. */
export default function JwtView() {
  const [token, setToken] = useState("");
  const [decoded, setDecoded] = useState<JwtToken | null>(null);
  const [payloadText, setPayloadText] = useState("");
  const [alg, setAlg] = useState("HS256");
  const [secret, setSecret] = useState("");
  const [output, setOutput] = useState("");
  const [verdict, setVerdict] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState("");
  const [copied, setCopied] = useState(false);
  const [originalToken, setOriginalToken] = useState("");
  const [sourceFlowId, setSourceFlowId] = useState("");

  const decode = async (raw?: string) => {
    const input = (raw ?? token).trim();
    setErr("");
    setVerdict("");
    setOutput("");
    setBusy("decode");
    try {
      const t = await api.decodeJWT(input);
      setOriginalToken(input);
      setDecoded(t);
      setPayloadText(t.payloadJson);
      setAlg(t.alg);
      notify("Token decoded.", "ok");
    } catch (e: any) {
      setDecoded(null);
      setErr(e?.message ?? String(e));
      notify(`Decode error: ${e?.message ?? e}`, "error");
    } finally {
      setBusy("");
    }
  };

  const sign = async () => {
    setErr("");
    setVerdict("");
    setBusy("sign");
    try {
      const header = decoded?.headerJson || "{}";
      const out = await api.signJWT(header, payloadText, alg, secret);
      setOutput(out);
      setToken(out);
      notify("Token signed successfully.", "ok");
    } catch (e: any) {
      setErr(e?.message ?? String(e));
      notify(`Sign failed: ${e?.message ?? e}`, "error");
    } finally {
      setBusy("");
    }
  };

  const verify = async () => {
    setErr("");
    setBusy("verify");
    try {
      const ok = await api.verifyJWT(token.trim(), secret);
      setVerdict(ok ? "signature valid for this secret" : "signature INVALID for this secret");
      notify(ok ? "Signature is valid!" : "Signature is INVALID!", ok ? "ok" : "error");
    } catch (e: any) {
      setErr(e?.message ?? String(e));
      notify(`Verify error: ${e?.message ?? e}`, "error");
    } finally {
      setBusy("");
    }
  };

  const copyOut = async () => {
    if (!output) return;
    if (await copyText(output)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
      notify("Token copied.", "ok");
    } else {
      setErr("Copy failed — select the token manually.");
    }
  };

  const queueTestPair = async () => {
    setErr("");
    const id = Number(sourceFlowId);
    if (!Number.isInteger(id) || id <= 0) { setErr("Enter a captured History flow ID."); return; }
    if (!originalToken || !output || originalToken === output) { setErr("Decode an original token and generate a changed token first."); return; }
    try {
      const flow = await api.getFlow(id);
      if (!flow.requestRaw.includes(originalToken)) { setErr(`Flow #${id} does not contain the decoded original token.`); return; }
      await api.repeaterNewTab(flow.scheme, flow.host, flow.requestRaw);
      await api.repeaterNewTab(flow.scheme, flow.host, flow.requestRaw.split(originalToken).join(output));
      notify("Created baseline and modified JWT requests in Repeater. Send both and compare authorization behavior.", "ok");
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  const claims = decoded ? parseClaimsInfo(decoded.payloadJson) : null;

  return (
    <div className="split-v">
      <div className="toolbar" style={{ gap: 8 }}>
        <Icon name="key" size={14} />
        <b>JWT Workbench</b>
        <span className="dim">decode · edit claims · re-sign · test signature verification</span>
        <span className="grow" />
        <button
          className="primary"
          onClick={() => decode()}
          disabled={!token.trim() || !!busy}
        >
          {busy === "decode" ? "Decoding…" : "Decode Token"}
        </button>
      </div>

      {err && <div className="err-text" style={{ padding: "4px 12px" }}>{err}</div>}

      <ResizableSplit
        direction="horizontal"
        storageKey="jwt.main"
        initialSize={42}
        first={
          <div className="split-v" style={{ width: "100%", height: "100%" }}>
            <div className="toolbar">
              <b>Encoded Token</b>
              <span className="grow" />
              <button
                onClick={() => {
                  const sample =
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE5MTYyMzkwMjJ9.4AcgsFfU0pYj7K_2a5kG6kY-wS7r6q0v1p3l9k4s8d8";
                  setToken(sample);
                  decode(sample);
                }}
                title="Load sample JWT"
              >
                Sample
              </button>
              <button onClick={() => { setToken(""); setDecoded(null); setOutput(""); setVerdict(""); }} disabled={!token}>
                Clear
              </button>
            </div>
            <textarea
              className="pane msg mono"
              style={{ flex: 1, resize: "none", padding: 12 }}
              spellCheck={false}
              aria-label="JWT token"
              placeholder="Paste a JWT (header.payload.signature) here…"
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />

            <div className="toolbar" style={{ flexDirection: "column", alignItems: "stretch", gap: 8, padding: 10, background: "var(--bg-elev-2)", borderTop: "1px solid var(--border)" }}>
              <div className="row" style={{ gap: 8 }}>
                <label className="row" style={{ fontSize: 12 }}>
                  <span className="dim">Algorithm:</span>
                  <select value={alg} onChange={(e) => setAlg(e.target.value)}>
                    <option value="HS256">HS256 (HMAC SHA-256)</option>
                    <option value="HS384">HS384 (HMAC SHA-384)</option>
                    <option value="HS512">HS512 (HMAC SHA-512)</option>
                    <option value="none">none (unsigned attack)</option>
                  </select>
                </label>
              </div>

              <div className="row" style={{ gap: 6 }}>
                <input
                  className="grow"
                  type="password"
                  placeholder="HMAC Secret Key (e.g. secret123)"
                  value={secret}
                  onChange={(e) => setSecret(e.target.value)}
                  style={{ fontSize: 12 }}
                />
                <button
                  className="primary"
                  onClick={sign}
                  disabled={!payloadText || !!busy}
                  title="Sign and generate a new token"
                >
                  {busy === "sign" ? "Signing…" : "Sign"}
                </button>
                <button
                  onClick={verify}
                  disabled={!token.trim() || !!busy}
                  title="Verify token signature against the secret"
                >
                  {busy === "verify" ? "Verifying…" : "Verify"}
                </button>
              </div>

              {verdict && (
                <div
                  className="row"
                  style={{
                    padding: "6px 10px",
                    borderRadius: 6,
                    background: verdict.startsWith("signature valid") ? "var(--ok-subtle)" : "var(--err-subtle)",
                    color: verdict.startsWith("signature valid") ? "var(--ok)" : "var(--err)",
                    fontWeight: 700,
                    fontSize: 12,
                  }}
                >
                  <Icon name={verdict.startsWith("signature valid") ? "check" : "alert"} size={14} />
                  <span>{verdict}</span>
                </div>
              )}
              <div className="row wrap" style={{ gap: 6 }}>
                <input type="number" min="1" aria-label="Captured flow ID for JWT test" placeholder="History flow #" value={sourceFlowId} onChange={(e) => setSourceFlowId(e.target.value)} />
                <button disabled={!output || !originalToken} onClick={queueTestPair}>Create Test Pair in Repeater</button>
                <span className="dim" style={{ fontSize: 11 }}>Compare the original and modified token against the same endpoint.</span>
              </div>
            </div>
          </div>
        }
        second={
          decoded ? (
            <div className="split-v" style={{ width: "100%", height: "100%", overflowY: "auto" }}>
              <div className="toolbar" style={{ background: "var(--bg-elev-2)" }}>
                <b>Decoded Header</b>
                <span className="pill" style={{ background: "var(--accent-subtle)", color: "var(--accent)" }}>
                  {decoded.alg} {decoded.unsigned ? "(Unsigned)" : "(Signed)"}
                </span>
              </div>
              <div className="msg" style={{ maxHeight: 110 }}>
                <pre style={{ margin: 0, padding: 10, fontSize: 12 }}>{decoded.headerJson}</pre>
              </div>

              <div className="toolbar" style={{ background: "var(--bg-elev-2)", borderTop: "1px solid var(--border)" }}>
                <b>Payload Claims (Editable)</b>
                <span className="grow" />
                {claims?.exp && (
                  <span className={`pill ${claims.expired ? "err-text" : "ok-text"}`} style={{ fontSize: 10 }}>
                    {claims.expired ? "EXPIRED" : "VALID"} until {claims.exp}
                  </span>
                )}
              </div>
              <textarea
                className="pane msg mono"
                style={{ flex: 1, minHeight: 180, resize: "none", padding: 10 }}
                spellCheck={false}
                value={payloadText}
                onChange={(e) => setPayloadText(e.target.value)}
              />

              {output && (
                <div className="split-v msg" style={{ maxHeight: 120, borderTop: "1px solid var(--border)" }}>
                  <div className="msg-head row">
                    <span>Generated Token</span>
                    <span className="grow" />
                    <button className="icon-btn" onClick={copyOut} title="Copy generated token">
                      <Icon name="copy" size={13} />
                      <span style={{ fontSize: 11 }}>{copied ? "Copied!" : "Copy"}</span>
                    </button>
                  </div>
                  <pre style={{ margin: 0, padding: 8, fontSize: 11, wordBreak: "break-all", whiteSpace: "pre-wrap" }}>
                    {output}
                  </pre>
                </div>
              )}
            </div>
          ) : (
            <EmptyState icon="key" title="Paste a JWT on the left">
              Paste or type a JSON Web Token on the left and click Decode to view and manipulate its headers, claims, and signature.
            </EmptyState>
          )
        }
      />
    </div>
  );
}
