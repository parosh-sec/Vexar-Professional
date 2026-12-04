import { useEffect, useState } from "react";
import { api, copyText, JwtAttackVariant, JwtToken } from "../lib/api";
import LazyCodeEditor from "./LazyCodeEditor";
import ResizableSplit from "./ResizableSplit";
import EmptyState from "./EmptyState";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";
import { notify } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";

const DEFAULT_SECRET_WORDLIST = [
  "secret",
  "secret123",
  "changeme",
  "password",
  "123456",
  "jwt_secret",
  "supersecret",
  "dev-secret",
  "test",
  "vexar",
].join("\n");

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

interface JwtSeed {
  seq: number;
  token: string;
  flowId?: number;
}

/** JWT workbench: decode, edit the payload, re-sign (HMAC) or strip to
 *  "none", and verify against a secret. */
export default function JwtView({ seed, clearSeed }: { seed?: JwtSeed | null; clearSeed?: () => void }) {
  const actions = useWorkbenchActions();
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
  const [publicPEM, setPublicPEM] = useState("");
  const [variants, setVariants] = useState<JwtAttackVariant[]>([]);
  const [secretListText, setSecretListText] = useState(DEFAULT_SECRET_WORDLIST);
  const [crackedSecret, setCrackedSecret] = useState<string | null>(null);

  useEffect(() => {
    if (!seed) return;
    setToken(seed.token);
    if (seed.flowId && seed.flowId > 0) setSourceFlowId(String(seed.flowId));
    void decode(seed.token);
    clearSeed?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [seed]);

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
      const modRaw = flow.requestRaw.split(originalToken).join(output);
      if (actions.sendToRepeater) {
        actions.sendToRepeater({ raw: flow.requestRaw, scheme: flow.scheme, host: flow.host, name: "JWT Baseline" });
        actions.sendToRepeater({ raw: modRaw, scheme: flow.scheme, host: flow.host, name: "JWT Modified" });
      } else {
        await api.repeaterNewTab(flow.scheme, flow.host, flow.requestRaw);
        await api.repeaterNewTab(flow.scheme, flow.host, modRaw);
      }
      notify("Created baseline and modified JWT requests in Repeater. Send both and compare authorization behavior.", "ok");
    } catch (e: any) { setErr(String(e?.message ?? e)); }
  };

  const generateAttackVariants = async () => {
    const input = token.trim();
    if (!input) return;
    setErr("");
    setBusy("variants");
    try {
      const list = await api.jwtAttackVariants(input, publicPEM.trim());
      setVariants(list);
      notify(`Generated ${list.length} JWT security test variants.`, "ok");
    } catch (e: any) {
      setErr(e?.message ?? String(e));
    } finally {
      setBusy("");
    }
  };

  const sendVariantsToRepeater = async () => {
    const id = Number(sourceFlowId);
    if (!Number.isInteger(id) || id <= 0) {
      setErr("Enter a captured History flow ID to clone variants into Repeater.");
      return;
    }
    if (!originalToken || variants.length === 0) {
      setErr("Decode a token and generate test variants first.");
      return;
    }
    try {
      const flow = await api.getFlow(id);
      if (!flow.requestRaw.includes(originalToken)) {
        setErr(`Flow #${id} does not contain the original token.`);
        return;
      }
      if (actions.sendToRepeater) {
        actions.sendToRepeater({ raw: flow.requestRaw, scheme: flow.scheme, host: flow.host, name: "JWT Baseline" });
        for (const v of variants) {
          actions.sendToRepeater({
            raw: flow.requestRaw.split(originalToken).join(v.token),
            scheme: flow.scheme,
            host: flow.host,
            name: `JWT ${v.name || v.alg || "Variant"}`,
          });
        }
      } else {
        await api.repeaterNewTab(flow.scheme, flow.host, flow.requestRaw);
        for (const v of variants) {
          await api.repeaterNewTab(flow.scheme, flow.host, flow.requestRaw.split(originalToken).join(v.token));
        }
      }
      notify(`Created baseline + ${variants.length} variant tabs in Repeater.`, "ok");
    } catch (e: any) {
      setErr(String(e?.message ?? e));
    }
  };

  const auditSecretWordlist = async () => {
    const input = token.trim();
    if (!input) return;
    const candidates = secretListText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (candidates.length === 0) return;
    setErr("");
    setCrackedSecret(null);
    setBusy("crack");
    try {
      const res = await api.jwtCrackHMAC(input, candidates);
      if (res.found && res.secret !== undefined) {
        setCrackedSecret(res.secret);
        setSecret(res.secret);
        setVerdict(`signature valid for secret "${res.secret}"`);
        notify(`Weak HMAC secret identified: "${res.secret}"`, "warn");
      } else {
        notify(`No match across ${candidates.length} candidate secrets.`, "info");
      }
    } catch (e: any) {
      setErr(e?.message ?? String(e));
    } finally {
      setBusy("");
    }
  };

  const claims = decoded ? parseClaimsInfo(decoded.payloadJson) : null;

  return (
    <div className="split-v">
      <div className="toolbar" style={{ gap: 8 }}>
        <Icon name="key" size={14} />
        <b>JWT Workbench</b>
        <span className="dim">Decode, edit claims, re-sign, and verify signatures</span>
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
            <div style={{ flex: 1, minHeight: 120, display: "flex" }}>
              <LazyCodeEditor
                value={token}
                editable
                language="plain"
                wordWrap
                editLineEndings="lf"
                ariaLabel="JWT token"
                placeholder="Paste a JWT (header.payload.signature) here…"
                onChange={setToken}
              />
            </div>

            <div className="toolbar" style={{ flexDirection: "column", alignItems: "stretch", gap: 8, padding: 10, background: "var(--bg-elev-2)", borderTop: "1px solid var(--border)" }}>
              <div className="row" style={{ gap: 8 }}>
                <label className="row" style={{ fontSize: 12, gap: 6 }}>
                  <span className="dim">Algorithm:</span>
                  <SelectMenu
                    ariaLabel="JWT signing algorithm"
                    value={alg}
                    onChange={setAlg}
                    options={[
                      { value: "HS256", label: "HS256 (HMAC SHA-256)" },
                      { value: "HS384", label: "HS384 (HMAC SHA-384)" },
                      { value: "HS512", label: "HS512 (HMAC SHA-512)" },
                      { value: "none", label: "none (unsigned attack)" },
                    ]}
                  />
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

              <details style={{ borderTop: "1px solid var(--border)", paddingTop: 6 }}>
                <summary className="dim" style={{ cursor: "pointer", fontSize: 12, fontWeight: 600 }}>
                  Security Test Generator &amp; Weak Secret Audit
                </summary>
                <div className="split-v" style={{ gap: 6, marginTop: 8 }}>
                  <div className="row wrap" style={{ gap: 6 }}>
                    <button onClick={generateAttackVariants} disabled={!token.trim() || !!busy}>
                      {busy === "variants" ? "Generating…" : "Generate Test Variants"}
                    </button>
                    <button onClick={sendVariantsToRepeater} disabled={!variants.length || !originalToken}>
                      Send All Variants to Repeater
                    </button>
                    <button onClick={auditSecretWordlist} disabled={!token.trim() || !!busy}>
                      {busy === "crack" ? "Checking…" : "Audit HMAC Secrets"}
                    </button>
                    <button
                      disabled={!publicPEM.trim()}
                      onClick={async () => {
                        try {
                          const pems = await api.parseJWKSToPEM(publicPEM);
                          if (pems.length > 0) {
                            setPublicPEM(pems[0]);
                            notify(`Converted ${pems.length} JWK(s) to PKIX PEM.`, "ok");
                          }
                        } catch (e: any) {
                          notify(String(e?.message ?? e), "error");
                        }
                      }}
                    >
                      JWK/JWKS to PEM
                    </button>
                  </div>
                  {crackedSecret !== null && (
                    <div className="pill" style={{ background: "var(--warn-subtle, var(--err-subtle))", color: "var(--warn, var(--err))", alignSelf: "flex-start" }}>
                      Matched HMAC secret: <code className="mono">{crackedSecret}</code>
                    </div>
                  )}
                  <textarea
                    className="pane mono"
                    rows={3}
                    placeholder="Optional RSA/ECDSA Public Key PEM or JWK/JWKS JSON (click 'JWK/JWKS to PEM' above)"
                    value={publicPEM}
                    onChange={(e) => setPublicPEM(e.target.value)}
                    style={{ fontSize: 11, padding: 6 }}
                  />
                  <textarea
                    className="pane mono"
                    rows={3}
                    placeholder="One candidate HMAC secret per line"
                    value={secretListText}
                    onChange={(e) => setSecretListText(e.target.value)}
                    style={{ fontSize: 11, padding: 6 }}
                  />
                </div>
              </details>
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
              <div style={{ flex: 1, minHeight: 180, display: "flex", border: "1px solid var(--border)", borderRadius: 4, overflow: "hidden" }}>
                <LazyCodeEditor
                  value={payloadText}
                  language="json"
                  editable
                  editLineEndings="lf"
                  wordWrap
                  ariaLabel="JWT Payload Claims JSON"
                  onChange={setPayloadText}
                />
              </div>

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

              {variants.length > 0 && (
                <div className="split-v msg" style={{ borderTop: "1px solid var(--border)" }}>
                  <div className="msg-head row">
                    <span>JWT Security Test Variants ({variants.length})</span>
                  </div>
                  <div className="split-v" style={{ gap: 6, padding: 8 }}>
                    {variants.map((v, i) => (
                      <div key={i} className="pane" style={{ padding: 8, border: "1px solid var(--border)", borderRadius: 6 }}>
                        <div className="row" style={{ gap: 8, marginBottom: 4 }}>
                          <strong style={{ fontSize: 12 }}>{v.name}</strong>
                          <span className="pill" style={{ fontSize: 10 }}>{v.alg}</span>
                          <span className="dim" style={{ fontSize: 11 }}>{v.description}</span>
                          <span className="grow" />
                          <button onClick={() => { setOutput(v.token); setToken(v.token); }}>Use</button>
                          <button onClick={() => void copyText(v.token).then((ok) => ok && notify(`Copied ${v.name}`, "ok"))}>Copy</button>
                        </div>
                        <div className="mono dim" style={{ fontSize: 10.5, wordBreak: "break-all" }}>{v.token}</div>
                      </div>
                    ))}
                  </div>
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
