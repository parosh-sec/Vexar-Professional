import EditorPaneHeader from "./EditorPaneHeader";
import { useEffect, useMemo, useState } from "react";
import { api, copyText, JwtAttackVariant, JwtToken } from "../lib/api";
import LazyCodeEditor from "./LazyCodeEditor";
import ResizableSplit from "./ResizableSplit";
import Icon from "./Icon";
import SelectMenu from "./SelectMenu";
import { notify } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";
import { prettyJsonText } from "../lib/comparisonJson";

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
    const info: { exp?: string; iat?: string; nbf?: string; expired?: boolean } = {};
    if (obj.exp && typeof obj.exp === "number") {
      const expDate = new Date(obj.exp * 1000);
      info.expired = expDate < new Date();
      info.exp = expDate.toLocaleString();
    }
    if (obj.iat && typeof obj.iat === "number") info.iat = new Date(obj.iat * 1000).toLocaleString();
    if (obj.nbf && typeof obj.nbf === "number") info.nbf = new Date(obj.nbf * 1000).toLocaleString();
    return info;
  } catch {
    return null;
  }
}

interface ClaimChange {
  section: "header" | "payload";
  key: string;
  from: string;
  to: string;
}

/** jsonChanges lists keys whose value differs between the original and the
 *  edited JSON. A parse failure is reported as one synthetic change. */
function jsonChanges(section: "header" | "payload", orig: string, cur: string): ClaimChange[] {
  let o: Record<string, unknown> = {};
  let c: Record<string, unknown> = {};
  try {
    o = orig ? JSON.parse(orig) : {};
  } catch {
    o = {};
  }
  try {
    c = JSON.parse(cur);
  } catch {
    return [{ section, key: "(invalid JSON)", from: "", to: cur.slice(0, 120) }];
  }
  const keys = new Set([...Object.keys(o), ...Object.keys(c)]);
  const out: ClaimChange[] = [];
  for (const k of keys) {
    const a = JSON.stringify(o[k]);
    const b = JSON.stringify(c[k]);
    if (a !== b) {
      out.push({ section, key: k, from: a === undefined ? "(absent)" : a, to: b === undefined ? "(removed)" : b });
    }
  }
  return out;
}

interface JwtSeed {
  seq: number;
  token: string;
  flowId?: number;
}

/** JWT workbench: decode, edit header/claims, re-sign (HMAC) or strip to
 *  "none", and verify against a secret. */
export default function JwtView({ seed, clearSeed }: { seed?: JwtSeed | null; clearSeed?: () => void }) {
  const actions = useWorkbenchActions();
  const [token, setToken] = useState("");
  const [decoded, setDecoded] = useState<JwtToken | null>(null);
  const [headerText, setHeaderText] = useState("");
  const [payloadText, setPayloadText] = useState("");
  const [originalHeaderJson, setOriginalHeaderJson] = useState("");
  const [originalPayloadJson, setOriginalPayloadJson] = useState("");
  const [signedHeader, setSignedHeader] = useState("");
  const [signedPayload, setSignedPayload] = useState("");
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
  const [secTab, setSecTab] = useState<"attacks" | "variants" | "secrets" | "keys">("attacks");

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
      const fmtHdr = prettyJsonText(t.headerJson);
      const fmtPay = prettyJsonText(t.payloadJson);
      setOriginalToken(input);
      setDecoded(t);
      setHeaderText(fmtHdr);
      setPayloadText(fmtPay);
      setOriginalHeaderJson(fmtHdr);
      setOriginalPayloadJson(fmtPay);
      setSignedHeader("");
      setSignedPayload("");
      setVariants([]);
      setCrackedSecret("");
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
      const header = headerText.trim() || decoded?.headerJson || "{}";
      const out = await api.signJWT(header, payloadText, alg, secret);
      setOutput(out);
      setToken(out);
      setSignedHeader(headerText);
      setSignedPayload(payloadText);
      try {
        const fresh = await api.decodeJWT(out);
        setDecoded(fresh);
      } catch {
        /* keep the previous metadata if the generated token cannot be decoded */
      }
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

  const pushTab = (scheme: string, host: string, raw: string, name: string) =>
    actions.sendToRepeater ? actions.sendToRepeater({ raw, scheme, host, name }) : api.repeaterNewTab(scheme, host, raw);

  const loadTokenFromFlow = async () => {
    setErr("");
    const id = Number(sourceFlowId);
    if (!Number.isInteger(id) || id <= 0) {
      setErr("Enter a captured History flow ID.");
      return;
    }
    try {
      const flow = await api.getFlow(id);
      const m = flow.requestRaw.match(/eyJ[\w-]+\.[\w-]+\.[\w-]*/);
      if (!m) {
        setErr(`Flow #${id} contains no JWT.`);
        return;
      }
      setToken(m[0]);
      await decode(m[0]);
      notify(`Loaded JWT from flow #${id}.`, "ok");
    } catch (e: any) {
      setErr(String(e?.message ?? e));
    }
  };

  const queueTestPair = async () => {
    setErr("");
    const id = Number(sourceFlowId);
    if (!Number.isInteger(id) || id <= 0) {
      setErr("Enter a captured History flow ID.");
      return;
    }
    if (!originalToken || !output || originalToken === output) {
      setErr("Decode an original token and generate a changed token first.");
      return;
    }
    try {
      const flow = await api.getFlow(id);
      if (!flow.requestRaw.includes(originalToken)) {
        setErr(`Flow #${id} does not contain the decoded original token.`);
        return;
      }
      const modRaw = flow.requestRaw.split(originalToken).join(output);
      await pushTab(flow.scheme, flow.host, flow.requestRaw, "JWT Baseline");
      await pushTab(flow.scheme, flow.host, modRaw, "JWT Modified");
      notify("Created baseline and modified JWT requests in Repeater. Send both and compare authorization behavior.", "ok");
    } catch (e: any) {
      setErr(String(e?.message ?? e));
    }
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
      await pushTab(flow.scheme, flow.host, flow.requestRaw, "JWT Baseline");
      for (const v of variants) {
        await pushTab(flow.scheme, flow.host, flow.requestRaw.split(originalToken).join(v.token), `JWT ${v.name || v.alg || "Variant"}`);
      }
      notify(`Created baseline + ${variants.length} variant tabs in Repeater.`, "ok");
    } catch (e: any) {
      setErr(String(e?.message ?? e));
    }
  };

  const sendVariantToRepeater = async (v: JwtAttackVariant) => {
    setErr("");
    const id = Number(sourceFlowId);
    if (!Number.isInteger(id) || id <= 0) {
      setErr("Enter a captured History flow ID to send a variant to Repeater.");
      return;
    }
    if (!originalToken) {
      setErr("Decode the original token first.");
      return;
    }
    try {
      const flow = await api.getFlow(id);
      if (!flow.requestRaw.includes(originalToken)) {
        setErr(`Flow #${id} does not contain the original token.`);
        return;
      }
      await pushTab(flow.scheme, flow.host, flow.requestRaw.split(originalToken).join(v.token), `JWT ${v.name || v.alg || "Variant"}`);
      notify(`Sent "${v.name}" to Repeater.`, "ok");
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
  const loaded = decoded !== null;

  const changes = useMemo(() => {
    if (!decoded) return [] as ClaimChange[];
    return [...jsonChanges("header", originalHeaderJson, headerText), ...jsonChanges("payload", originalPayloadJson, payloadText)];
  }, [decoded, originalHeaderJson, originalPayloadJson, headerText, payloadText]);

  const resigned = output !== "" && headerText === signedHeader && payloadText === signedPayload;
  const signatureStatus = resigned
    ? `re-signed (${alg})`
    : changes.length > 0
      ? "stale - edited after signing"
      : decoded?.unsigned
        ? "unsigned token"
        : "unmodified";

  const tokenEditor = (
    <>
      <div className="toolbar">
        <b>Encoded Token</b>
        <span className="grow" />
        <button
          onClick={() => {
            const sample =
              "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyLCJleHAiOjE5MTYyMzkwMjJ9.4AcgsFfU0pYj7K_2a5kG6kY-wS7r6q0v1p3l9k4s8d8";
            setToken(sample);
            void decode(sample);
          }}
          title="Load sample JWT"
        >
          Sample
        </button>
        <button
          onClick={() => {
            setToken("");
            setDecoded(null);
            setHeaderText("");
            setPayloadText("");
            setOriginalHeaderJson("");
            setOriginalPayloadJson("");
            setOriginalToken("");
            setSignedHeader("");
            setSignedPayload("");
            setOutput("");
            setVerdict("");
            setVariants([]);
            setCrackedSecret("");
            setErr("");
          }}
          disabled={!token}
        >
          Clear
        </button>
      </div>
      <div className="f1 df mh140">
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
    </>
  );

  const flowRow = (
    <div className="row wrap g6">
      <input
        type="number"
        min="1"
        aria-label="Captured flow ID for JWT test"
        placeholder="History flow #"
        style={{ width: 120 }}
        value={sourceFlowId}
        onChange={(e) => setSourceFlowId(e.target.value)}
      />
      <button disabled={!sourceFlowId} onClick={() => void loadTokenFromFlow()} title="Extract the first JWT from this flow's request">
        Load Token from Flow
      </button>
      <button disabled={!output || !originalToken} onClick={queueTestPair} title="Clone baseline + modified requests into Repeater">
        Create Test Pair in Repeater
      </button>
    </div>
  );

  if (!loaded) {
    return (
      <div className="split-v h100">
        <div className="toolbar g8">
          <Icon name="key" size={14} />
          <b>JWT Workbench</b>
          <span className="dim">Decode, edit claims, re-sign, and verify signatures</span>
        </div>
        {err && <div className="err-text" style={{ padding: "4px 12px" }}>{err}</div>}
        <div className="f1 ovy" style={{ display: "flex", justifyContent: "center", alignItems: "center", padding: 24 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 12, width: "min(980px, 100%)", height: "100%", minHeight: 340 }}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 4, paddingTop: 8 }}>
              <Icon name="key" size={26} />
              <b className="fs14">Paste a JWT to get started</b>
              <span className="dim fs12">Decode, edit the header and claims, re-sign, and verify - all offline.</span>
            </div>
            <div className="split-v f1 bdr" style={{ borderRadius: 8, overflow: "hidden", minHeight: 220 }}>
              {tokenEditor}
            </div>
            {flowRow}
            <div className="row g6">
              <span className="grow" />
              <button className="primary" onClick={() => void decode()} disabled={!token.trim() || !!busy}>
                {busy === "decode" ? "Decoding…" : "Decode Token"}
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="split-v h100">
      <div className="toolbar g8">
        <Icon name="key" size={14} />
        <b>JWT Workbench</b>
        <span className="dim">Decode, edit claims, re-sign, and verify signatures</span>
        <span className="grow" />
        <button className="primary" onClick={() => void decode()} disabled={!token.trim() || !!busy}>
          {busy === "decode" ? "Decoding…" : "Decode Token"}
        </button>
      </div>

      {err && <div className="err-text" style={{ padding: "4px 12px" }}>{err}</div>}

      <ResizableSplit
        direction="horizontal"
        storageKey="jwt.main"
        initialSize={46}
        minSize={30}
        maxSize={70}
        first={
          <div className="split-v wh100" style={{ overflowY: "auto" }}>
            <div className="split-v" style={{ height: 190, minHeight: 130, flexShrink: 0, borderBottom: "1px solid var(--border)" }}>
              {tokenEditor}
            </div>
            <div style={{ display: "grid", gap: 8, padding: 10 }}>
              <div className="row wrap g6">
                <label className="row fs12 g6">
                  <span className="dim">Algorithm:</span>
                  <SelectMenu
                    ariaLabel="JWT signing algorithm"
                    value={alg}
                    onChange={(next) => {
                      setAlg(next);
                      try {
                        const hdr = JSON.parse(headerText || "{}");
                        hdr.alg = next;
                        setHeaderText(JSON.stringify(hdr, null, 2));
                      } catch {
                        setHeaderText(JSON.stringify({ alg: next, typ: "JWT" }, null, 2));
                      }
                    }}
                    options={[
                      { value: "HS256", label: "HS256 (HMAC SHA-256)" },
                      { value: "HS384", label: "HS384 (HMAC SHA-384)" },
                      { value: "HS512", label: "HS512 (HMAC SHA-512)" },
                      { value: "RS256", label: "RS256 (RSA PKCS#1 SHA-256)" },
                      { value: "PS256", label: "PS256 (RSA-PSS SHA-256)" },
                      { value: "ES256", label: "ES256 (ECDSA P-256)" },
                      { value: "EdDSA", label: "EdDSA (Ed25519)" },
                      { value: "none", label: "none (unsigned attack)" },
                    ]}
                  />
                </label>
                {alg.startsWith("HS") || alg === "none" ? (
                  <input className="grow" style={{ minWidth: 180 }} type="password" placeholder="HMAC Secret Key (e.g. secret123)" value={secret} onChange={(e) => setSecret(e.target.value)} />
                ) : (
                  <textarea className="pane mono fs11 p6 grow" rows={3} style={{ minWidth: 200, resize: "vertical" }} placeholder={`PEM Private Key (to Sign ${alg}) or Public Key (to Verify)`} value={secret} onChange={(e) => setSecret(e.target.value)} />
                )}
                <button className="primary" onClick={sign} disabled={!payloadText || !!busy}>{busy === "sign" ? "Signing…" : "Sign"}</button>
                <button onClick={verify} disabled={!token.trim() || !!busy}>{busy === "verify" ? "Verifying…" : "Verify"}</button>
              </div>
              {verdict && (
                <div className="row" style={{ padding: "6px 10px", borderRadius: 6, background: verdict.startsWith("signature valid") ? "var(--ok-subtle)" : "var(--err-subtle)", color: verdict.startsWith("signature valid") ? "var(--ok)" : "var(--err)", fontWeight: 700, fontSize: 12 }}>
                  <Icon name={verdict.startsWith("signature valid") ? "check" : "alert"} size={14} />
                  <span>{verdict}</span>
                </div>
              )}
              {output && (
                <div className="split-v msg bdr" style={{ borderRadius: 6, maxHeight: 140 }}>
                  <EditorPaneHeader title="Generated token">
                    <button className="icon-btn" onClick={copyOut} title="Copy generated token">
                      <Icon name="copy" size={13} />
                      <span className="fs11">{copied ? "Copied!" : "Copy"}</span>
                    </button>
                  </EditorPaneHeader>
                  <pre className="m0 p8 fs12 wb-all pre-wrap" style={{ color: "var(--fg)", overflow: "auto" }}>{output}</pre>
                </div>
              )}
              {flowRow}
            </div>
          </div>
        }
        second={
          <div className="split-v wh100" style={{ minHeight: 0 }}>
            <ResizableSplit
              direction="vertical"
              storageKey="jwt.right.split"
              initialSize={52}
              minSize={28}
              maxSize={78}
              first={
                <div className="split-v wh100" style={{ minHeight: 0 }}>
                  <div className="f1" style={{ minHeight: 120 }}>
                    <ResizableSplit
                      direction="vertical"
                      storageKey="jwt.editors"
                      initialSize={42}
                      minSize={24}
                      maxSize={75}
                      first={
                        <div className="split-v wh100">
                          <div className="toolbar bg-e2">
                            <b>Header (Editable)</b>
                            <span className="pill acc-pill">{decoded.alg} {decoded.unsigned ? "(Unsigned)" : "(Signed)"}</span>
                            {typeof decoded.header?.typ === "string" && <span className="pill fs10">typ: {String(decoded.header.typ)}</span>}
                            {decoded.header?.kid !== undefined && <span className="pill fs10">kid: {String(decoded.header.kid)}</span>}
                            <span className="grow" />
                            <button
                              className="fs11"
                              disabled={!decoded}
                              onClick={() => {
                                const targetHdr = originalHeaderJson || decoded.headerJson;
                                setHeaderText(targetHdr);
                                try {
                                  const parsed = JSON.parse(targetHdr);
                                  if (typeof parsed?.alg === "string") setAlg(parsed.alg);
                                } catch {}
                              }}
                            >
                              Reset
                            </button>
                          </div>
                          <div className="f1 df">
                            <LazyCodeEditor
                              value={headerText}
                              language="json"
                              editable
                              editLineEndings="lf"
                              wordWrap
                              ariaLabel="JWT Header JSON"
                              onChange={(nextHdr) => {
                                setHeaderText(nextHdr);
                                try {
                                  const parsed = JSON.parse(nextHdr);
                                  if (typeof parsed?.alg === "string" && parsed.alg) setAlg(parsed.alg);
                                } catch {}
                              }}
                            />
                          </div>
                        </div>
                      }
                      second={
                        <div className="split-v wh100">
                          <div className="toolbar bg-e2 bt">
                            <b>Payload Claims (Editable)</b>
                            <span className="grow" />
                            {claims?.exp && <span className={`pill fs10 ${claims.expired ? "err-text" : "ok-text"}`}>{claims.expired ? "EXPIRED" : "VALID"} until {claims.exp}</span>}
                          </div>
                          <div className="f1 df">
                            <LazyCodeEditor value={payloadText} language="json" editable editLineEndings="lf" wordWrap ariaLabel="JWT Payload Claims JSON" onChange={setPayloadText} />
                          </div>
                        </div>
                      }
                    />
                  </div>
                  <div className="row wrap g8 fs11" style={{ padding: "4px 8px", borderTop: "1px solid var(--border)", alignItems: "center", flexShrink: 0 }}>
                    <b>Original vs Modified</b>
                    <span className={`pill fs10 ${changes.length ? "err-text" : "dim"}`}>{changes.length} change(s)</span>
                    <span className={`pill fs10 ${resigned ? "ok-text" : changes.length ? "err-text" : "dim"}`}>signature: {signatureStatus}</span>
                    {changes.slice(0, 4).map((c, i) => (
                      <span key={i} className="mono fs105">
                        <span className="dim">{c.key}:</span> <span className="err-text" style={{ textDecoration: "line-through" }}>{c.from}</span> → <span className="ok-text">{c.to}</span>
                      </span>
                    ))}
                    {changes.length > 4 && <span className="dim fs105">+{changes.length - 4} more</span>}
                  </div>
                </div>
              }
              second={
                <div className="split-v wh100" style={{ minHeight: 0, borderTop: "1px solid var(--border)" }}>
                  <div className="toolbar g4" style={{ flexShrink: 0 }}>
                    <b className="fs12">Security Testing</b>
                    <span className="grow" />
                    {([["attacks", "Attacks"], ["variants", `Variants${variants.length ? ` (${variants.length})` : ""}`], ["secrets", "Weak Secrets"], ["keys", "Key Material"]] as const).map(([id, label]) => (
                      <button
                        key={id}
                        className="fs11"
                        aria-pressed={secTab === id}
                        onClick={() => setSecTab(id)}
                        style={secTab === id ? { background: "var(--acc-subtle, var(--bg-e2))", color: "var(--acc)", borderColor: "var(--acc)" } : undefined}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <div className="f1 p8" style={{ minHeight: 0, overflowY: "auto" }}>
                    {secTab === "attacks" && (
                      <div style={{ display: "grid", gap: 8 }}>
                        <span className="dim fs11">Mutate the decoded token into common JWT attacks (alg none, empty secret, kid traversal, key confusion) and push them into Repeater.</span>
                        <div className="row wrap g6" style={{ alignItems: "center" }}>
                          <button onClick={generateAttackVariants} disabled={!token.trim() || !!busy}>{busy === "variants" ? "Generating…" : "Generate Test Variants"}</button>
                          <button
                            onClick={sendVariantsToRepeater}
                            disabled={!variants.length || !sourceFlowId}
                            title={!sourceFlowId ? "Enter a History flow # and Load Token from Flow first to clone into Repeater" : "Send all generated attack variants to Repeater"}
                          >
                            Send All Variants to Repeater
                          </button>
                          {!sourceFlowId && <span className="dim fs11">Load a History flow # on the left to clone variants into Repeater.</span>}
                        </div>
                      </div>
                    )}
                    {secTab === "variants" && (
                      <div style={{ display: "grid", gap: 6 }}>
                        {variants.length === 0 ? <span className="dim fs11">No variants yet - generate them from the Attacks tab.</span> :
                          variants.map((v, i) => (
                            <div key={i} className="pane p8 bdr" style={{ borderRadius: 6 }}>
                              <div className="row g8 mb4 wrap">
                                <strong className="fs12">{v.name}</strong>
                                <span className="pill fs10">{v.alg}</span>
                                <span className="dim fs11">{v.description}</span>
                                <span className="grow" />
                                <button className="fs11" onClick={() => { setToken(v.token); setOutput(v.token); void decode(v.token); }}>Use</button>
                                <button className="fs11" onClick={() => void copyText(v.token).then((ok) => ok && notify(`Copied ${v.name}`, "ok"))}>Copy</button>
                                <button className="fs11" onClick={() => void sendVariantToRepeater(v)} disabled={!sourceFlowId} title={!sourceFlowId ? "Load a History flow # first" : undefined}>Send to Repeater</button>
                              </div>
                              <div className="mono dim fs105 wb-all">{v.token}</div>
                            </div>
                          ))}
                      </div>
                    )}
                    {secTab === "secrets" && (
                      <div style={{ display: "grid", gap: 6 }}>
                        <span className="dim fs11">Test candidate HMAC secrets against the current token. A hit is a confirmable weak-key finding.</span>
                        <textarea className="pane mono fs11 p6" rows={3} style={{ resize: "vertical" }} placeholder="One candidate HMAC secret per line" value={secretListText} onChange={(e) => setSecretListText(e.target.value)} />
                        <div className="row wrap g6">
                          <button onClick={auditSecretWordlist} disabled={!token.trim() || !!busy}>{busy === "crack" ? "Checking…" : "Audit HMAC Secrets"}</button>
                          {crackedSecret !== null && <span className="pill" style={{ background: "var(--warn-subtle, var(--err-subtle))", color: "var(--warn, var(--err))" }}>Matched: <code className="mono">{crackedSecret}</code></span>}
                        </div>
                      </div>
                    )}
                    {secTab === "keys" && (
                      <div style={{ display: "grid", gap: 6 }}>
                        <span className="dim fs11">Public key material for key-confusion variants and offline verification.</span>
                        <textarea className="pane mono fs11 p6" rows={3} style={{ resize: "vertical" }} placeholder="RSA/ECDSA Public Key PEM or JWK/JWKS JSON" value={publicPEM} onChange={(e) => setPublicPEM(e.target.value)} />
                        <div className="row g6">
                          <button onClick={async () => {
                            try {
                              const pems = await api.parseJWKSToPEM(publicPEM);
                              if (pems.length > 0) { setPublicPEM(pems[0]); notify(`Converted ${pems.length} JWK(s) to PKIX PEM.`, "ok"); }
                            } catch (e: any) { notify(String(e?.message ?? e), "error"); }
                          }} disabled={!publicPEM.trim()}>JWK/JWKS to PEM</button>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              }
            />
          </div>
        }
      />
    </div>
  );
}
