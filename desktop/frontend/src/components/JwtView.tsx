import { useEffect, useMemo, useRef, useState } from "react";
import { api, copyText, JwtAttackVariant, JwtToken } from "../lib/api";
import { prettyJsonText } from "../lib/comparisonJson";
import { notify, runToast } from "../lib/toast";
import { useWorkbenchActions } from "../lib/workbenchActions";
import EditorPaneHeader from "./EditorPaneHeader";
import Icon from "./Icon";
import LazyCodeEditor from "./LazyCodeEditor";
import ResizableSplit from "./ResizableSplit";
import SelectMenu from "./SelectMenu";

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
    const info: { exp?: string; iat?: string; nbf?: string; expired?: boolean; notYetValid?: boolean } = {};
    const now = new Date();
    if (obj.exp && typeof obj.exp === "number") {
      const expDate = new Date(obj.exp * 1000);
      info.expired = expDate < now;
      info.exp = expDate.toLocaleString();
    }
    if (obj.iat && typeof obj.iat === "number") info.iat = new Date(obj.iat * 1000).toLocaleString();
    if (obj.nbf && typeof obj.nbf === "number") {
      const nbfDate = new Date(obj.nbf * 1000);
      info.notYetValid = nbfDate > now;
      info.nbf = nbfDate.toLocaleString();
    }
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
      out.push({
        section,
        key: k,
        from: a === undefined ? "(absent)" : a,
        to: b === undefined ? "(removed)" : b,
      });
    }
  }
  return out;
}

interface JwtSeed {
  seq: number;
  token: string;
  flowId?: number;
}

export default function JwtView({
  seed,
  clearSeed,
}: {
  seed?: JwtSeed | null;
  clearSeed?: () => void;
}) {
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
  const copiedTimerRef = useRef<number | null>(null);
  const wordlistInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
    };
  }, []);

  useEffect(() => {
    if (!seed) return;
    setToken(seed.token);
    if (seed.flowId && seed.flowId > 0) setSourceFlowId(String(seed.flowId));
    void decode(seed.token);
    clearSeed?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [seed]);

  const runJwt = async (tag: string, fn: () => Promise<void>) => {
    setErr("");
    setBusy(tag);
    try {
      await fn();
    } catch (e: unknown) {
      const msg = e instanceof Error ? e.message : String(e);
      setErr(msg);
      notify(msg, "error");
    } finally {
      setBusy("");
    }
  };

  const decode = (raw?: string) =>
    runJwt("decode", async () => {
      const input = (raw ?? token).trim();
      setVerdict("");
      setOutput("");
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
        setCrackedSecret(null);
        setAlg(t.alg);
        notify("Token decoded.", "ok");
      } catch (e) {
        setDecoded(null);
        throw e;
      }
    });

  // Preview a variant without overwriting originalToken or clearing other variants.
  const useVariant = (v: JwtAttackVariant) =>
    runJwt("decode", async () => {
      const t = await api.decodeJWT(v.token);
      setToken(v.token);
      setOutput(v.token);
      setDecoded(t);
      const fmtHdr = prettyJsonText(t.headerJson);
      const fmtPay = prettyJsonText(t.payloadJson);
      setHeaderText(fmtHdr);
      setPayloadText(fmtPay);
      setSignedHeader(fmtHdr);
      setSignedPayload(fmtPay);
      setAlg(t.alg);
      setVerdict("");
      notify(`Loaded variant "${v.name}" (baseline preserved).`, "ok");
    });

  const sign = () =>
    runJwt("sign", async () => {
      const out = await api.signJWT(
        headerText.trim() || decoded?.headerJson || "{}",
        payloadText,
        alg,
        secret
      );
      setVerdict("");
      setOutput(out);
      setToken(out);
      setSignedHeader(headerText);
      setSignedPayload(payloadText);
      try {
        setDecoded(await api.decodeJWT(out));
      } catch (e: unknown) {
        notify(`Signed token could not be re-decoded: ${e instanceof Error ? e.message : String(e)}`, "warn");
      }
      notify("Token signed successfully.", "ok");
    });

  const verify = () =>
    runJwt("verify", async () => {
      const ok = await api.verifyJWT(token.trim(), secret);
      setVerdict(ok ? "signature valid for this secret" : "signature INVALID for this secret");
      notify(ok ? "Signature is valid!" : "Signature is INVALID!", ok ? "ok" : "error");
    });

  const copyOut = async () => {
    if (!output) return;
    if (await copyText(output)) {
      setCopied(true);
      if (copiedTimerRef.current) window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = window.setTimeout(() => {
        setCopied(false);
        copiedTimerRef.current = null;
      }, 1500);
      notify("Token copied.", "ok");
    } else {
      setErr("Clipboard unavailable — select the token manually.");
    }
  };

  const copyVariant = async (v: JwtAttackVariant) => {
    const ok = await copyText(v.token);
    notify(ok ? `Copied ${v.name}` : "Clipboard unavailable.", ok ? "ok" : "error");
  };

  const pushTab = (scheme: string, host: string, raw: string, name: string) =>
    actions.sendToRepeater
      ? actions.sendToRepeater({ raw, scheme, host, name })
      : api.repeaterNewTab(scheme, host, raw);

  const loadFlowWithToken = async (requireOrig = true) => {
    setErr("");
    const id = Number(sourceFlowId);
    if (!Number.isInteger(id) || id <= 0) {
      setErr("Enter a positive integer History flow ID.");
      return null;
    }
    try {
      const flow = await api.getFlow(id);
      if (requireOrig && (!originalToken || !flow.requestRaw.includes(originalToken))) {
        setErr(`Flow #${id} does not contain the decoded original token.`);
        return null;
      }
      return { id, flow };
    } catch (e: unknown) {
      setErr(e instanceof Error ? e.message : String(e));
      return null;
    }
  };

  const loadTokenFromFlow = async () => {
    const hit = await loadFlowWithToken(false);
    if (!hit) return;
    const m = hit.flow.requestRaw.match(/eyJ[\w-]+\.[\w-]+\.[\w-]*/);
    if (!m) {
      setErr(`Flow #${hit.id} contains no JWT.`);
      return;
    }
    setToken(m[0]);
    await decode(m[0]);
    notify(`Loaded JWT from flow #${hit.id}.`, "ok");
  };

  const queueTestPair = async () => {
    if (!originalToken || !output || originalToken === output) {
      setErr("Decode an original token and generate a changed token first.");
      return;
    }
    const hit = await loadFlowWithToken(true);
    if (!hit) return;
    await pushTab(hit.flow.scheme, hit.flow.host, hit.flow.requestRaw, "JWT Baseline");
    await pushTab(
      hit.flow.scheme,
      hit.flow.host,
      hit.flow.requestRaw.split(originalToken).join(output),
      "JWT Modified"
    );
    notify("Created baseline and modified JWT requests in Repeater.", "ok");
  };

  const generateAttackVariants = () =>
    token.trim()
      ? runJwt("variants", async () => {
          const base = originalToken || token.trim();
          const list = await api.jwtAttackVariants(base, publicPEM.trim());
          setVariants(list);
          notify(`Generated ${list.length} JWT security test variants.`, "ok");
        })
      : Promise.resolve();

  const sendVariantsToRepeater = async () => {
    if (!originalToken || !variants.length) {
      setErr("Decode a token and generate test variants first.");
      return;
    }
    const hit = await loadFlowWithToken(true);
    if (!hit) return;
    await pushTab(hit.flow.scheme, hit.flow.host, hit.flow.requestRaw, "JWT Baseline");
    for (const v of variants) {
      await pushTab(
        hit.flow.scheme,
        hit.flow.host,
        hit.flow.requestRaw.split(originalToken).join(v.token),
        `JWT ${v.name || v.alg || "Variant"}`
      );
    }
    notify(`Created baseline + ${variants.length} variant tabs in Repeater.`, "ok");
  };

  const sendVariantToRepeater = async (v: JwtAttackVariant) => {
    if (!originalToken) {
      setErr("Decode the original token first.");
      return;
    }
    const hit = await loadFlowWithToken(true);
    if (!hit) return;
    await pushTab(
      hit.flow.scheme,
      hit.flow.host,
      hit.flow.requestRaw.split(originalToken).join(v.token),
      `JWT ${v.name || v.alg || "Variant"}`
    );
    notify(`Sent "${v.name}" to Repeater.`, "ok");
  };

  const auditSecretWordlist = async () => {
    const input = token.trim();
    const candidates = secretListText.split(/\r?\n/).map((s) => s.trim());
    if (!input || !candidates.length) return;
    setCrackedSecret(null);
    await runJwt("crack", async () => {
      const res = await api.jwtCrackHMAC(input, candidates);
      if (res.found && res.secret !== undefined) {
        setCrackedSecret(res.secret);
        setSecret(res.secret);
        const label = res.secret === "" ? "(empty string)" : `"${res.secret}"`;
        setVerdict(`signature valid for secret ${label}`);
        notify(`Weak HMAC secret identified: ${label}`, "warn");
      } else {
        notify(`No match across ${candidates.length} candidate secrets.`, "info");
      }
    });
  };

  const handleLoadWordlistFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result : "";
      if (text) {
        setSecretListText(text);
        const count = text.split(/\r?\n/).filter((l) => l.length > 0).length;
        notify(`Loaded ${count} candidate secrets from ${file.name}.`, "ok");
      }
    };
    reader.onerror = () => notify(`Failed to read ${file.name}.`, "error");
    reader.readAsText(file);
  };

  const syncAlg = (hdr: string) => {
    try {
      const p = JSON.parse(hdr);
      if (typeof p?.alg === "string" && p.alg) setAlg(p.alg);
    } catch {
      // partial JSON while editing
    }
  };

  const resetAll = () => {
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
    setCrackedSecret(null);
    setErr("");
  };

  const claims = decoded ? parseClaimsInfo(payloadText || decoded.payloadJson) : null;
  const loaded = decoded !== null;

  const changes = useMemo(() => {
    if (!decoded) return [] as ClaimChange[];
    return [
      ...jsonChanges("header", originalHeaderJson, headerText),
      ...jsonChanges("payload", originalPayloadJson, payloadText),
    ];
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
          type="button"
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
        <button type="button" onClick={resetAll} disabled={!token}>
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
      <button
        type="button"
        disabled={!sourceFlowId}
        onClick={() => void loadTokenFromFlow()}
        title="Extract the first JWT from this flow's request"
      >
        Load Token from Flow
      </button>
      <button
        type="button"
        disabled={!output || !originalToken}
        onClick={() => void queueTestPair()}
        title="Clone baseline + modified requests into Repeater"
      >
        Create Test Pair in Repeater
      </button>
    </div>
  );

  return (
    <div className="split-v h100">
      <div className="toolbar g8">
        <Icon name="key" size={14} />
        <b>JWT Workbench</b>
        <span className="dim">Decode, edit claims, re-sign, and verify signatures</span>
        {loaded && (
          <>
            <span className="grow" />
            <button
              type="button"
              className="primary"
              onClick={() => void decode()}
              disabled={!token.trim() || !!busy}
            >
              {busy === "decode" ? "Decoding…" : "Decode Token"}
            </button>
          </>
        )}
      </div>

      {err && (
        <div className="sc-alert fs115" role="alert">
          <Icon name="alert" size={13} />
          <span>{err}</span>
          <button type="button" onClick={() => setErr("")}>
            Dismiss
          </button>
        </div>
      )}

      {!loaded ? (
        <div className="f1 df ovy" style={{ justifyContent: "center", alignItems: "center", padding: 24 }}>
          <div className="col g12 h100" style={{ width: "min(980px, 100%)", minHeight: 340 }}>
            <div className="col g4" style={{ alignItems: "center", paddingTop: 8 }}>
              <Icon name="key" size={26} />
              <b className="fs14">Paste a JWT to get started</b>
              <span className="dim fs12">
                Decode, edit the header and claims, re-sign, and verify — all offline.
              </span>
            </div>
            <div className="split-v f1 bdr oh mnh220 br4">{tokenEditor}</div>
            {flowRow}
            <div className="row g6">
              <span className="grow" />
              <button
                type="button"
                className="primary"
                onClick={() => void decode()}
                disabled={!token.trim() || !!busy}
              >
                {busy === "decode" ? "Decoding…" : "Decode Token"}
              </button>
            </div>
          </div>
        </div>
      ) : (
        <ResizableSplit
          direction="horizontal"
          storageKey="jwt.main"
          initialSize={46}
          minSize={30}
          maxSize={70}
          first={
            <div className="split-v wh100 ovy">
              <div className="split-v bb sh0" style={{ height: 190, minHeight: 130 }}>
                {tokenEditor}
              </div>
              <div className="col g8 p10">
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
                        ["HS256", "HS256 (HMAC SHA-256)"],
                        ["HS384", "HS384 (HMAC SHA-384)"],
                        ["HS512", "HS512 (HMAC SHA-512)"],
                        ["RS256", "RS256 (RSA PKCS#1 SHA-256)"],
                        ["PS256", "PS256 (RSA-PSS SHA-256)"],
                        ["ES256", "ES256 (ECDSA P-256)"],
                        ["EdDSA", "EdDSA (Ed25519)"],
                        ["none", "none (unsigned attack)"],
                      ].map(([value, label]) => ({ value, label }))}
                    />
                  </label>
                  {alg.startsWith("HS") || alg === "none" ? (
                    <input
                      className="grow"
                      style={{ minWidth: 180 }}
                      type="password"
                      placeholder="HMAC Secret Key (e.g. secret123)"
                      value={secret}
                      onChange={(e) => setSecret(e.target.value)}
                    />
                  ) : (
                    <textarea
                      className="pane mono fs12 p6 grow"
                      rows={3}
                      style={{ minWidth: 200, resize: "vertical" }}
                      placeholder={`PEM Private Key (to Sign ${alg}) or Public Key (to Verify)`}
                      value={secret}
                      onChange={(e) => setSecret(e.target.value)}
                    />
                  )}
                  <button
                    type="button"
                    className="primary"
                    onClick={() => void sign()}
                    disabled={!payloadText || !!busy}
                  >
                    {busy === "sign" ? "Signing…" : "Sign"}
                  </button>
                  <button
                    type="button"
                    onClick={() => void verify()}
                    disabled={!token.trim() || !!busy}
                  >
                    {busy === "verify" ? "Verifying…" : "Verify"}
                  </button>
                </div>
                {verdict && (
                  <div
                    className="row p6-10 br4 fs12 fw7"
                    style={{
                      background: verdict.startsWith("signature valid")
                        ? "var(--ok-subtle)"
                        : "var(--err-subtle)",
                      color: verdict.startsWith("signature valid") ? "var(--ok)" : "var(--err)",
                    }}
                  >
                    <Icon name={verdict.startsWith("signature valid") ? "check" : "alert"} size={14} />
                    <span>{verdict}</span>
                  </div>
                )}
                {output && (
                  <div className="split-v msg bdr br4" style={{ maxHeight: 140 }}>
                    <EditorPaneHeader title="Generated token">
                      <button type="button" className="icon-btn" onClick={() => void copyOut()} title="Copy generated token">
                        <Icon name="copy" size={13} />
                        <span className="fs11">{copied ? "Copied!" : "Copy"}</span>
                      </button>
                    </EditorPaneHeader>
                    <pre className="m0 p8 fs12 wb-all pre-wrap ova" style={{ color: "var(--fg)" }}>
                      {output}
                    </pre>
                  </div>
                )}
                {flowRow}
              </div>
            </div>
          }
          second={
            <div className="split-v wh100 mw0">
              <ResizableSplit
                direction="vertical"
                storageKey="jwt.right.split"
                initialSize={52}
                minSize={28}
                maxSize={78}
                first={
                  <div className="split-v wh100">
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
                              <span className="pill acc-pill">
                                {decoded.alg} {decoded.unsigned ? "(Unsigned)" : "(Signed)"}
                              </span>
                              {typeof decoded.header?.typ === "string" && (
                                <span className="pill fs10">typ: {String(decoded.header.typ)}</span>
                              )}
                              {decoded.header?.kid !== undefined && (
                                <span className="pill fs10">kid: {String(decoded.header.kid)}</span>
                              )}
                              <span className="grow" />
                              <button
                                type="button"
                                disabled={!decoded}
                                onClick={() => {
                                  const targetHdr = originalHeaderJson || decoded.headerJson;
                                  setHeaderText(targetHdr);
                                  syncAlg(targetHdr);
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
                                  syncAlg(nextHdr);
                                }}
                              />
                            </div>
                          </div>
                        }
                        second={
                          <div className="split-v wh100">
                            <div className="toolbar bg-e2 bt wrap">
                              <b>Payload Claims (Editable)</b>
                              <span className="grow" />
                              {claims?.iat && (
                                <span className="pill fs10 dim" title="Issued At">
                                  iat: {claims.iat}
                                </span>
                              )}
                              {claims?.nbf && (
                                <span
                                  className={`pill fs10 ${claims.notYetValid ? "sc-warn" : "dim"}`}
                                  title="Not Before"
                                >
                                  nbf: {claims.nbf}
                                </span>
                              )}
                              {claims?.exp && (
                                <span
                                  className={`pill fs10 ${claims.expired ? "err-text" : "ok-text"}`}
                                >
                                  {claims.expired ? "EXPIRED" : "VALID"} until {claims.exp}
                                </span>
                              )}
                              <button
                                type="button"
                                disabled={!decoded}
                                onClick={() => setPayloadText(originalPayloadJson || decoded.payloadJson)}
                              >
                                Reset
                              </button>
                            </div>
                            <div className="f1 df">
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
                          </div>
                        }
                      />
                    </div>
                    <div className="row wrap g8 fs12 p4-8 bt sh0">
                      <b>Original vs Modified</b>
                      <span className={`pill fs11 ${changes.length ? "err-text" : "dim"}`}>
                        {changes.length} change(s)
                      </span>
                      <span
                        className={`pill fs11 ${
                          resigned ? "ok-text" : changes.length ? "err-text" : "dim"
                        }`}
                      >
                        signature: {signatureStatus}
                      </span>
                      {changes.slice(0, 4).map((c, i) => (
                        <span key={i} className="mono fs115">
                          <span className="dim">{c.key}:</span>{" "}
                          <span className="err-text" style={{ textDecoration: "line-through" }}>
                            {c.from}
                          </span>{" "}
                          → <span className="ok-text">{c.to}</span>
                        </span>
                      ))}
                      {changes.length > 4 && (
                        <span className="dim fs115">+{changes.length - 4} more</span>
                      )}
                    </div>
                  </div>
                }
                second={
                  <div className="split-v wh100 bt">
                    <div className="toolbar g4 sh0">
                      <b>Security Testing</b>
                      <span className="grow" />
                      {(
                        [
                          ["attacks", "Attacks"],
                          ["variants", `Variants${variants.length ? ` (${variants.length})` : ""}`],
                          ["secrets", "Weak Secrets"],
                          ["keys", "Key Material"],
                        ] as const
                      ).map(([id, label]) => (
                        <button
                          key={id}
                          type="button"
                          className={secTab === id ? "acc-pill" : undefined}
                          aria-pressed={secTab === id}
                          onClick={() => setSecTab(id)}
                          style={secTab === id ? { borderColor: "var(--accent)" } : undefined}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <div className="f1 p8 ovy col">
                      {secTab === "attacks" && (
                        <div className="col g8">
                          <span className="dim fs12">
                            Mutate the decoded token into common JWT attacks (alg none, empty secret,
                            kid traversal, key confusion) and push them into Repeater.
                          </span>
                          <div className="row wrap g6">
                            <button
                              type="button"
                              onClick={() => void generateAttackVariants()}
                              disabled={!token.trim() || !!busy}
                            >
                              {busy === "variants" ? "Generating…" : "Generate Test Variants"}
                            </button>
                            <button
                              type="button"
                              onClick={() => void sendVariantsToRepeater()}
                              disabled={!variants.length || !sourceFlowId}
                              title={
                                !sourceFlowId
                                  ? "Enter a History flow # and Load Token from Flow first to clone into Repeater"
                                  : "Send all generated attack variants to Repeater"
                              }
                            >
                              Send All Variants to Repeater
                            </button>
                            {!sourceFlowId && (
                              <span className="dim fs115">
                                Load a History flow # on the left to clone variants into Repeater.
                              </span>
                            )}
                          </div>
                        </div>
                      )}
                      {secTab === "variants" && (
                        <div className="col g6">
                          {!variants.length ? (
                            <span className="dim fs12">
                              No variants yet — generate them from the Attacks tab.
                            </span>
                          ) : (
                            variants.map((v, i) => (
                              <div key={i} className="p8 bdr br4">
                                <div className="row g8 mb4 wrap">
                                  <strong className="fs12">{v.name}</strong>
                                  <span className="pill fs11">{v.alg}</span>
                                  <span className="dim fs115">{v.description}</span>
                                  <span className="grow" />
                                  <button type="button" onClick={() => void useVariant(v)}>
                                    Use
                                  </button>
                                  <button type="button" onClick={() => void copyVariant(v)}>
                                    Copy
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => void sendVariantToRepeater(v)}
                                    disabled={!sourceFlowId}
                                    title={!sourceFlowId ? "Load a History flow # first" : undefined}
                                  >
                                    Send to Repeater
                                  </button>
                                </div>
                                <div className="mono dim fs115 wb-all">{v.token}</div>
                              </div>
                            ))
                          )}
                        </div>
                      )}
                      {secTab === "secrets" && (
                        <div className="col g6 f1 mw0" style={{ minHeight: 0 }}>
                          <span className="dim fs12">
                            Test candidate HMAC secrets against the current token (blank lines are
                            tested as empty secret). A hit is a confirmable weak-key finding.
                          </span>
                          <textarea
                            className="f1 mono fs12 p6"
                            style={{ minHeight: 90, resize: "vertical" }}
                            placeholder="One candidate HMAC secret per line"
                            value={secretListText}
                            onChange={(e) => setSecretListText(e.target.value)}
                          />
                          <div className="row wrap g6 sh0">
                            <button
                              type="button"
                              onClick={() => void auditSecretWordlist()}
                              disabled={!token.trim() || !!busy}
                            >
                              {busy === "crack" ? "Checking…" : "Audit HMAC Secrets"}
                            </button>
                            <input
                              ref={wordlistInputRef}
                              type="file"
                              accept=".txt,.lst,text/plain"
                              hidden
                              onChange={handleLoadWordlistFile}
                            />
                            <button
                              type="button"
                              onClick={() => wordlistInputRef.current?.click()}
                            >
                              Load Wordlist…
                            </button>
                            {crackedSecret !== null && (
                              <span
                                className="pill"
                                style={{
                                  background: "var(--warn-subtle, var(--err-subtle))",
                                  color: "var(--warn, var(--err))",
                                }}
                              >
                                Matched:{" "}
                                <code className="mono">
                                  {crackedSecret === "" ? "(empty string)" : crackedSecret}
                                </code>
                              </span>
                            )}
                          </div>
                        </div>
                      )}
                      {secTab === "keys" && (
                        <div className="col g6 f1 mw0" style={{ minHeight: 0 }}>
                          <span className="dim fs12">
                            Public key material for key-confusion variants and offline verification.
                          </span>
                          <textarea
                            className="f1 mono fs12 p6"
                            style={{ minHeight: 90, resize: "vertical" }}
                            placeholder="RSA/ECDSA Public Key PEM or JWK/JWKS JSON"
                            value={publicPEM}
                            onChange={(e) => setPublicPEM(e.target.value)}
                          />
                          <div className="row wrap g6 sh0">
                            <button
                              type="button"
                              onClick={() =>
                                void runToast(async () => {
                                  const pems = await api.parseJWKSToPEM(publicPEM);
                                  if (pems.length > 0) {
                                    setPublicPEM(pems.join("\n\n"));
                                    notify(`Converted ${pems.length} JWK(s) to PKIX PEM.`, "ok");
                                  }
                                })
                              }
                              disabled={!publicPEM.trim()}
                            >
                              JWK/JWKS to PEM
                            </button>
                            <button
                              type="button"
                              disabled={!publicPEM.trim()}
                              onClick={() => {
                                setSecret(publicPEM.trim());
                                notify("Copied key material into Sign/Verify input.", "ok");
                              }}
                            >
                              Use in Verify
                            </button>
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
      )}
    </div>
  );
}
