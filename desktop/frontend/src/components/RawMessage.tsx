import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { MutableRefObject, ReactNode, RefObject, TextareaHTMLAttributes } from "react";
import Icon from "./Icon";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import CodeEditor, { CodeEditorHandle } from "./LazyCodeEditor";
import { api, copyText, downloadFile } from "../lib/api";
import { applySyncTransform, SELECTION_TRANSFORMS, toHexDump } from "../lib/codec";
import { base64ToHexDump, containsBinaryBytes, LARGE_BODY_BYTES, splitRawHeadersBody } from "../lib/httpEditorUtils";
import {
  analyzeContentLength,
  buildRequestUrl,
  convertBodyFormat,
  convertHttpMethod,
  requestToCurl,
  requestToFetch,
  requestToGo,
  requestToPython,
  updateRawContentLength,
} from "../lib/httpMessage";
import { responsePreview, shareResponseSnapshot } from "../lib/responsePreview";
import { prettyJsonText } from "../lib/comparisonJson";
import { notify } from "../lib/toast";
import { applyEditorSettings, getEditorSettings, headerValueRole, useEditorSettings, useEditorTokenStyles } from "../lib/editorSettings";
import { useWorkbenchActions } from "../lib/workbenchActions";

export type MsgRepresentation = "raw" | "pretty" | "headers" | "hex" | "preview";

export interface RawMessageContextInfo {
  selectedText: string;
  viewMode: MsgRepresentation;
  docText: string;
  isRequest: boolean;
  isResponse: boolean;
}

interface RawMessageProps {
  title: string;
  value: string;
  rawBase64?: string;
  isBinary?: boolean;
  editable?: boolean;
  onChange?: (v: string) => void;
  placeholder?: string;
  messageKind?: "request" | "response" | "auto";
  allowHeadersMode?: boolean;
  allowPreviewMode?: boolean;
  headersMap?: Record<string, string>;
  mime?: string;
  previewNote?: string;
  urlHint?: string;
  flowId?: number;
  hostHint?: string;
  schemeHint?: string;
  toolbarPrefix?: ReactNode;
  toolbarSuffix?: ReactNode;
  footerPrefix?: ReactNode;
  footerSuffix?: ReactNode;
  banner?: ReactNode;
  editorRef?: RefObject<HTMLTextAreaElement> | MutableRefObject<CodeEditorHandle | any>;
  editorAttributes?: Pick<TextareaHTMLAttributes<HTMLTextAreaElement>, "aria-describedby" | "onContextMenu" | "onKeyDown">;
  editLineEndings?: "lf" | "crlf";
  payloadMarkers?: { text: string; paired: boolean };
  extraContextItems?: ContextMenuItem[] | ((ctx: RawMessageContextInfo) => ContextMenuItem[]);
  onInspectNotes?: () => void;
}

interface ParsedHeaderRow {
  name: string;
  value: string;
}

const HTTP_REQ_LINE_RE = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\s+\S+/i;
const HTTP_RESP_LINE_RE = /^HTTP\/\S+\s+\d{3}\b/i;
const JWT_TOKEN_RE = /\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b/;

function extractJwt(text: string): string {
  const m = text.match(JWT_TOKEN_RE);
  return m ? m[0] : "";
}

function parseHeadersForTable(raw: string, fallbackMap?: Record<string, string>): ParsedHeaderRow[] {
  const { headersRaw } = splitRawHeadersBody(raw);
  const rows: ParsedHeaderRow[] = [];
  if (headersRaw) {
    const lines = headersRaw.split(/\r?\n/);
    for (let i = 1; i < lines.length; i++) {
      const line = lines[i];
      if (!line) continue;
      const colon = line.indexOf(":");
      if (colon > 0) {
        rows.push({
          name: line.slice(0, colon).trim(),
          value: line.slice(colon + 1).trim(),
        });
      }
    }
  }
  if (rows.length === 0 && fallbackMap) {
    for (const [name, value] of Object.entries(fallbackMap)) {
      rows.push({ name, value });
    }
  }
  return rows;
}

export default function RawMessage({
  title,
  value,
  rawBase64,
  isBinary,
  editable = false,
  onChange,
  placeholder,
  messageKind = "auto",
  allowHeadersMode = false,
  allowPreviewMode = false,
  headersMap,
  mime,
  previewNote,
  urlHint,
  flowId,
  hostHint,
  schemeHint,
  toolbarPrefix,
  toolbarSuffix,
  footerPrefix,
  footerSuffix,
  banner,
  editorRef,
  editorAttributes,
  editLineEndings = "crlf",
  payloadMarkers,
  extraContextItems,
  onInspectNotes,
}: RawMessageProps) {
  const actions = useWorkbenchActions();
  const editorSettings = useEditorSettings();
  const { syntaxColors: effectiveColored, wrap: wordWrap } = editorSettings;
  const tokenStyles = useEditorTokenStyles(editorSettings);
  const [viewMode, setViewMode] = useState<MsgRepresentation>("raw");
  const [headerFilter, setHeaderFilter] = useState("");
  const [forceTextEdit, setForceTextEdit] = useState(false);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  const localHandleRef = useRef<CodeEditorHandle | null>(null);
  const activeHandleRef = useRef<CodeEditorHandle | null>(null);
  const headerFilterInputRef = useRef<HTMLInputElement | null>(null);

  const detectedBinary = Boolean(isBinary || containsBinaryBytes(value));
  useEffect(() => {
    setForceTextEdit(false);
    setViewMode((prev) => {
      if (detectedBinary) return "hex";
      if (prev === "hex") return "raw";
      return prev;
    });
  }, [detectedBinary, rawBase64]);

  const setEditorInstance = useCallback((inst: CodeEditorHandle | null) => {
    localHandleRef.current = inst;
    activeHandleRef.current = inst;
    if (editorRef && "current" in editorRef) {
      (editorRef as MutableRefObject<any>).current = inst;
    }
  }, [editorRef]);

  const { isRequest, isResponse } = useMemo(() => {
    if (messageKind === "request") return { isRequest: true, isResponse: false };
    if (messageKind === "response") return { isRequest: false, isResponse: true };
    const first = (value || "").trimStart().split(/\r?\n/, 1)[0] || "";
    const resp = HTTP_RESP_LINE_RE.test(first);
    const req = !resp && HTTP_REQ_LINE_RE.test(first);
    return { isRequest: req, isResponse: resp };
  }, [messageKind, value]);

  const { headersRaw, body, sep } = useMemo(
    () => (value ? splitRawHeadersBody(value) : { headersRaw: "", body: "", sep: "" }),
    [value]
  );

  const { isJson, prettyDisplayValue, prettyBody } = useMemo(() => {
    if (!value || editable || body.length > LARGE_BODY_BYTES) {
      return { isJson: false, prettyDisplayValue: value, prettyBody: "" };
    }
    const trimmed = body.trim();
    if (
      (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))
    ) {
      try {
        const prettyBody = prettyJsonText(trimmed);
        return {
          isJson: true,
          prettyBody,
          prettyDisplayValue: headersRaw ? `${headersRaw}${sep || "\r\n\r\n"}${prettyBody}` : prettyBody,
        };
      } catch {
        return { isJson: false, prettyDisplayValue: value, prettyBody: "" };
      }
    }
    return { isJson: false, prettyDisplayValue: value, prettyBody: "" };
  }, [value, editable, headersRaw, body, sep]);

  const headerRows = useMemo(
    () => ((allowHeadersMode || viewMode === "headers") ? parseHeadersForTable(value, headersMap) : []),
    [allowHeadersMode, viewMode, value, headersMap]
  );

  const filteredHeaders = useMemo(() => {
    const q = headerFilter.trim().toLowerCase();
    if (!q) return headerRows;
    return headerRows.filter(
      (h) => h.name.toLowerCase().includes(q) || h.value.toLowerCase().includes(q)
    );
  }, [headerRows, headerFilter]);

  const hexDumpText = useMemo(() => {
    if (viewMode !== "hex") return "";
    if (rawBase64) return base64ToHexDump(rawBase64, 32768);
    return toHexDump(value, 32768);
  }, [viewMode, rawBase64, value]);

  const inferredMime = useMemo(() => {
    if (mime) return mime.toLowerCase();
    const ct = headersRaw.match(/^content-type\s*:\s*([^\r\n;]+)/im);
    return ct ? ct[1].trim().toLowerCase() : "";
  }, [mime, headersRaw]);

  const getSnapshot = useMemo(() => {
    let pending: Promise<string> | undefined;
    return () => {
      if (!pending) pending = responsePreview(body, inferredMime, detectedBinary, rawBase64, urlHint || "", previewNote).catch(error => {
        pending = undefined;
        throw error;
      });
      return pending;
    };
  }, [body, inferredMime, detectedBinary, rawBase64, urlHint, previewNote]);
  const [preview, setPreview] = useState<{ html?: string; error?: string }>({});
  useEffect(() => {
    let current = true;
    if (viewMode === "preview") {
      setPreview({});
      getSnapshot().then(html => current && setPreview({html}), error => current && setPreview({error: String(error)}));
    }
    return () => { current = false; };
  }, [getSnapshot, viewMode]);

  useEffect(() => {
    if (viewMode === "pretty" && !isJson) setViewMode("raw");
  }, [viewMode, isJson]);

  const setSyntaxColorPreference = (colored: boolean) => {
    applyEditorSettings({ ...getEditorSettings(), syntaxColors: colored });
  };

  const toggleWrapPreference = () => {
    applyEditorSettings({ ...getEditorSettings(), wrap: !wordWrap });
  };

  const canEditText = editable && (!detectedBinary || forceTextEdit) && viewMode === "raw";
  const showHeadersTab = allowHeadersMode || Boolean(headersMap && Object.keys(headersMap).length > 0);
  const showPreviewTab = allowPreviewMode && isResponse;

  const activeTextForExport = useMemo(() => {
    if (viewMode === "hex") return hexDumpText;
    if (viewMode === "pretty") return prettyDisplayValue;
    if (viewMode === "headers") {
      return headerRows.map((h) => `${h.name}: ${h.value}`).join("\r\n");
    }
    return value;
  }, [viewMode, hexDumpText, prettyDisplayValue, headerRows, value]);

  const handleCopy = async () => {
    const payload = activeTextForExport;
    if (!payload) return;
    if (await copyText(payload)) {
      notify(`${title || "Message"} copied to clipboard.`, "ok");
    } else {
      notify("Copy failed — select text manually.", "error");
    }
  };

  const handleSave = () => {
    if (!value && !rawBase64) return;
    const safeTitle = (title || "http-message").toLowerCase().replace(/[^a-z0-9]+/g, "-");
    const ext =
      viewMode === "hex"
        ? "hex.txt"
        : viewMode === "headers"
          ? "headers.txt"
          : viewMode === "pretty"
            ? "json"
            : viewMode === "preview"
              ? "html"
              : "http";
    const payload = viewMode === "preview" ? preview.html :
      viewMode === "pretty" ? prettyBody : activeTextForExport;
    if (!payload) return;
    const filename = `vexar-${safeTitle}-${Date.now()}.${ext}`;
    downloadFile(filename, payload, ext === "html" ? "text/html" : ext === "json" ? "application/json" : "text/plain");
    notify(`Download requested: ${filename}`, "ok");
  };

  const openFindControl = () => {
    if (viewMode === "headers") {
      headerFilterInputRef.current?.focus();
      headerFilterInputRef.current?.select();
      return;
    }
    if (viewMode !== "preview") {
      activeHandleRef.current?.openSearch();
    }
  };

  const shareSnapshot = (open: boolean) => shareResponseSnapshot(getSnapshot, open);

  const buildContextItems = (): ContextMenuItem[] => {
    const items: ContextMenuItem[] = [];
    const ed = activeHandleRef.current;
    const selStart = ed?.selectionStart ?? 0;
    const selEnd = ed?.selectionEnd ?? 0;
    const docText = ed?.value ?? value;
    const selectedText = selEnd > selStart ? docText.slice(selStart, selEnd) : window.getSelection()?.toString() || "";
    const jwtMatch = extractJwt(selectedText) || extractJwt(headersRaw);

    if (extraContextItems) {
      const extra =
        typeof extraContextItems === "function"
          ? extraContextItems({ selectedText, viewMode, docText, isRequest, isResponse })
          : extraContextItems;
      if (extra.length > 0) {
        items.push(...extra, { separator: true });
      }
    }

    if (selectedText) {
      items.push({
        label: "Copy Selection",
        icon: "copy",
        onClick: () => void copyText(selectedText).then((ok) => ok && notify("Selection copied.", "ok")),
      });
    }

    if (canEditText && ed && onChange) {
      if (selEnd > selStart) {
        items.push({
          label: "Convert Selection",
          icon: "code",
          submenu: SELECTION_TRANSFORMS.map((t) => ({
            label: t.label,
            onClick: () => {
              try {
                const converted = applySyncTransform(t.id, docText.slice(selStart, selEnd));
                ed.setRangeText(converted, selStart, selEnd, "end");
              } catch (err: any) {
                notify(`Transform failed: ${err?.message ?? err}`, "error");
              }
            },
          })),
        });
      }

      items.push({
        label: "Insert OAST Callback Domain",
        icon: "radio",
        onClick: async () => {
          try {
            const p = await api.oastGeneratePayload("raw-editor");
            ed.setRangeText(p.domain, selStart, selEnd, "end");
            notify(`Inserted OAST domain: ${p.domain}`, "ok");
          } catch (err: any) {
            notify(`OAST error: ${err?.message ?? err}`, "error");
          }
        },
      });
    }

    if (isRequest && canEditText && onChange) {
      items.push({ separator: true });
      items.push({
        label: "Change Request Method (GET ↔ POST)",
        icon: "replay",
        onClick: () => onChange(convertHttpMethod(value)),
      });
      items.push({
        label: "Convert Body Encoding",
        icon: "code",
        submenu: [
          { label: "URL-encoded (application/x-www-form-urlencoded)", onClick: () => onChange(convertBodyFormat(value, "urlencoded")) },
          { label: "Multipart (multipart/form-data)", onClick: () => onChange(convertBodyFormat(value, "multipart")) },
          { label: "JSON (application/json)", onClick: () => onChange(convertBodyFormat(value, "json")) },
        ],
      });
      items.push({
        label: "Recalculate Content-Length",
        onClick: () => onChange(updateRawContentLength(value)),
      });
    }

    if (isRequest && value) {
      const reqUrl = buildRequestUrl(value, urlHint);
      items.push({ separator: true });
      if (reqUrl) {
        items.push({
          label: "Copy Request URL",
          icon: "copy",
          onClick: () => void copyText(reqUrl).then((ok) => ok && notify("Copied request URL.", "ok")),
        });
      }
      items.push({
        label: "Copy as cURL",
        icon: "code",
        onClick: () => void copyText(requestToCurl(value, urlHint)).then((ok) => ok && notify("Copied cURL command.", "ok")),
      });
      items.push({
        label: "Copy as Code",
        icon: "code",
        submenu: [
          { label: "cURL", onClick: () => void copyText(requestToCurl(value, urlHint)).then((ok) => ok && notify("Copied cURL command.", "ok")) },
          { label: "Python (requests)", onClick: () => void copyText(requestToPython(value, urlHint)).then((ok) => ok && notify("Copied Python snippet.", "ok")) },
          { label: "JavaScript (fetch)", onClick: () => void copyText(requestToFetch(value, urlHint)).then((ok) => ok && notify("Copied fetch snippet.", "ok")) },
          { label: "Go (net/http)", onClick: () => void copyText(requestToGo(value, urlHint)).then((ok) => ok && notify("Copied Go snippet.", "ok")) },
        ],
      });
    }

    const toolTransfers: ContextMenuItem[] = [];
    if (isRequest && actions.sendToRepeater && (flowId || value)) {
      toolTransfers.push({
        label: "Send to Repeater",
        icon: "replay",
        onClick: () =>
          actions.sendToRepeater?.({
            flowId,
            raw: value,
            scheme: schemeHint,
            host: hostHint,
          }),
      });
    }
    if (isRequest && actions.sendToIntruder && (flowId || value)) {
      toolTransfers.push({
        label: "Send to Intruder",
        icon: "crosshair",
        onClick: () =>
          actions.sendToIntruder?.({
            flowId,
            raw: value,
            scheme: schemeHint,
            host: hostHint,
            url: urlHint || buildRequestUrl(value, urlHint),
          }),
      });
    }
    if (flowId && actions.sendToScanner) {
      toolTransfers.push({
        label: "Send to Active Scanner",
        icon: "search",
        onClick: () => actions.sendToScanner?.(flowId),
      });
    }
    if (actions.sendToDecoder && (selectedText || value)) {
      toolTransfers.push({
        label: selectedText ? "Send Selection to Decoder" : "Send Message to Decoder",
        icon: "decoder",
        onClick: () => actions.sendToDecoder?.(selectedText || value),
      });
    }
    if (actions.sendToComparer && (selectedText || value)) {
      const comparePayload = selectedText || activeTextForExport;
      toolTransfers.push({
        label: "Send to Comparer",
        icon: "compare",
        submenu: [
          { label: "Set as Item A", onClick: () => actions.sendToComparer?.(comparePayload, "a") },
          { label: "Set as Item B", onClick: () => actions.sendToComparer?.(comparePayload, "b") },
        ],
      });
    }
    if (jwtMatch && actions.sendToJwt) {
      toolTransfers.push({
        label: "Inspect JWT in JWT Editor",
        icon: "key",
        onClick: () => actions.sendToJwt?.(jwtMatch, flowId),
      });
    }
    if (onInspectNotes) {
      toolTransfers.push({
        label: "Add / Edit Notes",
        icon: "info",
        onClick: onInspectNotes,
      });
    } else if (actions.addToOrganizer && (flowId || value)) {
      toolTransfers.push({
        label: "Send to Organizer",
        icon: "folder-open",
        onClick: () => actions.addToOrganizer?.({ flowId, label: hostHint || urlHint || title, raw: value }),
      });
    }

    if (toolTransfers.length > 0) {
      items.push({ separator: true }, ...toolTransfers);
    }

    if (showPreviewTab) {
      items.push({ separator: true });
      items.push({
        label: "Show Response in Preview",
        icon: "globe",
        onClick: () => setViewMode("preview"),
      });
      items.push({
        label: "Open Response Snapshot in Browser",
        icon: "globe",
        onClick: () => void shareSnapshot(true),
      });
      items.push({
        label: "Copy Preview Link", icon: "copy", onClick: () => void shareSnapshot(false),
      });
    }

    if (value || rawBase64) {
      items.push({ separator: true });
      items.push({
        label: isRequest ? "Copy Full Request" : isResponse ? "Copy Full Response" : "Copy Full Message",
        icon: "copy",
        onClick: () => void handleCopy(),
      });
      if (headersRaw) {
        items.push({
          label: "Copy Headers",
          icon: "copy",
          onClick: () => void copyText(headersRaw).then((ok) => ok && notify("Headers copied.", "ok")),
        });
      }
      if (body) {
        items.push({
          label: "Copy Body",
          icon: "copy",
          onClick: () => void copyText(body).then((ok) => ok && notify("Body copied.", "ok")),
        });
      }
      items.push({
        label: isRequest ? "Save Request…" : isResponse ? "Save Response…" : "Save Message…",
        icon: "download",
        onClick: handleSave,
      });
    }

    return items;
  };

  const openEditorContextMenu = (e: React.MouseEvent<HTMLElement>) => {
    if (e.defaultPrevented) return;
    const items = buildContextItems();
    if (items.length === 0) return;
    e.preventDefault();
    setCtxMenu({ x: e.clientX, y: e.clientY, items });
  };

  const editorValue = viewMode === "hex" ? hexDumpText : viewMode === "pretty" ? prettyDisplayValue : value;
  const editorEditable = viewMode === "raw" && canEditText;
  const editorLanguage = viewMode === "hex" ? "plain" : "http";
  const editorColors = viewMode === "hex" ? false : effectiveColored;
  const editorWrap = viewMode === "hex" ? false : wordWrap;

  return (
    <div
      className="msg"
      tabIndex={-1}
      onKeyDown={(event) => {
        if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f") {
          event.preventDefault();
          event.stopPropagation();
          openFindControl();
        }
      }}
      style={{ height: "100%", display: "flex", flexDirection: "column" }}
    >
      <div className="msg-head">
        <span className="msg-head-title">{title}</span>
        {toolbarPrefix}

        <div className="msg-seg" role="group" aria-label={`${title} representation`}>
          <button
            type="button"
            aria-pressed={viewMode === "raw"}
            onClick={() => setViewMode("raw")}
            title="Show raw HTTP message"
          >
            Raw
          </button>
          {isJson && !editable && (
            <button
              type="button"
              aria-pressed={viewMode === "pretty"}
              onClick={() => setViewMode("pretty")}
              title="Pretty-print JSON body without modifying underlying bytes"
            >
              Pretty
            </button>
          )}
          {showHeadersTab && (
            <button
              type="button"
              aria-pressed={viewMode === "headers"}
              onClick={() => setViewMode("headers")}
              title="Inspect parsed HTTP headers"
            >
              Headers{headerRows.length ? ` (${headerRows.length})` : ""}
            </button>
          )}
          <button
            type="button"
            aria-pressed={viewMode === "hex"}
            onClick={() => setViewMode("hex")}
            title="Show Hex + ASCII byte dump"
          >
            Hex
          </button>
          {showPreviewTab && (
            <button
              type="button"
              aria-pressed={viewMode === "preview"}
              onClick={() => setViewMode("preview")}
              title="Preview captured response offline"
            >
              Preview
            </button>
          )}
        </div>

        <span className="grow" />

        {toolbarSuffix}

        <div className="msg-toolbar-group" aria-label="Display settings">
          <div className="msg-seg" role="group" aria-label="Syntax highlighting mode">
            <button
              type="button"
              aria-pressed={effectiveColored}
              disabled={viewMode === "hex" || viewMode === "headers" || viewMode === "preview"}
              onClick={() => setSyntaxColorPreference(true)}
              title="Enable HTTP and body syntax highlighting"
            >
              Colored
            </button>
            <button
              type="button"
              aria-pressed={!effectiveColored}
              disabled={viewMode === "hex" || viewMode === "headers" || viewMode === "preview"}
              onClick={() => setSyntaxColorPreference(false)}
              title="Disable syntax highlighting (plain monochrome)"
            >
              Plain
            </button>
          </div>
          <button
            type="button"
            className="msg-btn"
            aria-pressed={wordWrap}
            disabled={viewMode === "hex" || viewMode === "headers" || viewMode === "preview"}
            onClick={toggleWrapPreference}
            title={viewMode === "hex" ? "Word wrap is disabled in Hex view to preserve byte columns" : "Toggle line wrapping"}
          >
            Wrap
          </button>
        </div>

        <div className="msg-toolbar-divider" aria-hidden="true" />

        <div className="msg-toolbar-group" aria-label="Editing utilities">
          <button
            type="button"
            className="msg-btn"
            disabled={viewMode === "preview"}
            onClick={openFindControl}
            title={viewMode === "headers" ? "Filter headers (Ctrl+F)" : "Find in message (Ctrl+F)"}
            aria-label="Find in message"
          >
            <Icon name="search" size={13} />
          </button>
          <button
            type="button"
            className="msg-btn"
            disabled={!activeTextForExport}
            onClick={handleCopy}
            title="Copy current view to clipboard"
            aria-label="Copy message"
          >
            <Icon name="copy" size={13} />
          </button>
          <button
            type="button"
            className="msg-btn"
            disabled={!value && !rawBase64}
            onClick={handleSave}
            title="Save message to file"
            aria-label="Save message"
          >
            <Icon name="download" size={13} />
          </button>
        </div>
      </div>

      {banner}

      {detectedBinary && (
        <div className="binary-guard-banner">
          <span>
            Binary bytes detected — {viewMode === "hex" ? "Hex + ASCII byte view active to prevent UTF-8 corruption." : "editing raw UTF-8 text may alter non-printable bytes."}
          </span>
          {editable && !forceTextEdit && (
            <button
              type="button"
              className="btn-subtle"
              onClick={() => {
                setForceTextEdit(true);
                setViewMode("raw");
              }}
            >
              Edit Text Anyway
            </button>
          )}
        </div>
      )}

      {viewMode === "headers" ? (
        <div className="msg-headers-pane" onContextMenu={openEditorContextMenu}>
          <div className="msg-headers-filter">
            <input
              ref={headerFilterInputRef}
              className="grow mono"
              placeholder="Filter headers by name or value…"
              value={headerFilter}
              onChange={(e) => setHeaderFilter(e.target.value)}
            />
            {headerFilter && (
              <button type="button" className="msg-btn" onClick={() => setHeaderFilter("")}>
                Clear
              </button>
            )}
            <span className="dim" style={{ fontSize: 11 }}>{filteredHeaders.length} of {headerRows.length}</span>
          </div>
          <div className="msg-headers-scroll">
            {filteredHeaders.length === 0 ? (
              <div className="pad dim">{headerRows.length === 0 ? "No HTTP headers in this message." : "No matching headers."}</div>
            ) : (
              <table className="msg-headers-table" style={tokenStyles}>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Value</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredHeaders.map((h, idx) => (
                    <tr
                      key={`${h.name}-${idx}`}
                      title="Click value to copy"
                      onClick={() => void copyText(`${h.name}: ${h.value}`).then((ok) => ok && notify(`Copied ${h.name} header.`, "ok"))}
                      style={{ cursor: "pointer" }}
                    >
                      <td className="mono msg-header-key-cell" style={{ color: effectiveColored ? undefined : "var(--text)" }}>{h.name}</td>
                      <td className="mono msg-header-val-cell" style={{ color: effectiveColored ? `var(--tok-${headerValueRole(h.name)})` : undefined }}>{h.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      ) : viewMode === "preview" ? (
        <div className="msg-preview-pane">
          <div className="toolbar">
            <button disabled={!preview.html} onClick={() => void shareSnapshot(true)}>Open in Browser</button>
            <button disabled={!preview.html} onClick={() => void shareSnapshot(false)}>Copy Preview Link</button>
          </div>
          {preview.html ? (
            <iframe sandbox="" referrerPolicy="no-referrer" title={`${title} preview`} srcDoc={preview.html} className="msg-preview-frame" />
          ) : <div className="pad" role="status">{preview.error || "Preparing response preview…"}</div>}
        </div>
      ) : (
        <CodeEditor
          ref={setEditorInstance}
          value={editorValue}
          language={editorLanguage}
          editable={editorEditable}
          onChange={editorEditable ? onChange : undefined}
          syntaxColors={editorColors}
          wordWrap={editorWrap}
          editLineEndings={editLineEndings}
          placeholder={viewMode === "hex" ? placeholder ?? "No bytes captured." : placeholder}
          ariaLabel={title || "HTTP message"}
          payloadMarkers={viewMode === "raw" ? payloadMarkers : undefined}
          editorAttributes={{
            ...editorAttributes,
            onContextMenu: (e) => {
              editorAttributes?.onContextMenu?.(e);
              openEditorContextMenu(e);
            },
          }}
        />
      )}

      {ctxMenu && (
        <ContextMenu x={ctxMenu.x} y={ctxMenu.y} items={ctxMenu.items} onClose={() => setCtxMenu(null)} />
      )}

      {(value || footerPrefix || footerSuffix) && (() => {
        const clStats = value ? analyzeContentLength(value) : null;
        const clLabel = clStats
          ? clStats.hasConflict
            ? `TE+CL (${clStats.clCount} CL · preserved)`
            : clStats.declared !== null
              ? clStats.mismatch
                ? `CL: ${clStats.declared} (≠ ${clStats.bodyBytes} B)`
                : `CL: ${clStats.declared}`
              : clStats.bodyBytes > 0
                ? `CL: unset (Body ${clStats.bodyBytes} B)`
                : `CL: 0`
          : null;
        return (
          <div className="msg-footer mono">
            <div className="msg-footer-group">
              {footerPrefix}
              {clStats && (
                <>
                  <span
                    className={`msg-footer-item${clStats.mismatch || clStats.hasConflict ? " warn" : ""}`}
                    title="Declared Content-Length header vs actual body byte size"
                  >
                    {clLabel}
                  </span>
                  <span className="msg-footer-sep" aria-hidden="true">·</span>
                  <span className="msg-footer-item dim" title="Total message bytes (headers + body)">
                    {clStats.totalBytes.toLocaleString()} B
                  </span>
                  <span className="msg-footer-sep" aria-hidden="true">·</span>
                  <span className="msg-footer-item dim">{clStats.lineEnding}</span>
                </>
              )}
            </div>
            <span className="grow" />
            {footerSuffix && <div className="msg-footer-group">{footerSuffix}</div>}
          </div>
        );
      })()}
    </div>
  );
}
