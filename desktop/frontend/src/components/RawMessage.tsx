import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { MutableRefObject, ReactNode, RefObject, TextareaHTMLAttributes } from "react";
import Icon from "./Icon";
import ContextMenu, { ContextMenuItem } from "./ContextMenu";
import CodeEditor, { CodeEditorHandle } from "./LazyCodeEditor";
import { api, copyText, downloadFile } from "../lib/api";
import { applySyncTransform, SELECTION_TRANSFORMS, toHexDump } from "../lib/codec";
import { base64ToHexDump, containsBinaryBytes, splitRawHeadersBody } from "../lib/httpEditorUtils";
import {
  convertBodyFormat,
  convertHttpMethod,
  requestToCurl,
  requestToFetch,
  requestToGo,
  requestToPython,
  updateRawContentLength,
} from "../lib/httpMessage";
import { notify } from "../lib/toast";
import { EditorSettings, getEditorSettings } from "../lib/editorSettings";

interface RawMessageProps {
  title: string;
  value: string;
  rawBase64?: string;
  isBinary?: boolean;
  editable?: boolean;
  onChange?: (v: string) => void;
  placeholder?: string;
  defaultMode?: "highlight" | "raw";
  toolbarPrefix?: ReactNode;
  toolbarSuffix?: ReactNode;
  alwaysColor?: boolean;
  editorRef?: RefObject<HTMLTextAreaElement> | MutableRefObject<CodeEditorHandle | any>;
  editorAttributes?: Pick<TextareaHTMLAttributes<HTMLTextAreaElement>, "aria-describedby" | "onContextMenu" | "onKeyDown">;
  editLineEndings?: "lf" | "crlf";
  payloadMarkers?: { text: string; paired: boolean };
}

export default function RawMessage({
  title,
  value,
  rawBase64,
  isBinary,
  editable = false,
  onChange,
  placeholder,
  defaultMode = "highlight",
  toolbarPrefix,
  toolbarSuffix,
  alwaysColor = false,
  editorRef,
  editorAttributes,
  editLineEndings = "crlf",
  payloadMarkers,
}: RawMessageProps) {
  const [mode, setMode] = useState<"highlight" | "raw">(defaultMode);
  const [formatted, setFormatted] = useState(false);
  const [prettyJson, setPrettyJson] = useState(false);
  const [hexView, setHexView] = useState(false);
  const [forceTextEdit, setForceTextEdit] = useState(false);
  const [editorSettings, setEditorSettings] = useState<EditorSettings>(getEditorSettings);
  const [wordWrap, setWordWrap] = useState<boolean>(editorSettings.wrap);
  const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; items: ContextMenuItem[] } | null>(null);

  const localHandleRef = useRef<CodeEditorHandle | null>(null);
  const activeHandleRef = useRef<CodeEditorHandle | null>(null);

  useEffect(() => {
    const changed = (event: Event) => {
      const next = (event as CustomEvent<EditorSettings>).detail;
      setEditorSettings(next);
      setWordWrap(next.wrap);
    };
    window.addEventListener("vexar:editor-settings", changed);
    return () => window.removeEventListener("vexar:editor-settings", changed);
  }, []);

  const detectedBinary = Boolean(isBinary || containsBinaryBytes(value));
  useEffect(() => {
    setHexView(detectedBinary);
    setForceTextEdit(false);
  }, [detectedBinary, rawBase64]);

  const setEditorInstance = useCallback((inst: CodeEditorHandle | null) => {
    localHandleRef.current = inst;
    activeHandleRef.current = inst;
    if (editorRef && "current" in editorRef) {
      (editorRef as MutableRefObject<any>).current = inst;
    }
  }, [editorRef]);

  const { isJson, displayValue } = useMemo(() => {
    if (!value) return { isJson: false, displayValue: "" };
    const { headersRaw, body, sep } = splitRawHeadersBody(value);
    const trimmed = body.trim();
    let isJ = false;
    let prettyBody = body;
    if (
      (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))
    ) {
      try {
        prettyBody = JSON.stringify(JSON.parse(trimmed), null, 2);
        isJ = true;
      } catch {
        // leave unformatted
      }
    }
    const usePretty = !editable && isJ && (prettyJson || (alwaysColor && formatted));
    return {
      isJson: isJ,
      displayValue: usePretty ? `${headersRaw}${sep || "\r\n\r\n"}${prettyBody}` : value,
    };
  }, [value, editable, prettyJson, alwaysColor, formatted]);

  const hexDumpText = useMemo(() => {
    if (rawBase64) return base64ToHexDump(rawBase64, 32768);
    return toHexDump(value, 32768);
  }, [rawBase64, value]);

  const syntaxColors = alwaysColor || (mode === "highlight" && editorSettings.syntaxColors);
  const canEditText = editable && (!detectedBinary || forceTextEdit) && !hexView;

  const handleCopy = async () => {
    const payload = hexView ? hexDumpText : value;
    if (!payload) return;
    if (await copyText(payload)) {
      notify(`${title || "Message"} copied to clipboard.`, "ok");
    } else {
      notify("Copy failed — select text manually.", "error");
    }
  };

  const handleSave = () => {
    if (!value && !rawBase64) return;
    const safeTitle = (title || "http-message").toLowerCase().replace(/[^a-z0-9]/g, "-");
    const filename = `vexar-${safeTitle}-${Date.now()}.http`;
    downloadFile(filename, hexView ? hexDumpText : value, "text/plain");
    notify(`Saved to ${filename}`, "ok");
  };

  const buildContextItems = (): ContextMenuItem[] => {
    const items: ContextMenuItem[] = [];
    const ed = activeHandleRef.current;
    const selStart = ed?.selectionStart ?? 0;
    const selEnd = ed?.selectionEnd ?? 0;
    const docText = ed?.value ?? value;
    const selectedText = selEnd > selStart ? docText.slice(selStart, selEnd) : window.getSelection()?.toString() || "";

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
        icon: "zap",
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

    const isHttpRequest = /^[A-Za-z]+\s+\S+/.test(value.trimStart());
    if (canEditText && onChange && isHttpRequest) {
      items.push({ separator: true });
      items.push({
        label: "Change Method (GET <-> POST)",
        onClick: () => onChange(convertHttpMethod(value)),
      });
      items.push({
        label: "Convert Body (Form <-> JSON)",
        onClick: () => onChange(convertBodyFormat(value)),
      });
      items.push({
        label: "Recalculate Content-Length",
        onClick: () => onChange(updateRawContentLength(value)),
      });
    }

    if (isHttpRequest) {
      items.push({ separator: true });
      items.push({
        label: "Copy as Code",
        icon: "code",
        submenu: [
          { label: "cURL", onClick: () => void copyText(requestToCurl(value)).then((ok) => ok && notify("Copied cURL command.", "ok")) },
          { label: "Python (requests)", onClick: () => void copyText(requestToPython(value)).then((ok) => ok && notify("Copied Python snippet.", "ok")) },
          { label: "JavaScript (fetch)", onClick: () => void copyText(requestToFetch(value)).then((ok) => ok && notify("Copied fetch snippet.", "ok")) },
          { label: "Go (net/http)", onClick: () => void copyText(requestToGo(value)).then((ok) => ok && notify("Copied Go snippet.", "ok")) },
        ],
      });
    }

    if (value) {
      items.push({
        label: "Copy Full Message",
        icon: "copy",
        onClick: () => void handleCopy(),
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

  return (
    <div
      className="msg"
      tabIndex={-1}
      onKeyDown={(event) => {
        if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f") {
          event.preventDefault();
          event.stopPropagation();
          activeHandleRef.current?.openSearch();
        }
      }}
      style={{ height: "100%", display: "flex", flexDirection: "column" }}
    >
      <div className={`msg-head row${alwaysColor ? " workbench-bar" : toolbarPrefix ? " repeater-response-head" : ""}`} style={{ alignItems: "center" }}>
        <span style={{ fontWeight: 600 }}>{title}</span>
        {toolbarPrefix}
        <span className="grow" />

        <div className="row" style={{ gap: 4, alignItems: "center" }}>
          {!editable && isJson && !alwaysColor && (
            <button
              className="icon-btn"
              style={{
                padding: "2px 6px",
                fontSize: 10.5,
                background: prettyJson ? "var(--accent-subtle)" : "transparent",
                color: prettyJson ? "var(--accent)" : "inherit",
              }}
              onClick={() => setPrettyJson((v) => !v)}
              title="Toggle JSON pretty-printing"
            >
              {prettyJson ? "Raw JSON" : "Pretty JSON"}
            </button>
          )}

          {alwaysColor && !editable && (
            <div className="workbench-views" role="group" aria-label="Message formatting">
              <button aria-pressed={!formatted} onClick={() => setFormatted(false)} title="Show the original message layout">Raw</button>
              <button aria-pressed={formatted} onClick={() => setFormatted(true)} title="Format JSON body">Formatted</button>
            </div>
          )}

          <button
            className="icon-btn"
            style={{
              padding: "2px 6px",
              fontSize: 10.5,
              background: hexView ? "var(--accent-subtle)" : "transparent",
              color: hexView ? "var(--accent)" : "var(--text-dim)",
            }}
            onClick={() => setHexView((v) => !v)}
            title="Toggle Hex + ASCII byte view"
          >
            Hex
          </button>

          {!hexView && (
            <button
              className="icon-btn"
              style={{
                padding: "2px 6px",
                fontSize: 10.5,
                background: wordWrap ? "var(--bg-elev-3)" : "transparent",
                color: wordWrap ? "var(--text)" : "var(--text-dim)",
              }}
              onClick={() => setWordWrap((w) => !w)}
              title="Toggle word wrap"
            >
              Wrap
            </button>
          )}

          {!alwaysColor && !hexView && (
            <div className="row" style={{ gap: 1, background: "var(--bg-elev-2)", padding: 1, borderRadius: 4 }}>
              <button
                className="icon-btn"
                style={{
                  padding: "2px 7px",
                  fontSize: 10.5,
                  fontWeight: 600,
                  background: mode === "highlight" ? "var(--accent-subtle)" : "transparent",
                  color: mode === "highlight" ? "var(--accent)" : "var(--text-dim)",
                }}
                onClick={() => setMode("highlight")}
                title="Show syntax colored code"
              >
                Colors
              </button>
              <button
                className="icon-btn"
                style={{
                  padding: "2px 7px",
                  fontSize: 10.5,
                  fontWeight: 600,
                  background: mode === "raw" ? "var(--bg-elev-3)" : "transparent",
                  color: mode === "raw" ? "var(--text)" : "var(--text-dim)",
                }}
                onClick={() => setMode("raw")}
                title="Show plain monochrome text"
              >
                Plain
              </button>
            </div>
          )}

          {!hexView && (
            <button
              className="icon-btn"
              style={{ padding: "2px 6px", fontSize: 11 }}
              onClick={() => activeHandleRef.current?.openSearch()}
              title="Find / Replace / Regex in message (Ctrl+F)"
            >
              <Icon name="search" size={12} />
            </button>
          )}

          <button
            className="icon-btn"
            style={{ padding: "2px 6px", fontSize: 11 }}
            onClick={handleCopy}
            title="Copy message to clipboard"
          >
            <Icon name="copy" size={12} />
          </button>

          <button
            className="icon-btn"
            style={{ padding: "2px 6px", fontSize: 11 }}
            onClick={handleSave}
            title="Save message to file (*.http)"
          >
            <Icon name="download" size={12} />
          </button>
          {toolbarSuffix}
        </div>
      </div>

      {detectedBinary && (
        <div className="binary-guard-banner">
          <span>Binary bytes detected — {hexView ? "Hex + ASCII byte view active to prevent UTF-8 corruption." : "editing raw UTF-8 text may alter non-printable bytes."}</span>
          {editable && !forceTextEdit && (
            <button
              type="button"
              className="btn-subtle"
              onClick={() => {
                setHexView(false);
                setForceTextEdit(true);
              }}
            >
              Edit Text Anyway
            </button>
          )}
        </div>
      )}

      {hexView ? (
        <pre
          className="http-highlight-view mono hex-viewer-pane"
          style={{ flex: 1, margin: 0, padding: 12, overflow: "auto", fontSize: 11.5, lineHeight: 1.45 }}
          onContextMenu={openEditorContextMenu}
        >
          {hexDumpText || <span className="dim">{placeholder ?? "No bytes captured."}</span>}
        </pre>
      ) : (
        <CodeEditor
          ref={setEditorInstance}
          value={displayValue}
          editable={canEditText}
          onChange={onChange}
          syntaxColors={syntaxColors}
          wordWrap={wordWrap}
          editLineEndings={editLineEndings}
          placeholder={placeholder}
          ariaLabel={title || "HTTP message"}
          payloadMarkers={payloadMarkers}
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
    </div>
  );
}
