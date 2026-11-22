import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import Icon from "./Icon";
import { copyText, downloadFile } from "../lib/api";
import { notify } from "../lib/toast";
import { EditorSettings, getEditorSettings } from "../lib/editorSettings";
import { findMessageMatches, MessageMatch } from "../lib/messageFind.js";

interface RawMessageProps {
  title: string;
  value: string;
  editable?: boolean;
  onChange?: (v: string) => void;
  placeholder?: string;
  defaultMode?: "highlight" | "raw";
  toolbarPrefix?: ReactNode;
  toolbarSuffix?: ReactNode;
}

function getMethodClass(method: string): string {
  const m = method.toUpperCase();
  if (m === "GET") return "tok-method-get";
  if (m === "POST") return "tok-method-post";
  if (m === "PUT") return "tok-method-put";
  if (m === "DELETE") return "tok-method-delete";
  if (m === "PATCH") return "tok-method-patch";
  return "tok-method-other";
}

function getStatusClass(code: number): string {
  if (code >= 500) return "tok-status-5xx";
  if (code >= 400) return "tok-status-4xx";
  if (code >= 300) return "tok-status-3xx";
  if (code >= 200) return "tok-status-2xx";
  return "tok-status-other";
}

/** Render a single line with optional search term highlighting */
function SearchableText({ text, query }: { text: string; query?: string }) {
  if (!query || !query.trim()) return <>{text}</>;
  const q = query.toLowerCase();
  const lower = text.toLowerCase();
  const parts: (string | JSX.Element)[] = [];
  let lastIndex = 0;
  let index = lower.indexOf(q);

  while (index !== -1) {
    if (index > lastIndex) {
      parts.push(text.slice(lastIndex, index));
    }
    parts.push(
      <mark key={index} className="http-match">
        {text.slice(index, index + q.length)}
      </mark>
    );
    lastIndex = index + q.length;
    index = lower.indexOf(q, lastIndex);
  }

  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex));
  }

  return <>{parts}</>;
}

/** Render JSON tokenized with syntax coloring */
function JsonHighlighted({ jsonStr, query }: { jsonStr: string; query?: string }) {
  const tokens = useMemo(() => {
    const jsonRegex =
      /("(?:\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|([{}[\],])/g;
    const elements: JSX.Element[] = [];
    let lastIdx = 0;
    let match: RegExpExecArray | null;

    while ((match = jsonRegex.exec(jsonStr)) !== null) {
      if (match.index > lastIdx) {
        elements.push(
          <SearchableText
            key={`ws-${lastIdx}`}
            text={jsonStr.slice(lastIdx, match.index)}
            query={query}
          />
        );
      }

      const [full, str, isKey, boolOrNull, punct] = match;
      if (isKey) {
        elements.push(
          <span key={`key-${match.index}`} className="tok-json-key">
            <SearchableText text={str} query={query} />
          </span>
        );
        elements.push(<span key={`colon-${match.index}`} className="tok-json-punct">:</span>);
      } else if (str) {
        elements.push(
          <span key={`str-${match.index}`} className="tok-json-str">
            <SearchableText text={str} query={query} />
          </span>
        );
      } else if (boolOrNull) {
        const cls = boolOrNull === "null" ? "tok-json-null" : "tok-json-bool";
        elements.push(
          <span key={`bn-${match.index}`} className={cls}>
            <SearchableText text={boolOrNull} query={query} />
          </span>
        );
      } else if (punct) {
        elements.push(
          <span key={`p-${match.index}`} className="tok-json-punct">
            {punct}
          </span>
        );
      } else {
        elements.push(
          <span key={`num-${match.index}`} className="tok-json-num">
            <SearchableText text={full} query={query} />
          </span>
        );
      }

      lastIdx = jsonRegex.lastIndex;
    }

    if (lastIdx < jsonStr.length) {
      elements.push(
        <SearchableText
          key={`ws-tail-${lastIdx}`}
          text={jsonStr.slice(lastIdx)}
          query={query}
        />
      );
    }

    return elements;
  }, [jsonStr, query]);

  return <div className="json-container">{tokens}</div>;
}

// Each emitted segment contains exactly the same characters as the textarea.
// Keeping a one-to-one text model makes caret, selection and scroll positions
// line up with the colored layer while an operator edits raw HTTP.
function editableTokens(value: string, matches: MessageMatch[] = [], activeMatch = -1): JSX.Element[] {
  const boundary = value.indexOf("\r\n\r\n") >= 0
    ? value.indexOf("\r\n\r\n")
    : value.indexOf("\n\n");
  const pieces = value.split(/(\r\n|\n|\r)/);
  const out: JSX.Element[] = [];
  let offset = 0;
  let emitted = 0;
  let firstLine = true;
  const push = (key: string, text: string, className?: string) => {
    const start = emitted;
    emitted += text.length;
    const decorated: (string | JSX.Element)[] = [];
    let cursor = 0;
    let low = 0;
    let high = matches.length;
    while (low < high) {
      const middle = (low + high) >>> 1;
      if (matches[middle].end <= start) low = middle + 1;
      else high = middle;
    }
    for (let index = low; index < matches.length; index++) {
      const match = matches[index];
      if (match.start >= emitted) break;
      const localStart = Math.max(0, match.start - start);
      const localEnd = Math.min(text.length, match.end - start);
      if (localStart > cursor) decorated.push(text.slice(cursor, localStart));
      decorated.push(
        <mark key={`${key}-${index}`} data-message-match={index}
          className={`http-match${index === activeMatch ? " active" : ""}`}>
          {text.slice(localStart, localEnd)}
        </mark>
      );
      cursor = localEnd;
    }
    if (cursor < text.length) decorated.push(text.slice(cursor));
    out.push(<span key={key} className={className}>{matches.length ? decorated : text}</span>);
  };
  for (let i = 0; i < pieces.length; i++) {
    const part = pieces[i];
    const start = offset;
    offset += part.length;
    if (/^(\r\n|\n|\r)$/.test(part)) {
      push(`nl-${i}`, part);
      continue;
    }
    if (firstLine) {
      firstLine = false;
      const request = part.match(/^([A-Za-z]+)(\s+)(\S+)(\s+HTTP\/\S+.*)$/);
      if (request) {
        push(`method-${i}`, request[1], getMethodClass(request[1]));
        push(`space-${i}`, request[2]);
        push(`path-${i}`, request[3], "tok-path");
        push(`version-${i}`, request[4], "tok-version");
        continue;
      }
      const response = part.match(/^(HTTP\/\S+)(\s+)(\d{3})(\s+)(.*)$/i);
      if (response) {
        push(`response-version-${i}`, response[1], "tok-version");
        push(`response-space-${i}`, response[2]);
        push(`response-status-${i}`, response[3], getStatusClass(Number(response[3])));
        push(`response-gap-${i}`, response[4]);
        push(`response-reason-${i}`, response[5], "tok-path");
        continue;
      }
    }
    if (boundary < 0 || start < boundary) {
      const colon = part.indexOf(":");
      if (colon > 0) {
        push(`header-${i}`, part.slice(0, colon), "tok-header-key");
        push(`colon-${i}`, ":", "tok-header-colon");
        push(`value-${i}`, part.slice(colon + 1), "tok-header-val");
      } else {
        push(`plain-${i}`, part);
      }
      continue;
    }
    const tokenRe = /("(?:\\.|[^"\\])*")(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}\[\],]/g;
    let cursor = 0;
    let match: RegExpExecArray | null;
    while ((match = tokenRe.exec(part)) !== null) {
      if (match.index > cursor) push(`body-${i}-${cursor}`, part.slice(cursor, match.index));
      const cls = match[1] ? (match[2] ? "tok-json-key" : "tok-json-str")
        : /^(true|false|null)$/.test(match[0]) ? "tok-json-bool"
        : /^-?\d/.test(match[0]) ? "tok-json-num" : "tok-json-punct";
      push(`token-${i}-${match.index}`, match[0], cls);
      cursor = tokenRe.lastIndex;
    }
    if (cursor < part.length || part.length === 0) push(`tail-${i}`, part.slice(cursor));
  }
  return out;
}

export default function RawMessage({
  title,
  value,
  editable = false,
  onChange,
  placeholder,
  defaultMode = "highlight",
  toolbarPrefix,
  toolbarSuffix,
}: RawMessageProps) {
  const [mode, setMode] = useState<"highlight" | "raw">(defaultMode);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [caseSensitive, setCaseSensitive] = useState(false);
  const [regex, setRegex] = useState(false);
  const [activeMatch, setActiveMatch] = useState(0);
  const [prettyJson, setPrettyJson] = useState(true);
  const [editorSettings, setEditorSettings] = useState<EditorSettings>(getEditorSettings);

  useEffect(() => {
    const changed = (event: Event) => setEditorSettings((event as CustomEvent<EditorSettings>).detail);
    window.addEventListener("vexar:editor-settings", changed);
    return () => window.removeEventListener("vexar:editor-settings", changed);
  }, []);

  const backdropRef = useRef<HTMLPreElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const contentRef = useRef<HTMLPreElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const rootRef = useRef<HTMLDivElement>(null);
  // HTML textareas expose line endings as LF. Keep the painted layer on that
  // same text model, then convert edits back to HTTP CRLF for storage/sending.
  const editorValue = editable ? value.replace(/\r\n?|\n/g, "\n") : value;
  const finding = searchOpen && searchQuery.length > 0;

  useLayoutEffect(() => {
    const backdrop = backdropRef.current;
    const textarea = textareaRef.current;
    if (!backdrop || !textarea) return;
    const align = () => {
      // Textareas reserve space for their own scrollbar even when the painted
      // layer does not. Match the usable line width before either layer wraps.
      const rightPadding = parseFloat(getComputedStyle(textarea).paddingRight) || 12;
      const scrollbarWidth = Math.max(0, backdrop.clientWidth - textarea.clientWidth);
      backdrop.style.paddingRight = `${rightPadding + scrollbarWidth}px`;
      backdrop.scrollTop = textarea.scrollTop;
      backdrop.scrollLeft = textarea.scrollLeft;
    };
    align();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(align);
    observer.observe(textarea);
    return () => observer.disconnect();
  }, [editable, editorValue, editorSettings, finding, mode]);

  const findResult = useMemo(
    () => findMessageMatches(editorValue, searchQuery, caseSensitive, regex),
    [editorValue, searchQuery, caseSensitive, regex]
  );
  const selectedMatch = Math.min(activeMatch, findResult.matches.length - 1);

  useEffect(() => setActiveMatch(0), [editorValue, searchQuery, caseSensitive, regex]);

  useLayoutEffect(() => {
    if (!finding || selectedMatch < 0) return;
    const viewport = editable ? backdropRef.current : contentRef.current;
    const mark = viewport?.querySelector<HTMLElement>(`[data-message-match="${selectedMatch}"]`);
    if (!viewport || !mark) return;
    const target = editable ? textareaRef.current : viewport;
    if (!target) return;
    const markRect = mark.getBoundingClientRect();
    const targetRect = target.getBoundingClientRect();
    target.scrollTop += markRect.top - targetRect.top - target.clientHeight / 2;
    target.scrollLeft += markRect.left - targetRect.left - target.clientWidth / 2;
    if (editable) {
      viewport.scrollTop = target.scrollTop;
      viewport.scrollLeft = target.scrollLeft;
    }
  }, [finding, selectedMatch, findResult, editable]);

  const openFind = () => {
    setSearchOpen(true);
    requestAnimationFrame(() => {
      searchInputRef.current?.focus();
      searchInputRef.current?.select();
    });
  };

  const closeFind = () => {
    setSearchOpen(false);
    setSearchQuery("");
    setActiveMatch(0);
  };

  const stepMatch = (direction: number) => {
    const count = findResult.matches.length;
    if (count > 0) setActiveMatch((index) => (index + direction + count) % count);
  };

  const renderFindContent = () => {
    if (mode === "highlight" && editorSettings.syntaxColors) {
      return editableTokens(editorValue, findResult.matches, selectedMatch);
    }
    const parts: (string | JSX.Element)[] = [];
    let cursor = 0;
    findResult.matches.forEach((match, index) => {
      if (match.start > cursor) parts.push(editorValue.slice(cursor, match.start));
      parts.push(
        <mark key={match.start} data-message-match={index}
          className={`http-match${index === selectedMatch ? " active" : ""}`}>
          {editorValue.slice(match.start, match.end)}
        </mark>
      );
      cursor = match.end;
    });
    if (cursor < editorValue.length) parts.push(editorValue.slice(cursor));
    return parts;
  };

  // Split headers and body
  const { headerLines, bodyText, isJson, parsedJsonStr } = useMemo(() => {
    if (!value) {
      return {
        headerLines: [],
        bodyText: "",
        isJson: false,
        parsedJsonStr: "",
      };
    }

    const sepIndex = value.indexOf("\r\n\r\n");
    const sepLen = sepIndex !== -1 ? 4 : value.indexOf("\n\n") !== -1 ? 2 : -1;
    const actualSep = sepIndex !== -1 ? sepIndex : value.indexOf("\n\n");

    let headersRaw = value;
    let body = "";

    if (actualSep !== -1) {
      headersRaw = value.slice(0, actualSep);
      body = value.slice(actualSep + (sepLen === -1 ? 0 : sepLen));
    }

    const lines = headersRaw.split(/\r?\n/);

    let isJ = false;
    let prettyStr = body;
    const trimmedBody = body.trim();
    if (
      (trimmedBody.startsWith("{") && trimmedBody.endsWith("}")) ||
      (trimmedBody.startsWith("[") && trimmedBody.endsWith("]"))
    ) {
      try {
        const parsed = JSON.parse(trimmedBody);
        isJ = true;
        prettyStr = JSON.stringify(parsed, null, 2);
      } catch {}
    }

    return {
      headerLines: lines,
      bodyText: body,
      isJson: isJ,
      parsedJsonStr: prettyStr,
    };
  }, [value]);

  const handleCopy = async () => {
    if (!value) return;
    if (await copyText(value)) {
      notify(`${title || "Message"} copied to clipboard.`, "ok");
    } else {
      notify("Copy failed — select text manually.", "error");
    }
  };

  const handleSave = () => {
    if (!value) return;
    const safeTitle = (title || "http-message").toLowerCase().replace(/[^a-z0-9]/g, "-");
    const filename = `vexar-${safeTitle}-${Date.now()}.http`;
    downloadFile(filename, value, "text/plain");
    notify(`Saved to ${filename}`, "ok");
  };

  const renderHighlightedContent = () => (
    <>
      {!value && <span className="dim">{placeholder ?? ""}</span>}

      {/* Header Lines */}
      {headerLines.map((line, idx) => {
        if (idx === 0) {
          const reqMatch = line.match(/^([A-Z]+)\s+(\S+)(\s+HTTP\/\S+)?$/i);
          if (reqMatch) {
            const [, m, p, v] = reqMatch;
            const qIdx = p.indexOf("?");
            return (
              <div key={idx} className="http-line">
                <span className={getMethodClass(m)}>
                  <SearchableText text={m} query={searchQuery} />
                </span>{" "}
                {qIdx === -1 ? (
                  <span className="tok-path">
                    <SearchableText text={p} query={searchQuery} />
                  </span>
                ) : (
                  <span className="tok-path">
                    <SearchableText text={p.slice(0, qIdx)} query={searchQuery} />
                    <span className="dim">?</span>
                    <span className="tok-query-val">
                      <SearchableText text={p.slice(qIdx + 1)} query={searchQuery} />
                    </span>
                  </span>
                )}
                {v && (
                  <span className="tok-version">
                    {" "}
                    <SearchableText text={v.trim()} query={searchQuery} />
                  </span>
                )}
              </div>
            );
          }

          const respMatch = line.match(/^(HTTP\/\S+)\s+(\d{3})\s*(.*)$/i);
          if (respMatch) {
            const [, v, code, reason] = respMatch;
            const c = Number(code);
            return (
              <div key={idx} className="http-line">
                <span className="tok-version">
                  <SearchableText text={v} query={searchQuery} />
                </span>{" "}
                <span className={getStatusClass(c)}>
                  <SearchableText text={code} query={searchQuery} />
                </span>{" "}
                <span className="tok-path">
                  <SearchableText text={reason} query={searchQuery} />
                </span>
              </div>
            );
          }

          return (
            <div key={idx} className="http-line">
              <SearchableText text={line} query={searchQuery} />
            </div>
          );
        }

        const colonIdx = line.indexOf(":");
        if (colonIdx !== -1) {
          const key = line.slice(0, colonIdx);
          const val = line.slice(colonIdx + 1);
          const isAuthOrCookie = /^(authorization|cookie|set-cookie)$/i.test(key.trim());
          return (
            <div key={idx} className="http-line">
              <span className="tok-header-key">
                <SearchableText text={key} query={searchQuery} />
              </span>
              <span className="tok-header-colon">:</span>
              <span className={isAuthOrCookie ? "tok-header-val tok-token-val" : "tok-header-val"}>
                <SearchableText text={val} query={searchQuery} />
              </span>
            </div>
          );
        }

        return (
          <div key={idx} className="http-line">
            <SearchableText text={line} query={searchQuery} />
          </div>
        );
      })}

      {/* Body Divider if body exists */}
      {bodyText.length > 0 && (
        <div className="http-body-divider">
          <span>
            Payload Body ({bodyText.length} bytes{isJson ? " · JSON" : ""})
          </span>
        </div>
      )}

      {/* Body Formatting */}
      {bodyText.length > 0 &&
        (isJson && prettyJson ? (
          <JsonHighlighted jsonStr={parsedJsonStr} query={searchQuery} />
        ) : (
          <div className="http-raw-body">
            <SearchableText text={bodyText} query={searchQuery} />
          </div>
        ))}
    </>
  );

  return (
    <div className="msg" ref={rootRef} tabIndex={0}
      onKeyDown={(event) => {
        if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f") {
          event.preventDefault();
          event.stopPropagation();
          openFind();
        } else if (event.key === "Escape" && searchOpen) {
          event.preventDefault();
          event.stopPropagation();
          closeFind();
        }
      }}
      style={{ height: "100%", display: "flex", flexDirection: "column" }}>
      {/* Header bar with title and interactive formatting controls */}
      <div className={`msg-head row${toolbarPrefix ? " repeater-response-head" : ""}`} style={{ alignItems: "center" }}>
        <span style={{ fontWeight: 600 }}>{title}</span>
        {toolbarPrefix}
        <span className="grow" />

        <div className="row" style={{ gap: 4, alignItems: "center" }}>
          {isJson && (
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

          {/* Mode Segmented Controls */}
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
              Plain Text
            </button>
          </div>

          {/* Search Toggle */}
          <button
            className="icon-btn"
            style={{
              padding: "2px 6px",
              fontSize: 11,
              color: searchOpen ? "var(--accent)" : "inherit",
            }}
            onClick={() => searchOpen ? closeFind() : openFind()}
            title="Find in message (Ctrl+F)"
          >
            <Icon name="search" size={12} />
          </button>

          {/* Copy Message */}
          <button
            className="icon-btn"
            style={{ padding: "2px 6px", fontSize: 11 }}
            onClick={handleCopy}
            title="Copy message to clipboard"
          >
            <Icon name="copy" size={12} />
          </button>

          {/* Save to File */}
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

      {/* Inline Search / Find Bar */}
      {searchOpen && (
        <div className="http-search-bar" role="search" aria-label={`Find in ${title || "response"}`}>
          <Icon name="search" size={12} />
          <input
            ref={searchInputRef}
            className="http-search-input mono"
            placeholder="Find in message"
            aria-label="Find text"
            aria-invalid={!!findResult.error}
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                event.preventDefault();
                stepMatch(event.shiftKey ? -1 : 1);
              }
            }}
          />
          <button className={`http-search-option${caseSensitive ? " active" : ""}`}
            title="Case sensitive" aria-label="Case sensitive" aria-pressed={caseSensitive}
            onClick={() => setCaseSensitive((current) => !current)}>Aa</button>
          <button className={`http-search-option${regex ? " active" : ""}`}
            title="Regular expression" aria-label="Regular expression" aria-pressed={regex}
            onClick={() => setRegex((current) => !current)}>.*</button>
          <span className={`http-search-count${findResult.error ? " err-text" : ""}`}
            title={findResult.error || undefined} aria-live="polite">
            {findResult.error ? "Invalid regex" : !searchQuery ? "" : findResult.matches.length
              ? `${selectedMatch + 1} / ${findResult.matches.length}${findResult.truncated ? "+" : ""}` : "0 matches"}
          </span>
          <span className="grow" />
          <button className="icon-btn http-search-nav" title="Previous match (Shift+Enter)"
            aria-label="Previous match" disabled={!findResult.matches.length}
            onClick={() => stepMatch(-1)}>↑</button>
          <button className="icon-btn http-search-nav" title="Next match (Enter)"
            aria-label="Next match" disabled={!findResult.matches.length}
            onClick={() => stepMatch(1)}>↓</button>
          <button
            className="icon-btn"
            style={{ padding: "1px 5px", fontSize: 10 }}
            title="Close find (Esc)" aria-label="Close find"
            onClick={closeFind}
          >
            ✕
          </button>
        </div>
      )}

      {/* Main Content Area */}
      {editable ? (
        <div className={`code-editor-layer${editorSettings.wrap ? " wrapped" : " nowrap"}`} style={{ flex: 1 }}>
          {(finding || (mode === "highlight" && editorSettings.syntaxColors)) && (
            <pre className="code-editor-backdrop http-highlight-view" ref={backdropRef} aria-hidden="true">
              {finding ? renderFindContent() : editableTokens(editorValue)}
              {editorValue.endsWith("\n") && <span>{"\u200b"}</span>}
            </pre>
          )}
          <textarea
            ref={textareaRef}
            className={`code-editor-textarea ${!finding && (mode === "raw" || !editorSettings.syntaxColors) ? "plain-mode" : ""}`}
            wrap={editorSettings.wrap ? "soft" : "off"}
            aria-label={title || "HTTP message"}
            spellCheck={false}
            value={editorValue}
            placeholder={placeholder}
            onChange={(e) => onChange?.(e.target.value.replace(/\r\n?|\n/g, "\r\n"))}
            onScroll={(e) => {
              if (backdropRef.current) {
                backdropRef.current.scrollTop = e.currentTarget.scrollTop;
                backdropRef.current.scrollLeft = e.currentTarget.scrollLeft;
              }
            }}
          />
        </div>
      ) : finding ? (
        <pre className="http-highlight-view" ref={contentRef} style={{ flex: 1, margin: 0, padding: 12 }}>
          {renderFindContent()}
        </pre>
      ) : mode === "raw" ? (
        <pre className="http-highlight-view" style={{ flex: 1, margin: 0, padding: 12 }}>
          {value ? <SearchableText text={value} query={searchQuery} /> : <span className="dim">{placeholder ?? ""}</span>}
        </pre>
      ) : (
        <div className="http-highlight-view" style={{ flex: 1, overflow: "auto", margin: 0, padding: 12 }}>
          {renderHighlightedContent()}
        </div>
      )}
    </div>
  );
}
