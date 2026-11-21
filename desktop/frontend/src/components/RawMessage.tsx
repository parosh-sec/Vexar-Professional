import { useMemo, useRef, useState } from "react";
import Icon from "./Icon";
import { copyText, downloadFile } from "../lib/api";
import { notify } from "../lib/toast";

interface RawMessageProps {
  title: string;
  value: string;
  editable?: boolean;
  onChange?: (v: string) => void;
  placeholder?: string;
  defaultMode?: "highlight" | "raw";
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

export default function RawMessage({
  title,
  value,
  editable = false,
  onChange,
  placeholder,
  defaultMode = "highlight",
}: RawMessageProps) {
  const [mode, setMode] = useState<"highlight" | "raw">(defaultMode);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [prettyJson, setPrettyJson] = useState(true);

  const backdropRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);

  // Split headers and body
  const { headerLines, bodyText, isJson, parsedJsonStr, matchCount } = useMemo(() => {
    if (!value) {
      return {
        headerLines: [],
        bodyText: "",
        isJson: false,
        parsedJsonStr: "",
        matchCount: 0,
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

    let count = 0;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      let pos = value.toLowerCase().indexOf(q);
      while (pos !== -1) {
        count++;
        pos = value.toLowerCase().indexOf(q, pos + q.length);
      }
    }

    return {
      headerLines: lines,
      bodyText: body,
      isJson: isJ,
      parsedJsonStr: prettyStr,
      matchCount: count,
    };
  }, [value, searchQuery]);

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
    <div className="msg" style={{ height: "100%", display: "flex", flexDirection: "column" }}>
      {/* Header bar with title and interactive formatting controls */}
      <div className="msg-head row" style={{ alignItems: "center" }}>
        <span style={{ fontWeight: 600 }}>{title}</span>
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
            onClick={() => setSearchOpen((v) => !v)}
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
        </div>
      </div>

      {/* Inline Search / Find Bar */}
      {searchOpen && (
        <div className="http-search-bar">
          <Icon name="search" size={12} />
          <input
            className="http-search-input mono"
            placeholder="Find in message…"
            autoFocus
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
          {searchQuery && (
            <span className="dim" style={{ fontSize: 10.5 }}>
              {matchCount} {matchCount === 1 ? "match" : "matches"}
            </span>
          )}
          <span className="grow" />
          <button
            className="icon-btn"
            style={{ padding: "1px 5px", fontSize: 10 }}
            onClick={() => {
              setSearchOpen(false);
              setSearchQuery("");
            }}
          >
            ✕
          </button>
        </div>
      )}

      {/* Main Content Area */}
      {editable ? (
        <div className="code-editor-layer" style={{ flex: 1 }}>
          {mode === "highlight" && (
            <div className="code-editor-backdrop http-highlight-view" ref={backdropRef}>
              {renderHighlightedContent()}
            </div>
          )}
          <textarea
            ref={textareaRef}
            className={`code-editor-textarea ${mode === "raw" ? "plain-mode" : ""}`}
            spellCheck={false}
            value={value}
            placeholder={placeholder}
            onChange={(e) => onChange?.(e.target.value)}
            onScroll={(e) => {
              if (backdropRef.current) {
                backdropRef.current.scrollTop = e.currentTarget.scrollTop;
                backdropRef.current.scrollLeft = e.currentTarget.scrollLeft;
              }
            }}
          />
        </div>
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
