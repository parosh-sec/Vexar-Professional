import { useEffect, useImperativeHandle, useMemo, useRef, forwardRef } from "react";
import type { TextareaHTMLAttributes } from "react";
import { Compartment, EditorState, Extension } from "@codemirror/state";
import {
  Decoration,
  DecorationSet,
  EditorView,
  MatchDecorator,
  ViewPlugin,
  ViewUpdate,
  drawSelection,
  highlightActiveLine,
  highlightActiveLineGutter,
  highlightSpecialChars,
  keymap,
  lineNumbers,
} from "@codemirror/view";
import { HighlightStyle, StreamLanguage, StringStream, syntaxHighlighting } from "@codemirror/language";
import { defaultKeymap, history, historyKeymap, indentWithTab } from "@codemirror/commands";
import { closeSearchPanel, highlightSelectionMatches, openSearchPanel, search, searchKeymap } from "@codemirror/search";
import { Tag, tags as t } from "@lezer/highlight";
import { EditorSettings, getEditorSettings } from "../lib/editorSettings";
import {
  computeMinimalDiffAndMapSelection,
  detectBodyLanguage,
  fromEditorLF,
  LARGE_BODY_BYTES,
  splitRawHeadersBody,
  toEditorLF,
} from "../lib/httpEditorUtils";

export interface CodeEditorHandle {
  value: string;
  selectionStart: number;
  selectionEnd: number;
  focus: (opts?: FocusOptions) => void;
  select: () => void;
  setSelectionRange: (start: number, end: number) => void;
  setRangeText: (replacement: string, start: number, end: number, selectMode?: "select" | "start" | "end" | "preserve") => void;
  getBoundingClientRect: () => DOMRect;
  openSearch: () => void;
  closeSearch: () => void;
  setWordWrap: (wrap: boolean) => void;
  setEditable: (editable: boolean) => void;
}

const tHttpGet = Tag.define();
const tHttpPost = Tag.define();
const tHttpPut = Tag.define();
const tHttpDelete = Tag.define();
const tHttpPatch = Tag.define();
const tHttpOther = Tag.define();
const tHttpVersion = Tag.define();
const tHttpStatus2 = Tag.define();
const tHttpStatus3 = Tag.define();
const tHttpStatus4 = Tag.define();
const tHttpStatus5 = Tag.define();
const tHttpStatusReason = Tag.define();
const tHttpPath = Tag.define();
const tHttpHost = Tag.define();
const tHttpQueryKey = Tag.define();
const tHttpQueryVal = Tag.define();
const tHttpHeaderKey = Tag.define();
const tHttpHeaderHostVal = Tag.define();
const tHttpHeaderTokenVal = Tag.define();
const tHttpHeaderVal = Tag.define();

const HTTP_TOKEN_TABLE: Record<string, Tag> = {
  httpGet: tHttpGet,
  httpPost: tHttpPost,
  httpPut: tHttpPut,
  httpDelete: tHttpDelete,
  httpPatch: tHttpPatch,
  httpOther: tHttpOther,
  httpVersion: tHttpVersion,
  httpStatus2: tHttpStatus2,
  httpStatus3: tHttpStatus3,
  httpStatus4: tHttpStatus4,
  httpStatus5: tHttpStatus5,
  httpStatusReason: tHttpStatusReason,
  httpPath: tHttpPath,
  httpHost: tHttpHost,
  httpQueryKey: tHttpQueryKey,
  httpQueryVal: tHttpQueryVal,
  httpHeaderKey: tHttpHeaderKey,
  httpHeaderHostVal: tHttpHeaderHostVal,
  httpHeaderTokenVal: tHttpHeaderTokenVal,
  httpHeaderVal: tHttpHeaderVal,
  propertyName: t.propertyName,
  string: t.string,
  number: t.number,
  bool: t.bool,
  null: t.null,
  keyword: t.keyword,
  tagName: t.tagName,
  attributeName: t.attributeName,
  angleBracket: t.angleBracket,
  variableName: t.variableName,
  operator: t.operator,
  punctuation: t.punctuation,
  comment: t.comment,
};

interface HttpLexState {
  phase: "first" | "headers" | "header_val" | "body";
  lineKind: "request" | "response" | "";
  statusSeen: boolean;
  inQuery: boolean;
  headerName: string;
  inString: boolean;
  escaped: boolean;
  quoteChar: string;
  inComment: boolean;
  isTag: boolean;
  bodyBytes: number;
}

const TOKEN_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-csrf-token",
  "x-xsrf-token",
]);

const HOST_HEADERS = new Set([
  "host",
  "origin",
  "referer",
  "location",
  "x-forwarded-host",
]);

function methodTokenFor(method: string): string {
  switch (method.toUpperCase()) {
    case "GET": return "httpGet";
    case "POST": return "httpPost";
    case "PUT": return "httpPut";
    case "DELETE": return "httpDelete";
    case "PATCH": return "httpPatch";
    default: return "httpOther";
  }
}

function createHttpLanguage(
  bodyLang: "json" | "html" | "xml" | "javascript" | "yaml" | "plain",
  enableColors: boolean,
  initialPhase: "first" | "body" = "first"
) {
  return StreamLanguage.define<HttpLexState>({
    tokenTable: HTTP_TOKEN_TABLE,
    startState: () => ({
      phase: initialPhase,
      lineKind: "",
      statusSeen: false,
      inQuery: false,
      headerName: "",
      inString: false,
      escaped: false,
      quoteChar: '"',
      inComment: false,
      isTag: false,
      bodyBytes: 0,
    }),
    token(stream: StringStream, state: HttpLexState): string | null {
      if (!enableColors) {
        stream.skipToEnd();
        return null;
      }

      if (stream.sol()) {
        if (state.phase === "header_val") {
          state.phase = "headers";
          state.headerName = "";
        }
        if (stream.eol()) {
          if (state.phase === "first" || state.phase === "headers") {
            state.phase = "body";
          }
          return null;
        }
      }

      if (state.phase === "first") {
        const finishFirst = (tok: string | null) => {
          if (stream.eol()) {
            state.phase = "headers";
            state.inQuery = false;
          }
          return tok;
        };

        if (stream.sol()) {
          const ver = stream.match(/^HTTP\/\S+/i);
          if (ver) {
            state.lineKind = "response";
            return finishFirst("httpVersion");
          }
          const meth = stream.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\b/i);
          if (meth && typeof meth !== "boolean") {
            state.lineKind = "request";
            return finishFirst(methodTokenFor(meth[1]));
          }
        }

        if (stream.eatSpace()) {
          state.inQuery = false;
          return finishFirst(null);
        }

        if (state.lineKind === "response") {
          if (!state.statusSeen) {
            const code = stream.match(/^[1-5]\d{2}(?=\s|$)/);
            if (code && typeof code !== "boolean") {
              state.statusSeen = true;
              const d = code[0][0];
              return finishFirst(
                d === "2" ? "httpStatus2" : d === "3" ? "httpStatus3" : d === "4" ? "httpStatus4" : d === "5" ? "httpStatus5" : "number"
              );
            }
          }
          stream.skipToEnd();
          return finishFirst("httpStatusReason");
        }

        if (stream.match(/^HTTP\/\S+$/i)) {
          return finishFirst("httpVersion");
        }
        if (stream.match(/^https?:\/\/[^/\s?#]+/i)) {
          return finishFirst("httpHost");
        }
        const ch = stream.peek();
        if (ch === "?") {
          stream.next();
          state.inQuery = true;
          return finishFirst("punctuation");
        }
        if (state.inQuery) {
          if (ch === "&" || ch === "=") {
            stream.next();
            return finishFirst("punctuation");
          }
          if (stream.match(/^[^=&\s]+(?==)/)) {
            return finishFirst("httpQueryKey");
          }
          if (stream.match(/^[^&\s]+/)) {
            return finishFirst("httpQueryVal");
          }
        } else if (stream.match(/^[^?\s]+/)) {
          return finishFirst("httpPath");
        }
        stream.next();
        return finishFirst(null);
      }

      if (state.phase === "headers") {
        if (stream.sol() && stream.eol()) {
          state.phase = "body";
          state.headerName = "";
          return null;
        }
        if (stream.sol()) {
          const m = stream.match(/^[^:\s]+(?=\s*:)/);
          if (m && typeof m !== "boolean") {
            state.headerName = m[0].toLowerCase();
            return "httpHeaderKey";
          }
        }
        if (stream.match(/^\s*:/)) {
          state.phase = "header_val";
          return "punctuation";
        }
        stream.skipToEnd();
        return "httpHeaderVal";
      }

      if (state.phase === "header_val") {
        if (stream.eatSpace()) {
          if (stream.eol()) {
            state.phase = "headers";
            state.headerName = "";
          }
          return null;
        }
        stream.skipToEnd();
        const hdr = state.headerName;
        state.phase = "headers";
        state.headerName = "";
        if (HOST_HEADERS.has(hdr)) return "httpHeaderHostVal";
        if (TOKEN_HEADERS.has(hdr)) return "httpHeaderTokenVal";
        return "httpHeaderVal";
      }

      // Body lexing (capped cleanly above LARGE_BODY_BYTES for fast rendering).
      if (stream.sol()) {
        state.bodyBytes += stream.string.length + 1;
      }
      if ((state.bodyBytes - stream.string.length - 1 + stream.pos) > LARGE_BODY_BYTES || bodyLang === "plain") {
        stream.skipToEnd();
        return null;
      }

      if (bodyLang === "json" || bodyLang === "javascript") {
        if (state.inComment && bodyLang === "javascript") {
          while (!stream.eol()) {
            if (stream.match("*/")) {
              state.inComment = false;
              break;
            }
            stream.next();
          }
          return "comment";
        }
        if (state.inString) {
          while (!stream.eol()) {
            const c = stream.next();
            if (state.escaped) {
              state.escaped = false;
            } else if (c === "\\") {
              state.escaped = true;
            } else if (c === state.quoteChar) {
              state.inString = false;
              break;
            }
          }
          return "string";
        }
        if (stream.eatSpace()) return null;
        const ch = stream.peek();
        if (ch === '"' || (bodyLang === "javascript" && (ch === "'" || ch === "`"))) {
          const q = stream.next()!;
          let esc = false;
          let closed = false;
          while (!stream.eol()) {
            const c = stream.next();
            if (esc) {
              esc = false;
            } else if (c === "\\") {
              esc = true;
            } else if (c === q) {
              closed = true;
              break;
            }
          }
          if (!closed && q === "`" && bodyLang === "javascript") {
            state.inString = true;
            state.quoteChar = q;
            state.escaped = esc;
          }
          if (bodyLang === "json" && stream.match(/\s*(?=:)/, false)) {
            return "propertyName";
          }
          return "string";
        }
        if (bodyLang === "javascript") {
          if (stream.match(/^\/\/.*/)) return "comment";
          if (stream.match("/*")) {
            state.inComment = true;
            while (!stream.eol()) {
              if (stream.match("*/")) {
                state.inComment = false;
                break;
              }
              stream.next();
            }
            return "comment";
          }
        }
        if (stream.match(/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/)) return "number";
        if (stream.match(/^(?:true|false)\b/)) return "bool";
        if (stream.match(/^null\b/)) return "null";
        if (bodyLang === "javascript" && stream.match(/^(?:undefined|const|let|var|function|return|async|await|if|else|for|while|switch|case|break|new|typeof|import|export|from|class|try|catch|throw)\b/)) {
          return "keyword";
        }
        if (ch === "{" || ch === "}" || ch === "[" || ch === "]" || ch === ":" || ch === ",") {
          stream.next();
          return "punctuation";
        }
        if (stream.match(/^[A-Za-z_$][\w$]*/)) return "variableName";
        stream.next();
        return null;
      }

      if (bodyLang === "html" || bodyLang === "xml") {
        if (state.inComment) {
          while (!stream.eol()) {
            if (stream.match("-->")) {
              state.inComment = false;
              break;
            }
            stream.next();
          }
          return "comment";
        }
        if (stream.eatSpace()) return null;
        if (stream.match("<!--")) {
          state.inComment = true;
          while (!stream.eol()) {
            if (stream.match("-->")) {
              state.inComment = false;
              break;
            }
            stream.next();
          }
          return "comment";
        }
        if (stream.match(/^<\/?[A-Za-z_][\w:-]*/)) {
          state.isTag = true;
          return "tagName";
        }
        if (stream.match(/^\/?>/)) {
          state.isTag = false;
          return "angleBracket";
        }
        if (state.isTag) {
          if (stream.match(/^[A-Za-z_:][\w:.-]*(?=\s*=)/)) return "attributeName";
          if (stream.peek() === "=") {
            stream.next();
            return "punctuation";
          }
          if (stream.match(/^("[^"]*"|'[^']*')/)) return "string";
        }
        stream.next();
        return null;
      }

      if (bodyLang === "yaml") {
        if (stream.eatSpace()) return null;
        if (stream.match(/^#.*/)) return "comment";
        if (stream.sol() && stream.match(/^-\s+/)) return "operator";
        if (stream.match(/^[A-Za-z0-9_.-]+(?=\s*:)/)) return "propertyName";
        if (stream.peek() === ":") {
          stream.next();
          return "punctuation";
        }
        if (stream.match(/^"(?:[^"\\]|\\.)*"|^'(?:[^'\\]|\\.)*'/)) return "string";
        if (stream.match(/^(?:true|false)\b/i)) return "bool";
        if (stream.match(/^(?:null|~)\b/i)) return "null";
        if (stream.match(/^-?\d+(?:\.\d+)?\b/)) return "number";
        stream.next();
        return null;
      }

      stream.skipToEnd();
      return null;
    },
    blankLine(state: HttpLexState) {
      if (state.phase === "first" || state.phase === "headers" || state.phase === "header_val") {
        state.phase = "body";
        state.headerName = "";
        state.inQuery = false;
      }
    },
  });
}

const vexarHighlightStyle = HighlightStyle.define([
  { tag: tHttpGet, color: "var(--tok-method-get)", fontWeight: "700" },
  { tag: tHttpPost, color: "var(--tok-method-post)", fontWeight: "700" },
  { tag: tHttpPut, color: "var(--tok-method-put)", fontWeight: "700" },
  { tag: tHttpDelete, color: "var(--tok-method-delete)", fontWeight: "700" },
  { tag: tHttpPatch, color: "var(--tok-method-patch)", fontWeight: "700" },
  { tag: tHttpOther, color: "var(--tok-method-other)", fontWeight: "700" },
  { tag: tHttpVersion, color: "var(--tok-version)", fontWeight: "500" },
  { tag: tHttpStatus2, color: "var(--tok-status-2xx)", fontWeight: "700" },
  { tag: tHttpStatus3, color: "var(--tok-status-3xx)", fontWeight: "700" },
  { tag: tHttpStatus4, color: "var(--tok-status-4xx)", fontWeight: "700" },
  { tag: tHttpStatus5, color: "var(--tok-status-5xx)", fontWeight: "700" },
  { tag: tHttpStatusReason, color: "var(--tok-version)", fontWeight: "500" },
  { tag: tHttpPath, color: "var(--tok-path)", fontWeight: "500" },
  { tag: tHttpHost, color: "var(--tok-header-host)", fontWeight: "600" },
  { tag: tHttpQueryKey, color: "var(--tok-query-key)", fontWeight: "600" },
  { tag: tHttpQueryVal, color: "var(--tok-query-val)" },
  { tag: tHttpHeaderKey, color: "var(--tok-header-key)", fontWeight: "600" },
  { tag: tHttpHeaderHostVal, color: "var(--tok-header-host)", fontWeight: "500" },
  { tag: tHttpHeaderTokenVal, color: "var(--tok-token-val)" },
  { tag: tHttpHeaderVal, color: "var(--tok-header-val)" },
  { tag: t.propertyName, color: "var(--tok-json-key)", fontWeight: "600" },
  { tag: t.string, color: "var(--tok-string)" },
  { tag: t.number, color: "var(--tok-number)" },
  { tag: t.bool, color: "var(--tok-bool)", fontWeight: "600" },
  { tag: t.null, color: "var(--tok-null)", fontWeight: "600" },
  { tag: t.keyword, color: "var(--tok-keyword)", fontWeight: "700" },
  { tag: t.tagName, color: "var(--tok-tag)", fontWeight: "600" },
  { tag: t.attributeName, color: "var(--tok-attr)" },
  { tag: t.angleBracket, color: "var(--tok-bracket)" },
  { tag: t.variableName, color: "var(--tok-var)" },
  { tag: t.operator, color: "var(--tok-punct)" },
  { tag: t.punctuation, color: "var(--tok-punct)" },
  { tag: t.comment, color: "var(--tok-comment)", fontStyle: "italic" },
]);

const vexarEditorTheme = EditorView.theme({
  "&": {
    height: "100%",
    backgroundColor: "var(--editor-bg, var(--bg))",
    color: "var(--text)",
    fontFamily: "var(--editor-font-family, var(--mono))",
    fontSize: "var(--editor-font-size, 12px)",
    lineHeight: "var(--editor-line-height, 1.5)",
  },
  ".cm-scroller": {
    fontFamily: "var(--editor-font-family, var(--mono))",
    fontVariantLigatures: "none",
    fontFeatureSettings: '"liga" 0, "calt" 0',
    lineHeight: "var(--editor-line-height, 1.5)",
    overflow: "auto",
  },
  ".cm-line": {
    padding: "0 10px",
  },
  ".cm-gutters": {
    backgroundColor: "var(--bg-elev)",
    color: "var(--text-muted)",
    borderRight: "1px solid var(--border-subtle)",
    userSelect: "none",
    fontSize: "11px",
  },
  ".cm-activeLineGutter": {
    backgroundColor: "var(--bg-elev-2)",
    color: "var(--text)",
  },
  ".cm-activeLine": {
    backgroundColor: "rgba(255, 255, 255, 0.035)",
  },
  ".cm-selectionLayer": {
    zIndex: "0",
    pointerEvents: "none",
  },
  ".cm-content": {
    caretColor: "var(--accent)",
    fontVariantLigatures: "none",
    fontFeatureSettings: '"liga" 0, "calt" 0',
    padding: "8px 0",
    minHeight: "100%",
    position: "relative",
    zIndex: "1",
  },
  ".cm-selectionBackground": {
    backgroundColor: "rgba(148, 163, 184, 0.28)",
  },
  "&.cm-focused > .cm-scroller > .cm-selectionLayer .cm-selectionBackground, &.cm-focused .cm-selectionBackground": {
    backgroundColor: "rgba(224, 93, 38, 0.42)",
  },
  ".cm-cursor, .cm-dropCursor": {
    borderLeftColor: "var(--accent)",
    borderLeftWidth: "2px",
  },
  ".cm-panels": {
    backgroundColor: "var(--bg-elev)",
    color: "var(--text)",
    borderBottom: "1px solid var(--border)",
    fontFamily: "var(--sans)",
    fontSize: "12px",
  },
  ".cm-panel.cm-search": {
    padding: "6px 10px",
    display: "flex",
    flexWrap: "wrap",
    gap: "6px",
    alignItems: "center",
  },
  ".cm-panel.cm-search input": {
    backgroundColor: "var(--editor-bg)",
    color: "var(--text)",
    border: "1px solid var(--border)",
    borderRadius: "4px",
    padding: "3px 7px",
    fontFamily: "var(--mono)",
    fontSize: "11.5px",
  },
  ".cm-panel.cm-search button": {
    backgroundColor: "var(--bg-elev-2)",
    color: "var(--text)",
    border: "1px solid var(--border)",
    borderRadius: "4px",
    padding: "2px 8px",
    fontSize: "11px",
    cursor: "pointer",
  },
  ".cm-panel.cm-search label": {
    fontSize: "11px",
    color: "var(--text-dim)",
    display: "inline-flex",
    alignItems: "center",
    gap: "3px",
  },
  ".cm-searchMatch": {
    backgroundColor: "rgba(229, 160, 0, 0.28)",
    outline: "1px solid rgba(229, 160, 0, 0.55)",
  },
  ".cm-searchMatch.cm-searchMatch-selected": {
    backgroundColor: "rgba(224, 93, 38, 0.45)",
  },
  ".cm-payload-range": {
    backgroundColor: "rgba(224, 93, 38, 0.16)",
    borderBottom: "1px solid rgba(224, 93, 38, 0.5)",
    borderRadius: "2px",
  },
  ".cm-payload-marker": {
    backgroundColor: "rgba(224, 93, 38, 0.30)",
    color: "var(--accent-2, #ff884d)",
    borderRadius: "2px",
    fontWeight: "inherit",
    boxShadow: "inset 0 0 0 1px rgba(224, 93, 38, 0.65)",
  },
});

function buildPayloadMarkerPlugin(markerText?: string, paired = false): Extension {
  if (!markerText) return [];
  const escaped = markerText.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const decoList: Extension[] = [];
  if (paired) {
    const rangeDec = new MatchDecorator({
      regexp: new RegExp(`${escaped}[^\\r\\n${escaped}]*${escaped}`, "g"),
      decoration: Decoration.mark({ class: "cm-payload-range" }),
    });
    decoList.push(
      ViewPlugin.fromClass(
        class {
          decorations: DecorationSet;
          constructor(view: EditorView) {
            this.decorations = rangeDec.createDeco(view);
          }
          update(update: ViewUpdate) {
            this.decorations = rangeDec.updateDeco(update, this.decorations);
          }
        },
        { decorations: (v) => v.decorations }
      )
    );
  }
  const decorator = new MatchDecorator({
    regexp: new RegExp(escaped, "g"),
    decoration: Decoration.mark({ class: "cm-payload-marker" }),
  });
  decoList.push(
    ViewPlugin.fromClass(
      class {
        decorations: DecorationSet;
        constructor(view: EditorView) {
          this.decorations = decorator.createDeco(view);
        }
        update(update: ViewUpdate) {
          this.decorations = decorator.updateDeco(update, this.decorations);
        }
      },
      { decorations: (v) => v.decorations }
    )
  );
  return decoList;
}

export interface CodeEditorProps {
  value: string;
  language?: "http" | "json" | "html" | "xml" | "javascript" | "yaml" | "plain";
  editable?: boolean;
  onChange?: (val: string) => void;
  syntaxColors?: boolean;
  wordWrap?: boolean;
  editLineEndings?: "lf" | "crlf";
  placeholder?: string;
  ariaLabel?: string;
  payloadMarkers?: { text: string; paired: boolean };
  editorAttributes?: Pick<TextareaHTMLAttributes<HTMLTextAreaElement>, "aria-describedby" | "onContextMenu" | "onKeyDown">;
}

const CodeEditor = forwardRef<CodeEditorHandle, CodeEditorProps>(function CodeEditor(
  {
    value,
    language = "http",
    editable = false,
    onChange,
    syntaxColors = true,
    wordWrap,
    editLineEndings = "crlf",
    placeholder,
    ariaLabel,
    payloadMarkers,
    editorAttributes,
  },
  ref
) {
  const hostRef = useRef<HTMLDivElement>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const lineEndingRef = useRef(editLineEndings);
  lineEndingRef.current = editLineEndings;
  const lastEmittedRef = useRef<string | null>(null);

  const settings = useMemo(() => getEditorSettings(), []);
  const effectiveWrap = wordWrap ?? settings.wrap;

  const langComp = useRef(new Compartment());
  const readOnlyComp = useRef(new Compartment());
  const wrapComp = useRef(new Compartment());
  const markerComp = useRef(new Compartment());
  const tabComp = useRef(new Compartment());

  const { headersRaw, body } = useMemo(
    () => (language === "http" ? splitRawHeadersBody(value) : { headersRaw: "", body: value }),
    [value, language]
  );
  const bodyLang = useMemo<"json" | "html" | "xml" | "javascript" | "yaml" | "plain">(() => {
    if (language === "json") return "json";
    if (language === "html") return "html";
    if (language === "xml") return "xml";
    if (language === "javascript") return "javascript";
    if (language === "yaml") return "yaml";
    if (language === "plain") return "plain";
    return detectBodyLanguage(headersRaw, body);
  }, [language, headersRaw, body]);
  const hasHttpStartLine = useMemo(() => {
    if (language !== "http") return false;
    const firstLine = (value || "").split(/\r?\n/, 1)[0]?.trimStart() || "";
    return /^(?:HTTP\/\S+\s+\d{3}|[A-Za-z]{2,12}\s+\S+)/i.test(firstLine);
  }, [language, value]);
  const initialPhase = language === "http" && hasHttpStartLine ? "first" : "body";
  const lfValue = useMemo(() => toEditorLF(value), [value]);
  const latestLfRef = useRef(lfValue);
  latestLfRef.current = lfValue;

  useImperativeHandle(
    ref,
    () => ({
      get value() {
        return viewRef.current?.state.doc.toString() ?? latestLfRef.current;
      },
      get selectionStart() {
        return viewRef.current?.state.selection.main.from ?? 0;
      },
      get selectionEnd() {
        return viewRef.current?.state.selection.main.to ?? 0;
      },
      focus(opts?: FocusOptions) {
        const view = viewRef.current;
        if (!view) return;
        if (opts?.preventScroll && view.contentDOM?.focus) {
          view.contentDOM.focus({ preventScroll: true });
          return;
        }
        view.focus();
      },
      select() {
        const view = viewRef.current;
        if (!view) return;
        view.dispatch({ selection: { anchor: 0, head: view.state.doc.length } });
      },
      setSelectionRange(start: number, end: number) {
        const view = viewRef.current;
        if (!view) return;
        const max = view.state.doc.length;
        view.dispatch({
          selection: {
            anchor: Math.max(0, Math.min(start, max)),
            head: Math.max(0, Math.min(end, max)),
          },
        });
      },
      setRangeText(replacement: string, start: number, end: number, selectMode = "end") {
        const view = viewRef.current;
        if (!view) return;
        const max = view.state.doc.length;
        const from = Math.max(0, Math.min(start, max));
        const to = Math.max(from, Math.min(end, max));
        const prev = view.state.selection.main;
        const delta = replacement.length - (to - from);
        const mapKeep = (pos: number) => {
          if (pos <= from) return pos;
          if (pos >= to) return Math.max(0, pos + delta);
          return Math.min(from + replacement.length, pos);
        };
        const anchor = selectMode === "start" ? from : selectMode === "select" ? from : selectMode === "preserve" ? mapKeep(prev.anchor) : from + replacement.length;
        const head = selectMode === "select" ? from + replacement.length : selectMode === "preserve" ? mapKeep(prev.head) : anchor;
        view.dispatch({
          changes: { from, to, insert: replacement },
          selection: { anchor, head },
        });
      },
      getBoundingClientRect() {
        return hostRef.current?.getBoundingClientRect() ?? new DOMRect();
      },
      openSearch() {
        const view = viewRef.current;
        if (view) openSearchPanel(view);
      },
      closeSearch() {
        const view = viewRef.current;
        if (view) closeSearchPanel(view);
      },
      setWordWrap(nextWrap: boolean) {
        viewRef.current?.dispatch({
          effects: wrapComp.current.reconfigure(nextWrap ? EditorView.lineWrapping : []),
        });
      },
      setEditable(nextEditable: boolean) {
        viewRef.current?.dispatch({
          effects: readOnlyComp.current.reconfigure([
            EditorState.readOnly.of(!nextEditable),
            EditorView.editable.of(nextEditable),
          ]),
        });
      },
    }),
    []
  );

  useEffect(() => {
    const parent = hostRef.current;
    if (!parent) return;

    const initialSettings: EditorSettings = getEditorSettings();
    const blinkRate = document.documentElement.getAttribute("data-reduced-effects") === "1" ? 0 : 1200;
    const state = EditorState.create({
      doc: lfValue,
      extensions: [
        lineNumbers(),
        highlightSpecialChars(),
        history(),
        drawSelection({ cursorBlinkRate: blinkRate }),
        highlightActiveLine(),
        highlightActiveLineGutter(),
        highlightSelectionMatches(),
        syntaxHighlighting(vexarHighlightStyle),
        vexarEditorTheme,
        search({ top: true }),
        keymap.of([indentWithTab, ...defaultKeymap, ...historyKeymap, ...searchKeymap]),
        tabComp.current.of(EditorState.tabSize.of(initialSettings.tabSize)),
        readOnlyComp.current.of([
          EditorState.readOnly.of(!editable),
          EditorView.editable.of(editable),
        ]),
        wrapComp.current.of(effectiveWrap ? EditorView.lineWrapping : []),
        langComp.current.of(createHttpLanguage(bodyLang, syntaxColors, initialPhase)),
        markerComp.current.of(buildPayloadMarkerPlugin(payloadMarkers?.text, payloadMarkers?.paired)),
        EditorView.contentAttributes.of({
          "aria-label": ariaLabel || "HTTP message",
          ...(editorAttributes?.["aria-describedby"]
            ? { "aria-describedby": editorAttributes["aria-describedby"] }
            : {}),
        }),
        EditorView.updateListener.of((update) => {
          if (!update.docChanged) return;
          const docStr = update.state.doc.toString();
          const out = fromEditorLF(docStr, lineEndingRef.current);
          lastEmittedRef.current = out;
          onChangeRef.current?.(out);
        }),
      ],
    });

    const view = new EditorView({ state, parent });
    viewRef.current = view;
    (parent as any).__vexarEditorView = view;

    const onSettings = (e: Event) => {
      const s = (e as CustomEvent<EditorSettings>).detail;
      view.dispatch({
        effects: [
          tabComp.current.reconfigure(EditorState.tabSize.of(s.tabSize)),
          ...(wordWrap === undefined
            ? [wrapComp.current.reconfigure(s.wrap ? EditorView.lineWrapping : [])]
            : []),
        ],
      });
    };
    window.addEventListener("vexar:editor-settings", onSettings);

    return () => {
      window.removeEventListener("vexar:editor-settings", onSettings);
      delete (parent as any).__vexarEditorView;
      view.destroy();
      viewRef.current = null;
    };
  }, []);

  // Sync external document updates without recreating the CodeMirror view
  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    if (lastEmittedRef.current === value) {
      lastEmittedRef.current = null;
      return;
    }
    const currentLF = view.state.doc.toString();
    if (currentLF === lfValue) return;
    const prevSel = view.state.selection.main;
    const mapped = computeMinimalDiffAndMapSelection(currentLF, lfValue, prevSel.anchor, prevSel.head);
    view.dispatch({
      changes: { from: mapped.from, to: mapped.to, insert: mapped.insert },
      selection: { anchor: mapped.anchor, head: mapped.head },
    });
  }, [lfValue, value]);

  useEffect(() => {
    viewRef.current?.dispatch({
      effects: langComp.current.reconfigure(createHttpLanguage(bodyLang, syntaxColors, initialPhase)),
    });
  }, [bodyLang, syntaxColors, initialPhase]);

  useEffect(() => {
    viewRef.current?.dispatch({
      effects: readOnlyComp.current.reconfigure([
        EditorState.readOnly.of(!editable),
        EditorView.editable.of(editable),
      ]),
    });
  }, [editable]);

  useEffect(() => {
    viewRef.current?.dispatch({
      effects: wrapComp.current.reconfigure(effectiveWrap ? EditorView.lineWrapping : []),
    });
  }, [effectiveWrap]);

  useEffect(() => {
    viewRef.current?.dispatch({
      effects: markerComp.current.reconfigure(buildPayloadMarkerPlugin(payloadMarkers?.text, payloadMarkers?.paired)),
    });
  }, [payloadMarkers?.text, payloadMarkers?.paired]);

  return (
    <div
      className="cm-host"
      style={{ flex: 1, minHeight: 0, position: "relative", overflow: "hidden" }}
      data-placeholder={placeholder && !value ? placeholder : undefined}
      onContextMenu={editorAttributes?.onContextMenu as any}
      onKeyDown={editorAttributes?.onKeyDown as any}
    >
      <div ref={hostRef} className="cm-host-inner" />
      {placeholder && !value && (
        <div className="cm-empty-placeholder dim">{placeholder}</div>
      )}
    </div>
  );
});

export default CodeEditor;
