import { useEffect, useImperativeHandle, useMemo, useRef, useState, forwardRef } from "react";
import type { TextareaHTMLAttributes } from "react";
import { Annotation, ChangeSet, Compartment, EditorSelection, EditorState, Extension, RangeSetBuilder, StateField, Transaction } from "@codemirror/state";
import {
  Decoration,
  DecorationSet,
  EditorView,
  KeyBinding,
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
import { headerValueRole, useEditorSettings, useEditorTokenStyles } from "../lib/editorSettings";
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

type HistStep = { inv: ChangeSet; sel: EditorSelection };
const histNav = Annotation.define<"undo" | "redo">();
const historyField = StateField.define<{ done: HistStep[]; undone: HistStep[] }>({
  create: () => ({ done: [], undone: [] }),
  update(val, tr) {
    if (!tr.docChanged) return val;
    const nav = tr.annotation(histNav);
    const step: HistStep = { inv: tr.changes.invert(tr.startState.doc), sel: tr.startState.selection };
    if (nav === "undo") return { done: val.done.slice(0, -1), undone: [...val.undone, step].slice(-150) };
    if (nav === "redo") return { done: [...val.done, step].slice(-150), undone: val.undone.slice(0, -1) };
    if (tr.annotation(Transaction.addToHistory) === false) return val;
    return { done: [...val.done, step].slice(-150), undone: [] };
  },
});

const runHist = (view: EditorView, dir: "undo" | "redo") => {
  if (view.state.readOnly) return false;
  const st = view.state.field(historyField);
  const stack = dir === "undo" ? st.done : st.undone;
  const top = stack[stack.length - 1];
  if (!top) return false;
  view.dispatch({ changes: top.inv, selection: top.sel, scrollIntoView: true, annotations: histNav.of(dir) });
  return true;
};

const tinyHistoryKeymap: KeyBinding[] = [
  { key: "Mod-z", run: (v) => runHist(v, "undo") },
  { key: "Mod-Shift-z", run: (v) => runHist(v, "redo") },
  { key: "Mod-y", run: (v) => runHist(v, "redo") },
];

const TOKEN_MARKS: Record<string, Decoration> = {};
[
  "httpGet", "httpPost", "httpPut", "httpDelete", "httpPatch", "httpHead", "httpOptions", "httpOther",
  "httpVersion", "httpStatus1", "httpStatus2", "httpStatus3", "httpStatus4", "httpStatus5",
  "httpStatusReason", "httpPath", "httpHost", "httpQueryKey", "httpQueryVal",
  "httpHeaderKey", "httpHeaderHostVal", "httpHeaderTokenVal", "httpHeaderVal",
  "propertyName", "string", "number", "bool", "null", "keyword", "tagName",
  "attributeName", "angleBracket", "functionName", "variableName", "operator", "punctuation", "comment",
].forEach((name, idx) => {
  TOKEN_MARKS[name] = Decoration.mark({ class: `ct-${idx}` });
});

const stickyRegexpCache = new WeakMap<RegExp, RegExp>();

class LexStream {
  pos = 0;
  constructor(public readonly string: string) {}
  sol() {
    return this.pos === 0;
  }
  eol() {
    return this.pos >= this.string.length;
  }
  peek() {
    return this.pos < this.string.length ? this.string[this.pos] : undefined;
  }
  next() {
    return this.pos < this.string.length ? this.string[this.pos++] : undefined;
  }
  skipToEnd() {
    this.pos = this.string.length;
  }
  eatSpace() {
    const start = this.pos;
    while (this.pos < this.string.length && /\s/.test(this.string[this.pos])) this.pos++;
    return this.pos > start;
  }
  match(pattern: string | RegExp, consume = true): boolean | RegExpExecArray | null {
    if (typeof pattern === "string") {
      if (this.string.startsWith(pattern, this.pos)) {
        if (consume) this.pos += pattern.length;
        return true;
      }
      return false;
    }
    let sticky = stickyRegexpCache.get(pattern);
    if (!sticky) {
      const src = pattern.source.startsWith("^") ? pattern.source.slice(1) : pattern.source;
      const flags = pattern.flags.replace(/[gy]/g, "") + "y";
      sticky = new RegExp(src, flags);
      stickyRegexpCache.set(pattern, sticky);
    }
    sticky.lastIndex = this.pos;
    const m = sticky.exec(this.string);
    if (!m) return null;
    if (consume) this.pos = sticky.lastIndex;
    return m;
  }
}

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

function methodTokenFor(method: string): string {
  switch (method.toUpperCase()) {
    case "GET": return "httpGet";
    case "POST": return "httpPost";
    case "PUT": return "httpPut";
    case "DELETE": return "httpDelete";
    case "PATCH": return "httpPatch";
    case "HEAD": return "httpHead";
    case "OPTIONS": return "httpOptions";
    default: return "httpOther";
  }
}

function nextHttpToken(
  stream: LexStream,
  state: HttpLexState,
  bodyLang: "json" | "html" | "xml" | "javascript" | "yaml" | "plain"
): string | null {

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
              return finishFirst("httpStatus" + code[0][0]);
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
        const role = headerValueRole(hdr);
        if (role === "header-host") return "httpHeaderHostVal";
        if (role === "token-val") return "httpHeaderTokenVal";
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
        if (bodyLang === "javascript" && stream.match(/^[A-Za-z_$][\w$]*(?=\s*\()/)) return "functionName";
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
}

function buildHttpDecorations(
  view: EditorView,
  bodyLang: "json" | "html" | "xml" | "javascript" | "yaml" | "plain",
  enableColors: boolean,
  initialPhase: "first" | "body"
): DecorationSet {
  if (!enableColors || view.visibleRanges.length === 0) return Decoration.none;
  const ranges = view.visibleRanges;
  const maxTo = Math.min(view.state.doc.length, ranges[ranges.length - 1].to);
  const state: HttpLexState = {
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
  };
  const builder = new RangeSetBuilder<Decoration>();
  const endLine = view.state.doc.lineAt(maxTo).number;
  let rIdx = 0;
  for (let ln = 1; ln <= endLine; ln++) {
    const line = view.state.doc.line(ln);
    while (rIdx < ranges.length && ranges[rIdx].to < line.from) rIdx++;
    const visible = rIdx < ranges.length && line.to >= ranges[rIdx].from && line.from <= ranges[rIdx].to;
    if (line.text.length === 0) {
      if (state.phase === "first" || state.phase === "headers" || state.phase === "header_val") {
        state.phase = "body";
        state.headerName = "";
        state.inQuery = false;
      }
      continue;
    }
    if (state.phase === "body" && state.bodyBytes > LARGE_BODY_BYTES) break;
    const stream = new LexStream(line.text);
    while (!stream.eol()) {
      const startPos = stream.pos;
      const tok = nextHttpToken(stream, state, bodyLang);
      if (stream.pos === startPos) stream.next();
      if (tok && visible) {
        const mark = TOKEN_MARKS[tok];
        if (mark) builder.add(line.from + startPos, line.from + stream.pos, mark);
      }
    }
  }
  return builder.finish();
}

function createHttpLanguage(
  bodyLang: "json" | "html" | "xml" | "javascript" | "yaml" | "plain",
  enableColors: boolean,
  initialPhase: "first" | "body" = "first"
): Extension {
  if (!enableColors) return [];
  return ViewPlugin.fromClass(
    class {
      decorations: DecorationSet;
      constructor(view: EditorView) {
        this.decorations = buildHttpDecorations(view, bodyLang, enableColors, initialPhase);
      }
      update(update: ViewUpdate) {
        if (update.docChanged || update.viewportChanged) {
          this.decorations = buildHttpDecorations(update.view, bodyLang, enableColors, initialPhase);
        }
      }
    },
    { decorations: (v) => v.decorations }
  );
}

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
    syntaxColors,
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

  const settings = useEditorSettings();
  const tokenStyles = useEditorTokenStyles(settings);
  const effectiveColors = syntaxColors ?? true;
  const effectiveWrap = wordWrap ?? settings.wrap;

  const langComp = useRef(new Compartment());
  const readOnlyComp = useRef(new Compartment());
  const wrapComp = useRef(new Compartment());
  const markerComp = useRef(new Compartment());
  const tabComp = useRef(new Compartment());
  const searchComp = useRef(new Compartment());

  const [findOpen, setFindOpen] = useState(false);
  const [findQuery, setFindQuery] = useState("");
  const [findCase, setFindCase] = useState(false);
  const [activeMatchIdx, setActiveMatchIdx] = useState(0);
  const findInputRef = useRef<HTMLInputElement>(null);

  const openFindBar = () => {
    const view = viewRef.current;
    if (view) {
      const sel = view.state.selection.main;
      if (!sel.empty && sel.to - sel.from <= 160) {
        const picked = view.state.sliceDoc(sel.from, sel.to);
        if (!picked.includes("\n")) setFindQuery(picked);
      }
    }
    setFindOpen(true);
    setTimeout(() => {
      findInputRef.current?.focus();
      findInputRef.current?.select();
    }, 0);
  };
  const closeFindBar = () => {
    setFindOpen(false);
    setFindQuery("");
    viewRef.current?.focus();
  };
  const openFindRef = useRef(openFindBar);
  openFindRef.current = openFindBar;
  const closeFindRef = useRef(closeFindBar);
  closeFindRef.current = closeFindBar;

  const { headersRaw, body } = useMemo(
    () => (language === "http" ? splitRawHeadersBody(value) : { headersRaw: "", body: value }),
    [value, language]
  );
  const bodyLang = useMemo<"json" | "html" | "xml" | "javascript" | "yaml" | "plain">(
    () => (language === "http" ? detectBodyLanguage(headersRaw, body) : language),
    [language, headersRaw, body]
  );
  const hasHttpStartLine = useMemo(() => {
    if (language !== "http") return false;
    const firstLine = (value || "").split(/\r?\n/, 1)[0]?.trimStart() || "";
    return /^(?:HTTP\/\S+\s+\d{3}|[A-Za-z]{2,12}\s+\S+)/i.test(firstLine);
  }, [language, value]);
  const initialPhase = language === "http" && hasHttpStartLine ? "first" : "body";
  const lfValue = useMemo(() => toEditorLF(value), [value]);
  const latestLfRef = useRef(lfValue);
  latestLfRef.current = lfValue;

  const findMatches = useMemo(() => {
    if (!findOpen || !findQuery) return [] as Array<{ from: number; to: number }>;
    const hay = findCase ? lfValue : lfValue.toLowerCase();
    const needle = findCase ? findQuery : findQuery.toLowerCase();
    if (!needle) return [];
    const out: Array<{ from: number; to: number }> = [];
    let pos = 0;
    while (out.length < 5000) {
      const idx = hay.indexOf(needle, pos);
      if (idx < 0) break;
      out.push({ from: idx, to: idx + needle.length });
      pos = idx + Math.max(1, needle.length);
    }
    return out;
  }, [findOpen, findQuery, findCase, lfValue]);

  const jumpToMatch = (idx: number) => {
    if (findMatches.length === 0) return;
    const norm = ((idx % findMatches.length) + findMatches.length) % findMatches.length;
    setActiveMatchIdx(norm);
    const m = findMatches[norm];
    viewRef.current?.dispatch({
      selection: { anchor: m.from, head: m.to },
      effects: EditorView.scrollIntoView(m.from, { y: "center" }),
    });
  };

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
        openFindRef.current();
      },
      closeSearch() {
        closeFindRef.current();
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

    const blinkRate = document.documentElement.getAttribute("data-reduced-effects") === "1" ? 0 : 1200;
    const state = EditorState.create({
      doc: lfValue,
      extensions: [
        lineNumbers(),
        highlightSpecialChars(),
        historyField,
        drawSelection({ cursorBlinkRate: blinkRate }),
        highlightActiveLine(),
        highlightActiveLineGutter(),
        keymap.of([
          {
            key: "Tab",
            run: (view) => {
              if (view.state.readOnly) return false;
              view.dispatch(view.state.replaceSelection(" ".repeat(view.state.tabSize)));
              return true;
            },
          },
          {
            key: "Enter",
            run: (view) => {
              if (view.state.readOnly) return false;
              view.dispatch(view.state.replaceSelection("\n"));
              return true;
            },
          },
          {
            key: "Mod-a",
            run: (view) => {
              view.dispatch({ selection: { anchor: 0, head: view.state.doc.length } });
              return true;
            },
          },
          {
            key: "Mod-f",
            run: () => {
              openFindRef.current();
              return true;
            },
          },
          {
            key: "Escape",
            run: () => {
              closeFindRef.current();
              return false;
            },
          },
          ...tinyHistoryKeymap,
        ] as KeyBinding[]),
        tabComp.current.of(EditorState.tabSize.of(settings.tabSize)),
        readOnlyComp.current.of([
          EditorState.readOnly.of(!editable),
          EditorView.editable.of(editable),
        ]),
        wrapComp.current.of(effectiveWrap ? EditorView.lineWrapping : []),
        langComp.current.of(createHttpLanguage(bodyLang, effectiveColors, initialPhase)),
        markerComp.current.of(buildPayloadMarkerPlugin(payloadMarkers?.text, payloadMarkers?.paired)),
        searchComp.current.of([]),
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

    return () => {
      delete (parent as any).__vexarEditorView;
      view.destroy();
      viewRef.current = null;
    };
  }, []);

  useEffect(() => {
    viewRef.current?.dispatch({ effects: tabComp.current.reconfigure(EditorState.tabSize.of(settings.tabSize)) });
  }, [settings.tabSize]);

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
      annotations: Transaction.addToHistory.of(false),
    });
  }, [lfValue, value]);

  useEffect(() => {
    viewRef.current?.dispatch({
      effects: langComp.current.reconfigure(createHttpLanguage(bodyLang, effectiveColors, initialPhase)),
    });
  }, [bodyLang, effectiveColors, initialPhase]);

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

  useEffect(() => {
    const view = viewRef.current;
    if (!view) return;
    if (!findOpen || findMatches.length === 0) {
      view.dispatch({ effects: searchComp.current.reconfigure([]) });
      return;
    }
    const normIdx = Math.min(activeMatchIdx, findMatches.length - 1);
    const builder = new RangeSetBuilder<Decoration>();
    for (let i = 0; i < findMatches.length; i++) {
      const m = findMatches[i];
      if (m.to <= view.state.doc.length) {
        builder.add(
          m.from,
          m.to,
          Decoration.mark({
            class: i === normIdx ? "cm-searchMatch cm-searchMatch-selected" : "cm-searchMatch",
          })
        );
      }
    }
    const decos = builder.finish();
    view.dispatch({ effects: searchComp.current.reconfigure(EditorView.decorations.of(decos)) });
  }, [findOpen, findMatches, activeMatchIdx]);

  return (
    <div
      className="cm-host"
      style={{ ...tokenStyles, flex: 1, minHeight: 0, position: "relative", overflow: "hidden", display: "flex", flexDirection: "column" }}
      data-placeholder={placeholder && !value ? placeholder : undefined}
      onContextMenu={editorAttributes?.onContextMenu as any}
      onKeyDown={editorAttributes?.onKeyDown as any}
    >
      {findOpen && (
        <div className="cm-panels sh0">
          <div className="cm-panel cm-search">
            <input
              ref={findInputRef}
              value={findQuery}
              placeholder="Find..."
              aria-label="Find in message"
              onChange={(e) => {
                setFindQuery(e.target.value);
                setActiveMatchIdx(0);
              }}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  e.preventDefault();
                  closeFindBar();
                } else if (e.key === "Enter") {
                  e.preventDefault();
                  jumpToMatch(activeMatchIdx + (e.shiftKey ? -1 : 1));
                }
              }}
            />
            <button type="button" onClick={() => jumpToMatch(activeMatchIdx - 1)} disabled={findMatches.length === 0}>Prev</button>
            <button type="button" onClick={() => jumpToMatch(activeMatchIdx + 1)} disabled={findMatches.length === 0}>Next</button>
            <label>
              <input type="checkbox" checked={findCase} onChange={(e) => setFindCase(e.target.checked)} />
              Aa
            </label>
            <span className="dim mono fs11">
              {findQuery ? `${findMatches.length ? (activeMatchIdx % findMatches.length) + 1 : 0}/${findMatches.length}` : ""}
            </span>
            <button type="button" onClick={closeFindBar} style={{ marginLeft: "auto" }} aria-label="Close search">×</button>
          </div>
        </div>
      )}
      <div style={{ flex: 1, minHeight: 0, position: "relative" }}>
        <div ref={hostRef} className="cm-host-inner" />
        {placeholder && !value && (
          <div className="cm-empty-placeholder dim">{placeholder}</div>
        )}
      </div>
    </div>
  );
});

export default CodeEditor;
