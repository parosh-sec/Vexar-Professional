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
import { tags as t } from "@lezer/highlight";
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

interface HttpLexState {
  phase: "first" | "headers" | "header_val" | "body";
  inString: boolean;
  escaped: boolean;
  quoteChar: string;
  isTag: boolean;
  bodyBytes: number;
}

function createHttpLanguage(
  bodyLang: "json" | "html" | "xml" | "javascript" | "yaml" | "plain",
  enableColors: boolean,
  initialPhase: "first" | "body" = "first"
) {
  return StreamLanguage.define<HttpLexState>({
    startState: () => ({
      phase: initialPhase,
      inString: false,
      escaped: false,
      quoteChar: '"',
      isTag: false,
      bodyBytes: 0,
    }),
    token(stream: StringStream, state: HttpLexState): string | null {
      if (!enableColors) {
        stream.skipToEnd();
        return null;
      }

      if (stream.sol()) {
        if (state.phase === "header_val") state.phase = "headers";
        if (stream.eol()) {
          if (state.phase === "first" || state.phase === "headers") {
            state.phase = "body";
          }
          return null;
        }
      }

      if (state.phase === "first") {
        if (stream.sol() && stream.match(/^HTTP\/\S+/i)) {
          return "meta";
        }
        if (stream.sol() && stream.match(/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\b/i)) {
          return "keyword";
        }
        if (stream.match(/\b[1-5]\d{2}\b/)) {
          return "number";
        }
        if (stream.match(/\s+HTTP\/\S+$/i)) {
          state.phase = "headers";
          return "meta";
        }
        if (stream.match(/\S+/)) {
          return "string";
        }
        stream.next();
        if (stream.eol()) state.phase = "headers";
        return null;
      }

      if (state.phase === "headers") {
        if (stream.sol() && stream.eol()) {
          state.phase = "body";
          return null;
        }
        if (stream.sol()) {
          const m = stream.match(/^[^:\s]+(?=\s*:)/);
          if (m) return "propertyName";
        }
        if (stream.peek() === ":") {
          stream.next();
          state.phase = "header_val";
          return "operator";
        }
        stream.skipToEnd();
        state.phase = "headers";
        return "atom";
      }

      if (state.phase === "header_val") {
        stream.skipToEnd();
        state.phase = "headers";
        return "string";
      }

      // Body lexing (capped cleanly above LARGE_BODY_BYTES for fast rendering).
      // Advance once per line at sol(), plus current offset, so single-line minified payloads highlight up to LARGE_BODY_BYTES.
      if (stream.sol()) {
        state.bodyBytes += stream.string.length + 1;
      }
      if ((state.bodyBytes - stream.string.length - 1 + stream.pos) > LARGE_BODY_BYTES || bodyLang === "plain") {
        stream.skipToEnd();
        return null;
      }

      if (bodyLang === "json" || bodyLang === "javascript") {
        if (stream.eatSpace()) return null;
        const ch = stream.peek();
        if (ch === '"' || (bodyLang === "javascript" && (ch === "'" || ch === "`"))) {
          const q = stream.next()!;
          let esc = false;
          while (!stream.eol()) {
            const c = stream.next();
            if (esc) {
              esc = false;
            } else if (c === "\\") {
              esc = true;
            } else if (c === q) {
              break;
            }
          }
          if (bodyLang === "json" && stream.match(/\s*(?=:)/, false)) {
            return "propertyName";
          }
          return "string";
        }
        if (stream.match(/^\/\/.*/)) return "comment";
        if (stream.match(/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/)) return "number";
        if (stream.match(/^(?:true|false|null|undefined|const|let|var|function|return|async|await|if|else|for|while|switch|case|break|new|typeof|import|export|from|class|try|catch|throw)\b/)) {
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
        if (stream.eatSpace()) return null;
        if (stream.match(/^<!--[\s\S]*?-->/)) return "comment";
        if (stream.match(/^<\/?[A-Za-z_][\w:-]*/)) {
          state.isTag = true;
          return "tagName";
        }
        if (stream.match(/^\/?>/)) {
          state.isTag = false;
          return "bracket";
        }
        if (state.isTag) {
          if (stream.match(/^[A-Za-z_:][\w:.-]*(?=\s*=)/)) return "attributeName";
          if (stream.match(/^=\s*("[^"]*"|'[^']*')/)) return "string";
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
          return "operator";
        }
        if (stream.match(/^"(?:[^"\\]|\\.)*"|^'(?:[^'\\]|\\.)*'/)) return "string";
        if (stream.match(/^(?:true|false|null|~)\b/i)) return "keyword";
        if (stream.match(/^-?\d+(?:\.\d+)?\b/)) return "number";
        stream.next();
        return null;
      }

      stream.skipToEnd();
      return null;
    },
    blankLine(state: HttpLexState) {
      if (state.phase === "first" || state.phase === "headers") {
        state.phase = "body";
      }
    },
  });
}

const vexarHighlightStyle = HighlightStyle.define([
  { tag: t.keyword, color: "var(--tok-method-get, #38bdf8)", fontWeight: "700" },
  { tag: t.propertyName, color: "var(--tok-header-key, #e05d26)", fontWeight: "600" },
  { tag: t.tagName, color: "var(--tok-header-key, #e05d26)", fontWeight: "600" },
  { tag: t.attributeName, color: "var(--tok-attr, #f59e0b)" },
  { tag: t.string, color: "var(--tok-string, #22c55e)" },
  { tag: t.number, color: "var(--tok-number, #a78bfa)" },
  { tag: t.atom, color: "var(--tok-token-val, #fbbf24)" },
  { tag: t.meta, color: "var(--tok-version, #94a3b8)" },
  { tag: t.operator, color: "var(--text-dim, #94a3b8)" },
  { tag: t.punctuation, color: "var(--text-dim, #94a3b8)" },
  { tag: t.comment, color: "var(--text-muted, #64748b)", fontStyle: "italic" },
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
  language?: "http" | "javascript" | "yaml" | "plain";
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

  const { headersRaw, body } = useMemo(() => splitRawHeadersBody(value), [value]);
  const bodyLang = useMemo<"json" | "html" | "xml" | "javascript" | "yaml" | "plain">(() => {
    if (language === "javascript") return "javascript";
    if (language === "yaml") return "yaml";
    if (language === "plain") return "plain";
    return detectBodyLanguage(headersRaw, body);
  }, [language, headersRaw, body]);
  const initialPhase = language === "http" ? "first" : "body";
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
