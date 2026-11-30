import { forwardRef, lazy, Suspense } from "react";
import type { CodeEditorHandle, CodeEditorProps } from "./CodeEditor";
import { fromEditorLF } from "../lib/httpEditorUtils";

const AsyncCodeEditor = lazy(() => import("./CodeEditor"));

export type { CodeEditorHandle, CodeEditorProps };

const LazyCodeEditor = forwardRef<CodeEditorHandle, CodeEditorProps>(function LazyCodeEditor(props, ref) {
  const { value, editable = false, onChange, placeholder, ariaLabel, editorAttributes, editLineEndings = "crlf" } = props;
  return (
    <Suspense
      fallback={
        <textarea
          className="pane msg mono"
          readOnly={!editable}
          value={value}
          onChange={editable && onChange ? (e) => onChange(fromEditorLF(e.target.value, editLineEndings)) : undefined}
          placeholder={placeholder}
          aria-label={ariaLabel}
          spellCheck={false}
          style={{ flex: 1, minHeight: 0, width: "100%", resize: "none" }}
          onContextMenu={editorAttributes?.onContextMenu}
          onKeyDown={editorAttributes?.onKeyDown}
        />
      }
    >
      <AsyncCodeEditor ref={ref} {...props} />
    </Suspense>
  );
});

export default LazyCodeEditor;
