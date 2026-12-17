import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Wails serves the built assets from dist/ and injects its runtime bindings
// at window.go / window.runtime, so no proxy config is needed here.
export default defineConfig({
  plugins: [react()],
  build: {
    target: "es2022",
    cssTarget: ["chrome111", "safari16.4"],
    outDir: "dist",
    emptyOutDir: true,
    rolldownOptions: {
      output: {
        manualChunks(id: string) {
          if (id.includes("/node_modules/react/") || id.includes("/node_modules/react-dom/") || id.includes("/node_modules/scheduler/") || id.includes("/node_modules/@tanstack/")) {
            return "vendor";
          }
          if (id.includes("/src/lib/") || /\/src\/components\/(SelectMenu|Icon|Tooltip|NumberStepper|ToggleSwitch|CheckPill|SortableTh|ContextMenu|EmptyState|ResizableSplit|EditorPaneHeader|DiffLines|FloatingToolWindow|WorkspaceTabStrip|SecListsPicker|RawMessage|HttpExchangeSplit|RequestInspector|LazyCodeEditor)\./.test(id)) {
            return "shared";
          }
        },
      },
      treeshake: {
        moduleSideEffects: (id: string) => !id.includes("@lezer/"),
      },
    },
  },
});
