import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import ErrorBoundary from "./components/ErrorBoundary";
import { applyFontSize, applyTheme, getFontSize, getThemeMode, setThemeMode, watchSystemTheme } from "./lib/theme";
import { applyEditorSettings, getEditorSettings } from "./lib/editorSettings";
import "@fontsource-variable/inter";
import "./styles.css";

// Apply the saved/system theme, font size, and appearance customizations before first paint.
applyTheme(getThemeMode());
applyFontSize(getFontSize());
watchSystemTheme(() => {
  if (getThemeMode() === "system") applyTheme("system");
});
window.addEventListener("vexar:cycle-theme", () => {
  const mode = getThemeMode();
  setThemeMode(mode === "system" ? "light" : mode === "light" ? "dark" : "system");
});
applyEditorSettings(getEditorSettings());

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>
);
