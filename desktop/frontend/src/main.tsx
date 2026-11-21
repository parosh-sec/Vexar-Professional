import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import ErrorBoundary from "./components/ErrorBoundary";
import { applyFontSize, applyTheme, getFontSize, getThemeMode } from "./lib/theme";
import { applyEditorSettings, getEditorSettings } from "./lib/editorSettings";
import "./styles.css";

// Apply the saved/system theme and font size before the first paint so the window never
// flashes the wrong colours or size.
applyTheme(getThemeMode());
applyFontSize(getFontSize());
applyEditorSettings(getEditorSettings());

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>
);
