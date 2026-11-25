import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import ErrorBoundary from "./components/ErrorBoundary";
import { applyAppearanceSettings, applyFontSize, applyTheme, getAppearanceSettings, getFontSize, getThemeMode } from "./lib/theme";
import { applyEditorSettings, getEditorSettings } from "./lib/editorSettings";
import "./styles.css";

// Apply the saved/system theme, font size, and appearance customizations before first paint.
applyTheme(getThemeMode());
applyFontSize(getFontSize());
applyAppearanceSettings(getAppearanceSettings());
applyEditorSettings(getEditorSettings());

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>
);
