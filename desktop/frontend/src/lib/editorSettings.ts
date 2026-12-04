import { useEffect, useState } from "react";

export interface EditorSettings {
  fontFamily: string;
  fontSize: number;
  lineHeight: number;
  tabSize: number;
  wrap: boolean;
  syntaxColors: boolean;
}

export const EDITOR_FONTS = [
  { label: "JetBrains Mono (Recommended)", value: "jetbrains" },
  { label: "Fira Code", value: "fira" },
  { label: "System monospace", value: "system" },
  { label: "Source Code Pro", value: "source" },
  { label: "Consolas", value: "consolas" },
] as const;

const FONT_STACKS: Record<string, string> = {
  system: 'ui-monospace, "SF Mono", Menlo, Monaco, Consolas, monospace',
  jetbrains: '"JetBrains Mono", "Fira Code", ui-monospace, monospace',
  fira: '"Fira Code", "JetBrains Mono", ui-monospace, monospace',
  source: '"Source Code Pro", ui-monospace, monospace',
  consolas: 'Consolas, ui-monospace, monospace',
};

const KEY = "vexar.editor.settings";
export const DEFAULT_EDITOR_SETTINGS: EditorSettings = {
  fontFamily: "jetbrains",
  fontSize: 12,
  lineHeight: 1.5,
  tabSize: 2,
  wrap: true,
  syntaxColors: true,
};

export function getEditorSettings(): EditorSettings {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) || "null");
    if (!saved || typeof saved !== "object") return { ...DEFAULT_EDITOR_SETTINGS };
    return {
      fontFamily: FONT_STACKS[saved.fontFamily] ? saved.fontFamily : DEFAULT_EDITOR_SETTINGS.fontFamily,
      fontSize: Number.isFinite(saved.fontSize) && saved.fontSize >= 10 && saved.fontSize <= 22 ? saved.fontSize : 12,
      lineHeight: Number.isFinite(saved.lineHeight) && saved.lineHeight >= 1.2 && saved.lineHeight <= 2 ? saved.lineHeight : 1.5,
      tabSize: [2, 4, 8].includes(saved.tabSize) ? saved.tabSize : 2,
      wrap: typeof saved.wrap === "boolean" ? saved.wrap : true,
      syntaxColors: typeof saved.syntaxColors === "boolean" ? saved.syntaxColors : true,
    };
  } catch {
    return { ...DEFAULT_EDITOR_SETTINGS };
  }
}

export function applyEditorSettings(settings: EditorSettings): void {
  const root = document.documentElement;
  root.style.setProperty("--editor-font-family", FONT_STACKS[settings.fontFamily] || FONT_STACKS.system);
  root.style.setProperty("--editor-font-size", `${settings.fontSize}px`);
  root.style.setProperty("--editor-line-height", String(settings.lineHeight));
  root.style.setProperty("--editor-tab-size", String(settings.tabSize));
  root.style.setProperty("--editor-white-space", settings.wrap ? "pre-wrap" : "pre");
  root.style.setProperty("--editor-word-break", settings.wrap ? "break-all" : "normal");
  try { localStorage.setItem(KEY, JSON.stringify(settings)); } catch {}
  window.dispatchEvent(new CustomEvent("vexar:editor-settings", { detail: settings }));
}

export function useEditorSettings(): EditorSettings {
  const [settings, setSettings] = useState(getEditorSettings);
  useEffect(() => {
    const receive = (event: Event) => setSettings((event as CustomEvent<EditorSettings>).detail);
    window.addEventListener("vexar:editor-settings", receive);
    setSettings(getEditorSettings());
    return () => window.removeEventListener("vexar:editor-settings", receive);
  }, []);
  return settings;
}
