import { CSSProperties, useEffect, useMemo, useState, useSyncExternalStore } from "react";

import { currentColorMode, ResolvedTheme, subscribeAppearance } from "./theme";

export const SYNTAX_ROLES = {
  "header-key": "Header names", "header-val": "Header values", "header-host": "Hosts and origins",
  "token-val": "Cookies and credentials", path: "Request paths", version: "HTTP versions and reason phrases",
  "query-key": "Query names", "query-val": "Query values",
  "method-get": "GET", "method-post": "POST", "method-put": "PUT", "method-patch": "PATCH",
  "method-delete": "DELETE", "method-head": "HEAD", "method-options": "OPTIONS", "method-other": "Other methods",
  "status-1xx": "1xx informational", "status-2xx": "2xx success", "status-3xx": "3xx redirect",
  "status-4xx": "4xx client error", "status-5xx": "5xx server error",
  "json-key": "Property names", string: "Strings", number: "Numbers", bool: "Booleans", null: "Null",
  keyword: "Keywords", function: "Functions", var: "Variables", tag: "Markup tags", attr: "Attributes",
  bracket: "Angle brackets", punct: "Punctuation", comment: "Comments",
} as const;
export type SyntaxRole = keyof typeof SYNTAX_ROLES;
export type SyntaxOverrides = Partial<Record<SyntaxRole, string>>;

function readColors(saved: unknown): SyntaxOverrides {
  if (!saved || typeof saved !== "object") return {};
  return Object.fromEntries(Object.entries(saved).filter(([role, color]) =>
    Object.prototype.hasOwnProperty.call(SYNTAX_ROLES, role) && typeof color === "string" && /^#[0-9a-f]{6}$/i.test(color)
  ));
}

export interface EditorSettings {
  fontFamily: string;
  fontSize: number;
  lineHeight: number;
  tabSize: number;
  wrap: boolean;
  colors: Record<ResolvedTheme, SyntaxOverrides>;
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
  colors: { light: {}, dark: {} },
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
      colors: { light: readColors(saved.colors?.light), dark: readColors(saved.colors?.dark) },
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

export const EDITOR_RESET_EVENT = "vexar:editor-reset";

export function resetEditorSettings(): void {
  applyEditorSettings(DEFAULT_EDITOR_SETTINGS);
  window.dispatchEvent(new Event(EDITOR_RESET_EVENT));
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

export function headerValueRole(name: string): SyntaxRole {
  const key = name.toLowerCase();
  if (HOST_HEADERS.has(key)) return "header-host";
  if (TOKEN_HEADERS.has(key)) return "token-val";
  return "header-val";
}

export function useEditorTokenStyles(settings: EditorSettings): CSSProperties {
  const mode = useSyncExternalStore(subscribeAppearance, currentColorMode);
  return useMemo(() => Object.fromEntries(
    Object.entries(settings.colors[mode]).map(([role, color]) => [`--tok-${role}`, color])
  ) as CSSProperties, [settings.colors, mode]);
}

export function normalizeColorToHex(raw: string, fallback = "#888888"): string {
  const trimmed = raw.trim();
  if (/^#[0-9a-f]{6}$/i.test(trimmed)) return trimmed.toLowerCase();
  const shortHex = trimmed.match(/^#([0-9a-f]{3})$/i);
  if (shortHex) {
    const [r, g, b] = shortHex[1].split("");
    return `#${r}${r}${g}${g}${b}${b}`.toLowerCase();
  }
  const rgb = trimmed.match(/^rgba?\(\s*(\d{1,3})[\s,]+(\d{1,3})[\s,]+(\d{1,3})/i);
  if (rgb) {
    const toHex = (n: string) => Math.max(0, Math.min(255, Number(n))).toString(16).padStart(2, "0");
    return `#${toHex(rgb[1])}${toHex(rgb[2])}${toHex(rgb[3])}`;
  }
  return fallback;
}

export function resolveThemeTokenHex(role: string, fallback = "#888888"): string {
  if (typeof document === "undefined") return fallback;
  const direct = getComputedStyle(document.documentElement).getPropertyValue(`--tok-${role}`).trim();
  if (/^#[0-9a-f]{6}$/i.test(direct) || /^#[0-9a-f]{3}$/i.test(direct) || /^rgba?\(/i.test(direct)) {
    return normalizeColorToHex(direct, fallback);
  }
  const probe = document.createElement("span");
  probe.style.color = `var(--tok-${role})`;
  probe.style.position = "fixed";
  probe.style.visibility = "hidden";
  document.documentElement.appendChild(probe);
  const computed = getComputedStyle(probe).color;
  probe.remove();
  return normalizeColorToHex(computed, fallback);
}
