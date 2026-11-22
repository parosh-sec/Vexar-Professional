// Theme handling for VEXAR.
//
// Three modes are supported:
//   "system" – follow the operating system's light/dark preference
//   "light"  – always light
//   "dark"   – always dark
//
// The resolved theme is written to <html data-theme="…"> so CSS can switch
// variables without re-rendering React. The choice is persisted under "vexar.theme".

export type ThemeMode = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

const STORAGE_KEY = "vexar.theme";

/** The OS-level preference query. Guarded for non-browser/test environments. */
function systemQuery(): MediaQueryList | null {
  if (typeof window === "undefined" || !window.matchMedia) return null;
  return window.matchMedia("(prefers-color-scheme: light)");
}

export function systemTheme(): ResolvedTheme {
  return systemQuery()?.matches ? "light" : "dark";
}

export function resolveTheme(mode: ThemeMode): ResolvedTheme {
  return mode === "system" ? systemTheme() : mode;
}

export function getThemeMode(): ThemeMode {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "light" || saved === "dark" || saved === "system") return saved;
  } catch {
    /* storage unavailable: fall through to the system preference */
  }
  return "system";
}

/** applyTheme writes the resolved theme to the document root. */
export function applyTheme(mode: ThemeMode): ResolvedTheme {
  const resolved = resolveTheme(mode);
  if (typeof document !== "undefined") {
    document.documentElement.setAttribute("data-theme", resolved);
    // Lets native widgets (scrollbars, form controls) match the theme.
    document.documentElement.style.colorScheme = resolved;
  }
  return resolved;
}

export type FontSize = "small" | "medium" | "large" | "xlarge";

const FONT_STORAGE_KEY = "vexar.fontSize";
export const FONT_SIZES: Record<FontSize, { label: string; px: string }> = {
  small: { label: "Compact (11px)", px: "11px" },
  medium: { label: "Standard (12.5px)", px: "12.5px" },
  large: { label: "Large (14px)", px: "14px" },
  xlarge: { label: "Extra Large (15.5px)", px: "15.5px" },
};

export function getFontSize(): FontSize {
  try {
    const saved = localStorage.getItem(FONT_STORAGE_KEY) as FontSize;
    if (saved && FONT_SIZES[saved]) return saved;
  } catch {}
  return "medium";
}

export function applyFontSize(size: FontSize): FontSize {
  if (typeof document !== "undefined") {
    const px = FONT_SIZES[size]?.px || "12.5px";
    document.documentElement.style.fontSize = px;
    document.documentElement.style.setProperty("--ui-font-scale", String(parseFloat(px) / 13));
    try {
      localStorage.setItem(FONT_STORAGE_KEY, size);
    } catch {}
  }
  return size;
}

export function setThemeMode(mode: ThemeMode): ResolvedTheme {
  try {
    localStorage.setItem(STORAGE_KEY, mode);
  } catch {
    /* storage unavailable: the choice lasts until reload */
  }
  return applyTheme(mode);
}

/**
 * watchSystemTheme invokes cb when the OS preference changes. The listener is
 * only useful in "system" mode, but subscribing unconditionally keeps the
 * toggle in sync if the user switches back to "system".
 */
export function watchSystemTheme(cb: (theme: ResolvedTheme) => void): () => void {
  const query = systemQuery();
  if (!query) return () => {};
  const handler = (e: MediaQueryListEvent) => cb(e.matches ? "light" : "dark");
  query.addEventListener("change", handler);
  return () => query.removeEventListener("change", handler);
}

export const THEME_LABELS: Record<ThemeMode, string> = {
  system: "System",
  light: "Light",
  dark: "Dark",
};
