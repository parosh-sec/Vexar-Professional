// Theme and UI appearance customization handling for VEXAR.

export type ThemeMode = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

const STORAGE_KEY = "vexar.theme";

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
    /* storage unavailable */
  }
  return "system";
}

export type FontSize = "small" | "medium" | "large" | "xlarge" | "custom";

const FONT_STORAGE_KEY = "vexar.fontSize";
const CUSTOM_FONT_STORAGE_KEY = "vexar.customFontSize";
export const UI_FONT_SIZE_CHANGED = "vexar:ui-font-size";
export const MIN_UI_FONT_SIZE = 10;
export const MAX_UI_FONT_SIZE = 24;

function normalizeCustomFontSize(value: number): number {
  if (!Number.isFinite(value)) return 13;
  return Math.min(MAX_UI_FONT_SIZE, Math.max(MIN_UI_FONT_SIZE, Math.round(value * 2) / 2));
}

export function getCustomFontSize(): number {
  try {
    const raw = localStorage.getItem(CUSTOM_FONT_STORAGE_KEY);
    if (!raw || !raw.trim()) return 13;
    return normalizeCustomFontSize(Number(raw));
  } catch {
    return 13;
  }
}
export const FONT_SIZES: Record<FontSize, { label: string; px: string }> = {
  small: { label: "Compact (11px)", px: "11px" },
  medium: { label: "Standard (12.5px)", px: "12.5px" },
  large: { label: "Large (14px)", px: "14px" },
  xlarge: { label: "Extra Large (15.5px)", px: "15.5px" },
  custom: { label: "Custom", px: "13px" },
};

export function getFontSize(): FontSize {
  try {
    const saved = localStorage.getItem(FONT_STORAGE_KEY) as FontSize;
    if (saved && Object.prototype.hasOwnProperty.call(FONT_SIZES, saved)) return saved;
  } catch {}
  return "medium";
}

export function applyFontSize(size: FontSize, customSize = getCustomFontSize()): FontSize {
  if (typeof document !== "undefined") {
    const custom = normalizeCustomFontSize(customSize);
    const px = size === "custom" ? `${custom}px` : FONT_SIZES[size].px;
    document.documentElement.style.fontSize = px;
    document.documentElement.style.setProperty("--ui-font-scale", String(parseFloat(px) / 12.5));
    try {
      localStorage.setItem(FONT_STORAGE_KEY, size);
      if (size === "custom") localStorage.setItem(CUSTOM_FONT_STORAGE_KEY, String(custom));
    } catch {}
  }
  if (typeof window !== "undefined") window.dispatchEvent(new Event(UI_FONT_SIZE_CHANGED));
  return size;
}

export type AccentKey = "yellow" | "orange" | "blue" | "emerald" | "amber" | "crimson" | "slate";
export type UIFontKey = "modern" | "classic" | "humanist" | "mono";
export type TextEmphasis = "standard" | "stronger";
export type DensityKey = "compact" | "standard" | "comfortable";
export type InterfaceStyle = "brutalist" | "solid" | "catppuccin" | "japandi";
export const DARK_FLAVORS = { frappe: "Frappé", macchiato: "Macchiato", mocha: "Mocha" } as const;
export type DarkFlavor = keyof typeof DARK_FLAVORS;
export const CATPPUCCIN_ACCENTS = ["mauve", "blue", "green", "peach", "pink", "teal"] as const;
export type CatppuccinAccent = typeof CATPPUCCIN_ACCENTS[number];
export const JAPANDI_ACCENTS = ["terracotta", "olive", "walnut"] as const;
export type JapandiAccent = typeof JAPANDI_ACCENTS[number];
export type SurfaceFinish = "solid" | "frosted" | "deep";
export type RadiusKey = "sharp" | "balanced" | "rounded";

export interface AppearanceSettings {
  accent: AccentKey;
  brutalistAccent: AccentKey;
  darkFlavor: DarkFlavor;
  catppuccinAccent: CatppuccinAccent;
  japandiAccent: JapandiAccent;
  uiFont: UIFontKey;
  textEmphasis: TextEmphasis;
  density: DensityKey;
  interfaceStyle: InterfaceStyle;
  surfaceFinish: SurfaceFinish;
  radius: RadiusKey;
  reducedEffects?: boolean;
}

export const DEFAULT_APPEARANCE: AppearanceSettings = {
  accent: "orange",
  brutalistAccent: "yellow",
  darkFlavor: "mocha",
  catppuccinAccent: "mauve",
  japandiAccent: "terracotta",
  uiFont: "modern",
  textEmphasis: "standard",
  density: "standard",
  interfaceStyle: "solid",
  surfaceFinish: "solid",
  radius: "balanced",
  reducedEffects: false,
};

export const ACCENT_PRESETS: Record<
  AccentKey,
  { label: string; swatch: string; dark: [string, string, string, string]; light: [string, string, string, string] }
> = {
  yellow: {
    label: "Signal Yellow",
    swatch: "#ffe500",
    dark: ["#ffe500", "#f1d600", "#39330f", "#ffe500"],
    light: ["#594e00", "#473e00", "#fff176", "#594e00"],
  },
  orange: {
    label: "Ember Orange",
    swatch: "#e85d20",
    dark: ["#f4773d", "#f58856", "rgba(244, 119, 61, 0.15)", "#ff995f"],
    light: ["#a93c0b", "#a43c0d", "rgba(232, 93, 32, 0.12)", "#ad4211"],
  },
  blue: {
    label: "Cobalt Blue",
    swatch: "#2563eb",
    dark: ["#3b82f6", "#2563eb", "rgba(59, 130, 246, 0.17)", "#60a5fa"],
    light: ["#1d4ed8", "#1e40af", "rgba(29, 78, 216, 0.12)", "#2563eb"],
  },
  emerald: {
    label: "Emerald",
    swatch: "#16a34a",
    dark: ["#22c55e", "#16a34a", "rgba(34, 197, 94, 0.16)", "#4ade80"],
    light: ["#15803d", "#166534", "rgba(21, 128, 61, 0.12)", "#16a34a"],
  },
  amber: {
    label: "Amber Gold",
    swatch: "#d97706",
    dark: ["#f59e0b", "#d97706", "rgba(245, 158, 11, 0.17)", "#fbbf24"],
    light: ["#b45309", "#92400e", "rgba(180, 83, 9, 0.12)", "#d97706"],
  },
  crimson: {
    label: "Crimson Red",
    swatch: "#dc2626",
    dark: ["#ef4444", "#dc2626", "rgba(239, 68, 68, 0.17)", "#f87171"],
    light: ["#b91c1c", "#991b1b", "rgba(185, 28, 28, 0.12)", "#dc2626"],
  },
  slate: {
    label: "Graphite Steel",
    swatch: "#64748b",
    dark: ["#94a3b8", "#64748b", "rgba(148, 163, 184, 0.18)", "#cbd5e1"],
    light: ["#475569", "#334155", "rgba(71, 85, 105, 0.12)", "#64748b"],
  },
};

export const UI_FONTS: Record<UIFontKey, { label: string; stack: string }> = {
  modern: {
    label: "Inter (Modern Sans)",
    stack: '"Inter Variable", "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif',
  },
  classic: {
    label: "Liberation Sans",
    stack: '"Liberation Sans", "Noto Sans", Arial, Helvetica, sans-serif',
  },
  humanist: {
    label: "DejaVu Sans",
    stack: '"DejaVu Sans", Verdana, Geneva, sans-serif',
  },
  mono: {
    label: "JetBrains Mono",
    stack: '"JetBrains Mono", "Fira Code", ui-monospace, monospace',
  },
};

export const DENSITY_MODES: Record<DensityKey, { label: string; controlH: string; cellY: string }> = {
  compact: { label: "Compact", controlH: "26px", cellY: "3px" },
  standard: { label: "Standard", controlH: "30px", cellY: "5px" },
  comfortable: { label: "Comfortable", controlH: "34px", cellY: "7px" },
};

export const INTERFACE_STYLES: Record<InterfaceStyle, string> = {
  solid: "Solid Crisp",
  brutalist: "Brutalist",
  catppuccin: "Catppuccin",
  japandi: "Editorial Japandi",
};

export const SURFACE_FINISHES: Record<SurfaceFinish, string> = {
  solid: "Solid",
  frosted: "Frosted",
  deep: "Deep blur",
};

export const RADIUS_MODES: Record<RadiusKey, { label: string; sm: string; base: string; lg: string }> = {
  sharp: { label: "Sharp", sm: "0px", base: "0px", lg: "0px" },
  balanced: { label: "Balanced", sm: "4px", base: "6px", lg: "10px" },
  rounded: { label: "Rounded", sm: "10px", base: "16px", lg: "20px" },
};

const APPEARANCE_KEY = "vexar.appearance";

export function getAppearanceSettings(): AppearanceSettings {
  try {
    const raw = JSON.parse(localStorage.getItem(APPEARANCE_KEY) || "null");
    if (!raw || typeof raw !== "object") return { ...DEFAULT_APPEARANCE };
    // Legacy Glass profiles move to Solid Crisp with their existing finish.
    const savedStyle = raw.interfaceStyle ?? raw.surface;
    const interfaceStyle = savedStyle === "brutalist" || savedStyle === "catppuccin" || savedStyle === "japandi" ? savedStyle : "solid";
    const legacyGlass = savedStyle === "glass" || savedStyle === "frosted" || savedStyle === "deep";
    const savedFinish = raw.surfaceFinish ?? (legacyGlass ? raw.glassFinish ?? raw.surface ?? savedStyle : "solid");
    const surfaceFinish = savedFinish === "deep" ? "deep" : savedFinish === "frosted" || legacyGlass ? "frosted" : "solid";
    return {
      interfaceStyle,
      surfaceFinish,
      darkFlavor: Object.prototype.hasOwnProperty.call(DARK_FLAVORS, raw.darkFlavor) ? raw.darkFlavor : DEFAULT_APPEARANCE.darkFlavor,
      japandiAccent: JAPANDI_ACCENTS.includes(raw.japandiAccent) ? raw.japandiAccent : DEFAULT_APPEARANCE.japandiAccent,
      catppuccinAccent: CATPPUCCIN_ACCENTS.includes(raw.catppuccinAccent) ? raw.catppuccinAccent : DEFAULT_APPEARANCE.catppuccinAccent,
      brutalistAccent: ACCENT_PRESETS[raw.brutalistAccent as AccentKey] ? raw.brutalistAccent : "yellow",
      accent: ACCENT_PRESETS[raw.accent as AccentKey] ? raw.accent : DEFAULT_APPEARANCE.accent,
      textEmphasis: raw.textEmphasis === "stronger" || raw.textEmphasis === "high" ? "stronger" : "standard",
      uiFont: UI_FONTS[raw.uiFont as UIFontKey] ? raw.uiFont : DEFAULT_APPEARANCE.uiFont,
      density: DENSITY_MODES[raw.density as DensityKey] ? raw.density : DEFAULT_APPEARANCE.density,
      radius: RADIUS_MODES[raw.radius as RadiusKey] ? raw.radius : DEFAULT_APPEARANCE.radius,
      reducedEffects: Boolean(raw.reducedEffects),
    };
  } catch {
    return { ...DEFAULT_APPEARANCE };
  }
}

export function applyAppearanceSettings(settings: AppearanceSettings): AppearanceSettings {
  if (typeof document !== "undefined") {
    const root = document.documentElement;
    const isLight = root.getAttribute("data-theme") === "light";
    const styleSheetId = "vexar-theme-css";
    const existingLink = document.getElementById(styleSheetId) as HTMLLinkElement | null;
    if (settings.interfaceStyle === "solid") {
      existingLink?.remove();
    } else {
      const href = `/themes/${settings.interfaceStyle}.css`;
      if (existingLink) {
        if (!existingLink.getAttribute("href")?.endsWith(href)) {
          existingLink.setAttribute("href", href);
        }
      } else {
        const link = document.createElement("link");
        link.id = styleSheetId;
        link.rel = "stylesheet";
        link.href = href;
        document.head.appendChild(link);
      }
    }
    const brutalist = settings.interfaceStyle === "brutalist";
    root.dataset.appearance = settings.interfaceStyle;
    root.dataset.mode = isLight ? "light" : "dark";
    root.dataset.finish = settings.interfaceStyle === "solid" && !settings.reducedEffects ? settings.surfaceFinish : "solid";
    const catppuccin = settings.interfaceStyle === "catppuccin";
    const japandi = settings.interfaceStyle === "japandi";
    if (japandi) root.dataset.japandiAccent = settings.japandiAccent;
    else delete root.dataset.japandiAccent;
    if (catppuccin || japandi) {
      if (japandi) {
        delete root.dataset.flavor;
        root.style.removeProperty("--ctp-selected-ink");
        root.style.removeProperty("--accent-swatch");
      } else {
        root.dataset.flavor = isLight ? "latte" : settings.darkFlavor;
        const name = settings.catppuccinAccent;
        root.style.setProperty("--ctp-selected-ink", `var(--ink-${name}, var(--ctp-${name}))`);
        root.style.setProperty("--accent-swatch", `var(--ctp-${name})`);
      }
      for (const prop of ["accent", "accent-dim", "accent-subtle", "accent-2", "action-fill", "action-ink", "on-accent"]) {
        root.style.removeProperty(`--${prop}`);
      }
    } else {
      delete root.dataset.flavor;
      root.style.removeProperty("--ctp-selected-ink");
      const accent = brutalist ? settings.brutalistAccent : settings.accent;
      const acc = ACCENT_PRESETS[accent];
      const [aMain, aDim, aSub, a2] = isLight ? acc.light : acc.dark;
      const actionInk = accent === "yellow" || !isLight ? "#111" : "#fff";
      root.style.setProperty("--accent-swatch", acc.swatch);
      root.style.setProperty("--action-fill", accent === "yellow" ? acc.swatch : aMain);
      root.style.setProperty("--action-ink", actionInk);
      root.style.setProperty("--on-accent", actionInk);
      root.style.setProperty("--accent", aMain);
      root.style.setProperty("--accent-dim", aDim);
      root.style.setProperty("--accent-subtle", aSub);
      root.style.setProperty("--accent-2", a2);
    }

    root.dataset.textEmphasis = settings.textEmphasis;
    const f = UI_FONTS[settings.uiFont] || UI_FONTS.modern;
    root.style.setProperty("--sans", f.stack);

    const d = DENSITY_MODES[settings.density] || DENSITY_MODES.standard;
    root.dataset.density = settings.density;
    root.style.setProperty("--ui-density-h", d.controlH);
    root.style.setProperty("--ui-cell-y", d.cellY);

    const reduced = Boolean(settings.reducedEffects);
    root.dataset.surface = settings.interfaceStyle === "solid" && !reduced ? settings.surfaceFinish : "solid";
    if (reduced) {
      root.setAttribute("data-reduced-effects", "1");
    } else {
      root.removeAttribute("data-reduced-effects");
    }

    const r = RADIUS_MODES[settings.radius] || RADIUS_MODES.balanced;
    // Keep each corner preference distinct within the tighter brutalist range.
    const corner = { sharp: "0px", balanced: "1px", rounded: "3px" }[settings.radius];
    const solidLightBalanced = settings.interfaceStyle === "solid" && isLight && settings.radius === "balanced";
    root.style.setProperty("--radius-sm", brutalist ? corner : r.sm);
    root.style.setProperty("--radius", brutalist ? corner : solidLightBalanced ? "9px" : r.base);
    root.style.setProperty("--radius-lg", brutalist ? corner : solidLightBalanced ? "14px" : r.lg);
    root.style.setProperty("--radius-card", brutalist ? corner : solidLightBalanced ? "14px" : r.lg);
    root.style.setProperty("--radius-control", brutalist ? corner : solidLightBalanced ? "9px" : r.base);
    root.style.setProperty("--radius-pill", brutalist ? "0px" : "9999px");

    try {
      localStorage.setItem(APPEARANCE_KEY, JSON.stringify(settings));
    } catch {}
    window.dispatchEvent(new Event("vexar:appearance"));
  }
  return settings;
}

/** applyTheme writes the resolved theme to the document root and re-syncs accent contrast. */
export function applyTheme(mode: ThemeMode): ResolvedTheme {
  const resolved = resolveTheme(mode);
  if (typeof document !== "undefined") {
    const root = document.documentElement;
    // Disable all CSS transitions for one frame so switching light <-> dark is instant.
    root.setAttribute("data-theme-switching", "1");
    root.setAttribute("data-theme", resolved);
    root.style.colorScheme = resolved;
    applyAppearanceSettings(getAppearanceSettings());
    if (typeof requestAnimationFrame === "function") {
      requestAnimationFrame(() => {
        requestAnimationFrame(() => root.removeAttribute("data-theme-switching"));
      });
    } else {
      root.removeAttribute("data-theme-switching");
    }
  }
  return resolved;
}

export function setThemeMode(mode: ThemeMode): ResolvedTheme {
  try {
    localStorage.setItem(STORAGE_KEY, mode);
  } catch {
    /* storage unavailable */
  }
  return applyTheme(mode);
}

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

export function subscribeAppearance(listener: () => void): () => void {
  window.addEventListener("vexar:appearance", listener);
  return () => window.removeEventListener("vexar:appearance", listener);
}

export function currentColorMode(): ResolvedTheme {
  return document.documentElement.dataset.theme === "light" ? "light" : "dark";
}
