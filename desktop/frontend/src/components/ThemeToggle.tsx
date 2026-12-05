import { useSyncExternalStore } from "react";
import Icon, { IconName } from "./Icon";
import {
  subscribeAppearance,
  getThemeMode,
  setThemeMode,
  ThemeMode,
  THEME_LABELS,
} from "../lib/theme";

const MODE_ICON: Record<ThemeMode, IconName> = {
  system: "monitor",
  light: "sun",
  dark: "moon",
};

const CYCLE: ThemeMode[] = ["system", "light", "dark"];

/** A compact top-bar control that cycles System → Light → Dark. */
export function ThemeToggle() {
  const mode = useSyncExternalStore(subscribeAppearance, getThemeMode);
  const next = CYCLE[(CYCLE.indexOf(mode) + 1) % CYCLE.length];
  const title =
    mode === "system"
      ? "Theme: follows the system (click for light)"
      : `Theme: ${THEME_LABELS[mode].toLowerCase()} (click for ${THEME_LABELS[next].toLowerCase()})`;

  return (
    <button
      className="theme-toggle"
      title={title}
      aria-label={title}
      onClick={() => setThemeMode(next)}
    >
      <Icon name={MODE_ICON[mode]} size={14} />
      <span className="theme-toggle-label">{THEME_LABELS[mode]}</span>
    </button>
  );
}

/** The three-way picker used on the Settings page. */
export function ThemePicker() {
  const mode = useSyncExternalStore(subscribeAppearance, getThemeMode);

  return (
    <div className="theme-picker" role="radiogroup" aria-label="Theme">
      {CYCLE.map((m) => (
        <button
          key={m}
          role="radio"
          aria-checked={mode === m}
          className={"theme-choice" + (mode === m ? " active" : "")}
          onClick={() => setThemeMode(m)}
        >
          <Icon name={MODE_ICON[m]} size={18} />
          <span>{THEME_LABELS[m]}</span>
          {m === "system" && <span className="dim theme-choice-hint">follows the OS</span>}
        </button>
      ))}
    </div>
  );
}
