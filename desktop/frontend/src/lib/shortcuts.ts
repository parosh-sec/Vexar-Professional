export interface Shortcut {
  keys: string[];
  label: string;
  hint?: string;
}

// Central list of the app-wide shortcuts. The tab shortcuts are generated from
// the tab order in App.tsx so they stay in sync.
export const SHORTCUTS: Shortcut[] = [
  { keys: ["Ctrl", "Enter"], label: "Send request in Repeater", hint: "⌘Enter on macOS" },
  { keys: ["Ctrl", "K"], label: "Focus the history filter", hint: "⌘K on macOS" },
  { keys: ["Ctrl", "F"], label: "Find in the focused request or response", hint: "⌘F on macOS" },
  { keys: ["Ctrl", "1–9"], label: "Switch to tab 1–9" },
  { keys: ["Ctrl", "+ / -"], label: "Zoom / Scale font size", hint: "Ctrl+0 to reset" },
  { keys: ["Ctrl", "Shift", "L"], label: "Cycle the theme" },
  { keys: ["?"], label: "Show this shortcut sheet" },
  { keys: ["Esc"], label: "Close menus and dialogs" },
];

/** True when the event came from a text field, so global keys stay quiet. */
export function isTypingTarget(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  if (!el) return false;
  const tag = el.tagName;
  return (
    tag === "INPUT" ||
    tag === "TEXTAREA" ||
    tag === "SELECT" ||
    el.isContentEditable === true
  );
}
