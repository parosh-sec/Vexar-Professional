export interface Shortcut {
  keys: string[];
  label: string;
  hint?: string;
  category?: "Navigation" | "Proxy & Intercept" | "Repeater" | "View & General";
}

// Stable key assignments, independent of the visual navigation order.
const workspaceKeys = ["history", "intercept", "websocket", "sitemap", "repeater", "intruder", "findings", "oast", "settings"] as const;
export function workspaceShortcut(number: number) {
  return workspaceKeys[number - 1];
}

export const SHORTCUTS: Shortcut[] = [
  { keys: ["Ctrl", "R"], label: "Send selected request to Repeater", hint: "⌘R on macOS", category: "Proxy & Intercept" },
  { keys: ["Ctrl", "I"], label: "Send selected request to Intruder", hint: "⌘I on macOS", category: "Proxy & Intercept" },
  { keys: ["Ctrl", "Space"], label: "Send in Repeater / Forward in Intercept", hint: "Ctrl+Enter also sends in Repeater", category: "Proxy & Intercept" },
  { keys: ["Ctrl", "T"], label: "Toggle Intercept on / off", category: "Proxy & Intercept" },
  { keys: ["Ctrl", "Shift", "D"], label: "Drop in Intercept / Batch duplicate in Repeater", hint: "Alt+D also drops", category: "Proxy & Intercept" },
  { keys: ["Ctrl", "D"], label: "Duplicate active tab in Repeater", category: "Repeater" },
  { keys: ["Ctrl", "W"], label: "Close active tab in Repeater", category: "Repeater" },
  { keys: ["Ctrl", "1–9"], label: "Switch workspaces (7 Scanner → Findings, 8 OAST, 9 Settings)", category: "Navigation" },
  { keys: ["Ctrl", "K"], label: "Focus search / filter in active view", hint: "⌘K or /", category: "Navigation" },
  { keys: ["Ctrl", "F"], label: "Find in focused message", hint: "⌘F on macOS", category: "View & General" },
  { keys: ["Ctrl", "+ / -"], label: "Zoom / Scale font size", hint: "Ctrl+0 to reset", category: "View & General" },
  { keys: ["Ctrl", "Shift", "L"], label: "Cycle theme", category: "View & General" },
  { keys: ["?"], label: "Show shortcut cheat sheet", category: "View & General" },
  { keys: ["Esc"], label: "Close menus and dialogs", category: "View & General" },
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
