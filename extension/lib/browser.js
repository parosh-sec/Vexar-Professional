// Browser-facing operations (chrome.* APIs) shared by the popup and background.
import { BUILTIN_HTTPS_ORIGIN, buildProxyValue, vexarOrigin, normalizeSettings } from "./proxy-config.js";

const ICONS = {
  on: { 16: "icons/on-16.png", 32: "icons/on-32.png" },
  off: { 16: "icons/off-16.png", 32: "icons/off-32.png" },
};

export async function loadSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  return normalizeSettings(settings);
}

export async function saveSettings(s) {
  await chrome.storage.local.set({ settings: s });
}

// applySettings makes the browser's proxy match s and updates the toolbar.
export async function applySettings(s) {
  if (s.enabled) {
    await chrome.proxy.settings.set({ value: buildProxyValue(s), scope: "regular" });
  } else {
    await chrome.proxy.settings.clear({ scope: "regular" });
  }
  await syncAction(s.enabled);
}

export async function syncAction(enabled) {
  await chrome.action.setIcon({ path: enabled ? ICONS.on : ICONS.off });
  await chrome.action.setBadgeBackgroundColor({ color: "#e8792b" });
  await chrome.action.setBadgeText({ text: enabled ? "ON" : "" });
  await chrome.action.setTitle({
    title: enabled ? "VEXAR: this browser is routed through VEXAR" : "VEXAR: off",
  });
}

// controlLevel reports who controls the browser proxy. Another extension (e.g. a
// VPN or proxy switcher) or an enterprise policy can override ours.
export async function controlLevel() {
  const details = await chrome.proxy.settings.get({});
  return details.levelOfControl;
}

// probeStatus asks VEXAR whether it is reachable (and, when routing is on,
// whether this browser's traffic actually reaches it). Returns the JSON body or
// null on any failure.
export async function probeStatus(s, timeoutMs = 1500) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetch(`${vexarOrigin(s)}/status`, { signal: ctrl.signal, cache: "no-store" });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

// probeHttps reports whether this browser completes a TLS request to VEXAR's
// own https://vexar/ page, i.e. whether it trusts VEXAR's certificate.
export async function probeHttps(timeoutMs = 2000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetch(`${BUILTIN_HTTPS_ORIGIN}/status`, { signal: ctrl.signal, cache: "no-store" });
    return resp.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}
