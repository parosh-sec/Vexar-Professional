import {
  describeStatus,
  describeTrust,
  vexarOrigin,
  parseBypass,
  validate,
} from "./lib/proxy-config.js";
import {
  applySettings,
  controlLevel,
  loadSettings,
  probeHttps,
  probeStatus,
  saveSettings,
  syncAction,
} from "./lib/browser.js";

const $ = (id) => document.getElementById(id);
const el = {
  enabled: $("enabled"),
  status: $("status"),
  statusText: $("status-text"),
  trust: $("trust"),
  trustText: $("trust-text"),
  conflict: $("conflict"),
  openCert: $("open-cert"),
  settings: $("settings"),
  host: $("host"),
  port: $("port"),
  includeLocalhost: $("includeLocalhost"),
  bypass: $("bypass"),
  error: $("error"),
  shortcut: $("shortcut"),
};

let settings;

function render() {
  el.enabled.checked = settings.enabled;
  el.host.value = settings.host;
  el.port.value = settings.port;
  el.includeLocalhost.checked = settings.includeLocalhost;
  el.bypass.value = settings.bypass.join("\n");
}

function showError(msg) {
  el.error.textContent = msg;
  el.error.hidden = !msg;
  if (msg) el.settings.open = true;
}

let refreshing = false;
async function refreshStatus() {
  if (refreshing) return;
  refreshing = true;
  try {
    let probe = await probeStatus(settings);
    if (!probe && settings.enabled) {
      // A just-applied proxy setting can take a moment to reach new requests.
      await new Promise((r) => setTimeout(r, 500));
      probe = await probeStatus(settings);
    }
    const { level, text } = describeStatus(settings, probe);
    el.status.className = `status ${level}`;
    el.statusText.textContent = text;

    const routed = Boolean(settings.enabled && probe?.proxied);
    if (routed) {
      await syncAction(true);
    }
    const trust = describeTrust(settings, probe, routed && (await probeHttps()));
    el.trust.hidden = !trust;
    if (trust) {
      el.trust.className = `status ${trust.level}`;
      el.trustText.textContent = trust.text;
    }
    // Point at the fix while HTTPS isn't trusted.
    el.openCert.classList.toggle("primary", trust?.level === "err");
  } finally {
    refreshing = false;
  }
}

async function refreshConflict() {
  const level = await controlLevel();
  let msg = "";
  if (level === "controlled_by_other_extensions") {
    msg = "Another extension (e.g. a VPN or proxy switcher) controls the browser proxy, so VEXAR can't take effect. Disable it to use VEXAR.";
  } else if (level === "not_controllable") {
    msg = "This browser's proxy is managed by policy and can't be changed by extensions.";
  }
  el.conflict.textContent = msg;
  el.conflict.hidden = !msg;
}

// Keep unvalidated form edits separate from the last applied configuration.
let pending = Promise.resolve();
function commit(toggle) {
  const disabling = toggle && !el.enabled.checked;
  const draft = {
    enabled: el.enabled.checked,
    host: el.host.value.trim(),
    port: Number(el.port.value),
    includeLocalhost: el.includeLocalhost.checked,
    bypass: parseBypass(el.bypass.value),
  };
  pending = pending.then(async () => {
    const next = disabling ? { ...settings, enabled: false } : draft;
    const validation = validate(next);
    if (validation && !disabling) {
      showError(validation);
      el.enabled.checked = settings.enabled;
      return;
    }
    await applySettings(next);
    settings = next;
    await saveSettings(next);
    showError("");
    if (disabling) render();
    await refreshConflict();
    await refreshStatus();
  }).catch(async error => {
    // An API or storage failure can happen after routing already changed.
    try {
      settings.enabled = (await controlLevel()) === "controlled_by_this_extension";
      el.enabled.checked = settings.enabled;
    } catch { el.enabled.checked = settings.enabled; }
    showError(String(error));
  });
}

el.enabled.addEventListener("change", () => commit(true));
for (const input of [el.host, el.port, el.includeLocalhost, el.bypass]) {
  input.addEventListener("change", () => commit(false));
}

el.openCert.addEventListener("click", () => {
  chrome.tabs.create({ url: `${vexarOrigin(settings)}/` });
});

async function init() {
  settings = await loadSettings();
  render();
  const cmd = (await chrome.commands.getAll()).find((c) => c.name === "toggle-proxy");
  if (cmd?.shortcut) el.shortcut.textContent = `${cmd.shortcut} toggles`;
  await refreshConflict();
  await refreshStatus();
  // Keep the status fresh while the popup is open (e.g. VEXAR gets started).
  setInterval(refreshStatus, 3000);
}

init();
