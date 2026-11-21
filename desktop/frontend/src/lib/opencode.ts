// Pure, DOM-free helpers for the Opencode integration, unit-tested with
// Node's built-in test runner (opencode.test.mjs), no Wails runtime needed.

/** Token export command: fills VEXAR_MCP_TOKEN without printing the secret. */
export const OPENCODE_EXPORT_CMD =
  `export VEXAR_MCP_TOKEN="$(jq -r .token ~/.vexar/mcp.json)"`;

/** Same for Windows PowerShell (no jq or ~ expansion there). */
export const OPENCODE_EXPORT_WIN_CMD =
  `$env:VEXAR_MCP_TOKEN = (Get-Content $HOME/.vexar/mcp.json | ConvertFrom-Json).token`;

/** Verify commands shown next to the Opencode cards. */
export const OPENCODE_LIST_CMD = "opencode mcp list";
export const OPENCODE_DEBUG_CMD = "opencode mcp debug vexar";

export interface OpencodeRemoteEntry {
  $schema: string;
  mcp: {
    vexar: {
      type: "remote";
      url: string;
      headers: { Authorization: string };
      oauth: false;
      enabled: boolean;
    };
  };
}

export interface OpencodeLocalEntry {
  $schema: string;
  mcp: {
    vexar: {
      type: "local";
      command: string[];
      enabled: boolean;
    };
  };
}

/** Mirrors desktop/ai.go opencodeRemoteEntry: secret stays out via {env:...}. */
export function buildOpencodeRemote(url: string): OpencodeRemoteEntry {
  return {
    $schema: "https://opencode.ai/config.json",
    mcp: {
      vexar: {
        type: "remote",
        url,
        headers: { Authorization: "Bearer {env:VEXAR_MCP_TOKEN}" },
        oauth: false,
        enabled: true,
      },
    },
  };
}

/** Mirrors desktop/ai.go opencodeLocalEntry: command is one array. */
export function buildOpencodeLocal(exe: string): OpencodeLocalEntry {
  return {
    $schema: "https://opencode.ai/config.json",
    mcp: {
      vexar: {
        type: "local",
        command: [exe || "vexar", "mcp-stdio"],
        enabled: true,
      },
    },
  };
}

/** Shorten a bearer token in a command line for display so secrets don't sit in DOM text. */
export function hideToken(cmd: string): string {
  return cmd.replace(/Bearer\s+([A-Za-z0-9_\-.~+/=]{16,})/g, (_, tok) => {
    if (tok.length <= 12) return "Bearer " + tok;
    return `Bearer ${tok.slice(0, 6)}…${tok.slice(-4)}`;
  });
}

/** True when an opencode.json remote snippet uses the env placeholder. */
export function usesEnvPlaceholder(snippet: string): boolean {
  return snippet.includes("{env:VEXAR_MCP_TOKEN}");
}

/** Resolve the remote snippet: backend value wins, else build it locally so
 *  the card never shows blank even with an older backend. */
export function resolveOpencodeRemote(
  stored: string | undefined,
  url: string,
): string {
  return stored || JSON.stringify(buildOpencodeRemote(url), null, 2);
}

/** Same for the local/stdio snippet. */
export function resolveOpencodeLocal(
  stored: string | undefined,
  exe = "vexar",
): string {
  return stored || JSON.stringify(buildOpencodeLocal(exe), null, 2);
}

export function resolveOpencodeExport(stored: string | undefined): string {
  return stored || OPENCODE_EXPORT_CMD;
}

export function resolveOpencodeExportWin(stored: string | undefined): string {
  return stored || OPENCODE_EXPORT_WIN_CMD;
}
