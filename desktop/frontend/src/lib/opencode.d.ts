export const OPENCODE_EXPORT_CMD: string;
export const OPENCODE_EXPORT_WIN_CMD: string;
export const OPENCODE_LIST_CMD: string;
export const OPENCODE_DEBUG_CMD: string;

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

export function buildOpencodeRemote(url: string): OpencodeRemoteEntry;
export function buildOpencodeLocal(exe: string): OpencodeLocalEntry;
export function hideToken(cmd: string): string;
export function usesEnvPlaceholder(snippet: string): boolean;
export function resolveOpencodeRemote(stored: string | undefined, url: string): string;
export function resolveOpencodeLocal(stored: string | undefined, exe?: string): string;
export function resolveOpencodeExport(stored: string | undefined): string;
export function resolveOpencodeExportWin(stored: string | undefined): string;
