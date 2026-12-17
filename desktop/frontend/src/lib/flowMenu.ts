import { ContextMenuItem } from "../components/ContextMenu";
import { copyText } from "./api";
import { requestToCurl, requestToFetch, requestToGo, requestToPython } from "./httpMessage";
import { notify } from "./toast";
import type { WorkbenchActions } from "./workbenchActions";

export interface HttpFlowMenuTarget {
  flowId?: number;
  url?: string;
  scheme?: string;
  host?: string;
  method?: string;
  path?: string;
  requestRaw?: string;
  responseRaw?: string;
}

export interface BuildHttpFlowMenuOptions {
  target: HttpFlowMenuTarget;
  actions: WorkbenchActions;
  selectedCount?: number;
  onSendToRepeater?: () => void;
  onSendToIntruder?: () => void;
  extraSendItems?: ContextMenuItem[];
  extraCopyItems?: ContextMenuItem[];
  exportItems?: ContextMenuItem[];
  annotateItems?: ContextMenuItem[];
  filterScopeItems?: ContextMenuItem[];
}

/**
 * Shared hierarchical context menu builder for all HTTP flow tables
 * (History, Crawler Results, Content Discovery Results, Intruder Results).
 */
export function buildHttpFlowMenu({
  target,
  actions,
  selectedCount = 1,
  onSendToRepeater,
  onSendToIntruder,
  extraSendItems = [],
  extraCopyItems = [],
  exportItems = [],
  annotateItems = [],
  filterScopeItems = [],
}: BuildHttpFlowMenuOptions): ContextMenuItem[] {
  const flowId = target.flowId && target.flowId > 0 ? target.flowId : undefined;
  const reqRaw = target.requestRaw || "";
  const respRaw = target.responseRaw || "";
  const isMulti = selectedCount > 1;

  const items: ContextMenuItem[] = [
    {
      label: isMulti ? `Send ${selectedCount} to Repeater` : "Send to Repeater",
      icon: "repeat",
      hint: "Ctrl+R",
      disabled: !onSendToRepeater && !actions.sendToRepeater,
      onClick: () => {
        if (onSendToRepeater) {
          onSendToRepeater();
        } else {
          actions.sendToRepeater?.({
            flowId,
            raw: reqRaw,
            scheme: target.scheme,
            host: target.host,
          });
        }
      },
    },
    {
      label: "Send to Intruder",
      icon: "crosshair",
      hint: "Ctrl+I",
      disabled: !onSendToIntruder && !actions.sendToIntruder,
      onClick: () => {
        if (onSendToIntruder) {
          onSendToIntruder();
        } else {
          actions.sendToIntruder?.({
            flowId,
            raw: reqRaw,
            scheme: target.scheme,
            host: target.host,
            url: target.url,
          });
        }
      },
    },
  ];

  const sendMore: ContextMenuItem[] = [
    ...(actions.sendToDecoder && (reqRaw || respRaw)
      ? [{ label: "Decoder", icon: "decoder" as const, onClick: () => actions.sendToDecoder?.(reqRaw || respRaw) }]
      : []),
    ...(actions.sendToComparer && (reqRaw || respRaw)
      ? [
          {
            label: "Comparer (Item A)",
            icon: "compare" as const,
            onClick: () => actions.sendToComparer?.(respRaw || reqRaw, "a"),
          },
          {
            label: "Comparer (Item B)",
            icon: "compare" as const,
            onClick: () => actions.sendToComparer?.(respRaw || reqRaw, "b"),
          },
        ]
      : []),
    ...extraSendItems,
  ];
  if (sendMore.length > 0) {
    items.push({ label: "Send to", icon: "arrow-right", submenu: sendMore });
  }

  const copyItems: ContextMenuItem[] = [
    ...(target.url
      ? [{
          label: "Copy Request URL",
          icon: "copy" as const,
          onClick: () => void copyText(target.url!).then((ok) => ok && notify("Copied URL.", "ok")),
        }]
      : []),
    ...(reqRaw
      ? [
          {
            label: "Copy as cURL",
            icon: "terminal" as const,
            onClick: () => void copyText(requestToCurl(reqRaw, target.url)).then((ok) => ok && notify("Copied cURL command.", "ok")),
          },
          {
            label: "Copy as Python",
            icon: "code" as const,
            onClick: () => void copyText(requestToPython(reqRaw, target.url)).then((ok) => ok && notify("Copied Python snippet.", "ok")),
          },
          {
            label: "Copy as Fetch",
            icon: "code" as const,
            onClick: () => void copyText(requestToFetch(reqRaw, target.url)).then((ok) => ok && notify("Copied fetch snippet.", "ok")),
          },
          {
            label: "Copy as Go",
            icon: "code" as const,
            onClick: () => void copyText(requestToGo(reqRaw, target.url)).then((ok) => ok && notify("Copied Go snippet.", "ok")),
          },
          { separator: true } as ContextMenuItem,
          {
            label: "Copy HTTP Request",
            icon: "copy" as const,
            onClick: () => void copyText(reqRaw).then((ok) => ok && notify("Copied HTTP request.", "ok")),
          },
          ...(respRaw
            ? [{
                label: "Copy HTTP Response",
                icon: "copy" as const,
                onClick: () => void copyText(respRaw).then((ok) => ok && notify("Copied HTTP response.", "ok")),
              }]
            : []),
        ]
      : []),
    ...(respRaw
      ? [{
          label: "Copy HTTP Response",
          icon: "copy" as const,
          onClick: () => void copyText(respRaw).then((ok) => ok && notify("Copied HTTP response.", "ok")),
        }]
      : []),
    ...extraCopyItems,
  ];
  if (copyItems.length > 0) {
    items.push({ label: "Copy", icon: "copy", submenu: copyItems });
  }

  if (exportItems.length > 0) {
    items.push({ label: "Save / Export", icon: "download", submenu: exportItems });
  }
  if (annotateItems.length > 0) {
    items.push({ separator: true }, ...annotateItems);
  }
  if (filterScopeItems.length > 0) {
    items.push({ label: "Filter & Scope", icon: "filter", submenu: filterScopeItems });
  }
  return items;
}
