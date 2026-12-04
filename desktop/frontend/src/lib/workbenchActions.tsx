import { createContext, useContext } from "react";
import type { RepeaterTab } from "./api";

export interface RepeaterTargetSeed {
  flowId?: number;
  raw?: string;
  scheme?: string;
  host?: string;
  name?: string;
}

export interface IntruderTargetSeed {
  flowId?: number;
  raw?: string;
  scheme?: string;
  host?: string;
  url?: string;
}

export interface OrganizerTargetSeed {
  flowId?: number;
  label?: string;
  raw?: string;
}

export interface WorkbenchActions {
  sendToRepeater?: (seed: RepeaterTargetSeed) => void;
  openRepeaterTabs?: (tabs: RepeaterTab[]) => void;
  sendToIntruder?: (seed: IntruderTargetSeed) => void;
  sendToScanner?: (flowId: number) => void;
  sendToComparer?: (text: string, slot?: "a" | "b") => void;
  sendToDecoder?: (text: string) => void;
  sendToJwt?: (token: string, flowId?: number) => void;
  addToOrganizer?: (seed: OrganizerTargetSeed) => void;
}

export const WorkbenchActionsContext = createContext<WorkbenchActions>({});

export function useWorkbenchActions(): WorkbenchActions {
  return useContext(WorkbenchActionsContext);
}
