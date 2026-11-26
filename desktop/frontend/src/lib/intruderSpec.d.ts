import type { PayloadSpec, Processor, ProcessorStep } from "./api";

export interface IntruderPayloadSetShape {
  mode:
    | "list"
    | "numbers"
    | "null_payloads"
    | "char_blocks"
    | "bruteforce"
    | "dates"
    | "custom_iterator"
    | "char_frobber"
    | "username_gen";
  list: string;
  from: number;
  to: number;
  step: number;
  pad: number;
  nullCount: number;
  charBase: string;
  charFrom: number;
  charTo: number;
  charStep: number;
  bruteCharset: string;
  bruteMin: number;
  bruteMax: number;
  dateFrom: string;
  dateTo: string;
  dateFormat: string;
  dateStepDays: number;
  iterSeparator: string;
  iterSet1: string;
  iterSet2: string;
  frobberSource: string;
  userFirst: string;
  userLast: string;
  processors: Processor[];
  processorSteps: ProcessorStep[];
}

export function specToPSet<T extends IntruderPayloadSetShape>(
  spec: PayloadSpec,
  makeDefault: (list?: string) => T
): T;
