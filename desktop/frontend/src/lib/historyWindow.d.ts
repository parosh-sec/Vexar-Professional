import type { Entry } from "./api";

export const VIRTUAL_BLOCK_SIZE: number;
export const MAX_RETAINED_BLOCKS: number;

export function missingBlocksForRange(
  startIdx: number,
  endIdx: number,
  total: number,
  blockMap: Map<number, Entry[]>,
  blockSize?: number
): number[];

export function mergeAndPruneBlocks(
  prevMap: Map<number, Entry[]>,
  blockIdx: number,
  entries: Entry[],
  anchorBlock: number,
  maxBlocks?: number
): Map<number, Entry[]>;

export function getRowFromBlocks(
  blockMap: Map<number, Entry[]>,
  index: number,
  blockSize?: number
): Entry | undefined;
