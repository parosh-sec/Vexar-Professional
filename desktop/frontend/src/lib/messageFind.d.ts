export interface MessageMatch {
  start: number;
  end: number;
}

export interface MessageFindResult {
  matches: MessageMatch[];
  error: string;
  truncated: boolean;
}

export function findMessageMatches(
  value: string,
  query: string,
  caseSensitive?: boolean,
  regex?: boolean
): MessageFindResult;
