const MAX_MATCHES = 5000;

/** Offsets use UTF-16 code units, matching textarea selection positions. */
export function findMessageMatches(value, query, caseSensitive = false, regex = false) {
  if (!query) return { matches: [], error: "", truncated: false };
  const pattern = regex ? query : query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  let expression;
  try {
    expression = new RegExp(pattern, caseSensitive ? "gu" : "giu");
  } catch (error) {
    return { matches: [], error: error instanceof Error ? error.message : "Invalid expression", truncated: false };
  }

  const matches = [];
  let match;
  while ((match = expression.exec(value)) !== null) {
    if (match[0].length === 0) {
      // Zero-width expressions cannot be highlighted or selected. Advance by
      // one code point so the search always terminates, including at the end.
      const codePoint = value.codePointAt(expression.lastIndex);
      expression.lastIndex += codePoint !== undefined && codePoint > 0xffff ? 2 : 1;
      continue;
    }
    if (matches.length === MAX_MATCHES) {
      return { matches, error: "", truncated: true };
    }
    matches.push({ start: match.index, end: match.index + match[0].length });
  }
  return { matches, error: "", truncated: false };
}
