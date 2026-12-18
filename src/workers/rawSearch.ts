/**
 * Line-by-line regex search over raw log text, for the raw data view
 * (run in rawSearchWorker).
 */

export type RawSearchLine = { lineNo: number; text: string; html: string };

export function escapeHtml(str: string): string {
  return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

const MARK_OPEN = '<mark class="bg-yellow-400/40 text-yellow-200 rounded-sm px-0.5">';

/**
 * The line as HTML with the matches of `re` marked. Matches are found in
 * the text itself and each piece escaped afterwards, so a pattern never
 * matches inside an HTML entity (`lt` in `&lt;`) and a match that contains
 * `<` or `&` is still marked.
 */
export function highlightMatches(line: string, re: RegExp): string {
  const gRe = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
  let html = "";
  let last = 0;
  for (const m of line.matchAll(gRe)) {
    if (!m[0]) continue; // empty matches (`^`, `x*`) mark nothing
    html += escapeHtml(line.slice(last, m.index)) + MARK_OPEN + escapeHtml(m[0]) + "</mark>";
    last = m.index! + m[0].length;
  }
  return html + escapeHtml(line.slice(last));
}

/**
 * The first `limit` lines (no pattern) or the first `limit` matching lines
 * and the number of matching lines; an error for an invalid pattern.
 */
export function searchLines(
  lines: string[],
  pattern: string,
  limit: number,
): { lines: RawSearchLine[]; matchCount: number | null; totalLines: number } | { error: string } {
  const totalLines = lines.length;
  if (!pattern) {
    const result: RawSearchLine[] = [];
    for (let i = 0; i < Math.min(lines.length, limit); i++) {
      result.push({ lineNo: i + 1, text: lines[i], html: escapeHtml(lines[i]) });
    }
    return { lines: result, matchCount: null, totalLines };
  }

  let re: RegExp;
  try {
    re = new RegExp(pattern, "i");
  } catch (e) {
    return { error: e instanceof SyntaxError ? e.message : String(e) };
  }

  const result: RawSearchLine[] = [];
  let matchCount = 0;
  for (let i = 0; i < lines.length; i++) {
    if (re.test(lines[i])) {
      matchCount++;
      if (result.length < limit) {
        result.push({ lineNo: i + 1, text: lines[i], html: highlightMatches(lines[i], re) });
      }
    }
  }
  return { lines: result, matchCount, totalLines };
}
