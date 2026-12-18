/**
 * Web Worker for regex-searching raw log/event data line-by-line.
 *
 * Accepts a search request with the raw text (or a signal that text was
 * already sent), a regex pattern, and a display limit.  Returns matching
 * lines with HTML-highlighted snippets and the total match count.
 */

import { searchLines } from "./rawSearch";

interface SearchRequest {
  type: "search";
  /** Unique id so the main thread can discard stale responses. */
  id: number;
  /** The full raw text.  Sent once and cached; later requests can omit it. */
  rawText?: string;
  /** Regex source string (user input). Empty string = no search. */
  pattern: string;
  /** Maximum number of result lines to return. */
  limit: number;
}

interface SearchResponse {
  type: "result";
  id: number;
  /** Matching (or first-N) lines ready for display. */
  lines: { lineNo: number; text: string; html: string }[];
  /** Total number of matching lines (full scan). `null` when not searching. */
  matchCount: number | null;
  /** Total line count of the cached data. */
  totalLines: number;
}

interface ErrorResponse {
  type: "error";
  id: number;
  error: string;
}

// ── Cached state ────────────────────────────────────────────────────
let cachedLines: string[] = [];

// ── Message handler ─────────────────────────────────────────────────

self.onmessage = (event: MessageEvent<SearchRequest>) => {
  const { type, id, rawText, pattern, limit } = event.data;

  if (type !== "search") return;

  // Update cached lines when new raw text arrives.
  if (rawText != null) {
    cachedLines = rawText.split("\n");
  }

  const result = searchLines(cachedLines, pattern, limit);
  if ("error" in result) {
    postMessage({ type: "error", id, error: result.error } satisfies ErrorResponse);
  } else {
    postMessage({ type: "result", id, ...result } satisfies SearchResponse);
  }
};
