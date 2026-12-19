/**
 * Single-key shortcuts for the docs: `/` search, `[` `]` previous and next
 * page, `j` `k` next and previous section, `g h` docs home, `?` the list.
 * The key logic is pure (resolveDocsKey, headingStep, isTypingTarget) so it is
 * unit tested; useDocsKeys wires it to the window.
 */
import { onBeforeUnmount, onMounted } from "vue";

export type DocsKeyAction = "search" | "prev" | "next" | "section-next" | "section-prev" | "home" | "help";

/** The shortcuts, in the order the help dialog lists them */
export const DOCS_SHORTCUTS: { keys: string[]; label: string }[] = [
  { keys: ["/"], label: "Search the docs" },
  { keys: ["["], label: "Previous page" },
  { keys: ["]"], label: "Next page" },
  { keys: ["j"], label: "Next section" },
  { keys: ["k"], label: "Previous section" },
  { keys: ["g", "h"], label: "Docs home" },
  { keys: ["?"], label: "Show these shortcuts" },
];

const SINGLE: Record<string, DocsKeyAction> = {
  "/": "search",
  "[": "prev",
  "]": "next",
  j: "section-next",
  k: "section-prev",
  "?": "help",
};

/** How long `g` waits for its second key */
export const CHORD_MS = 1000;

export interface KeyLike {
  key: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  altKey?: boolean;
  shiftKey?: boolean;
  repeat?: boolean;
  isComposing?: boolean;
}

/** Minimal element shape, so tests run without a DOM */
export interface TargetLike {
  tagName?: string;
  isContentEditable?: boolean;
  closest?: (selector: string) => unknown;
}

/** Editors and fields where a letter is text, not a command (PrismEditor wraps a textarea; the rest are guards) */
const EDITABLE =
  "input, textarea, select, [contenteditable]:not([contenteditable='false']), .prism-editor-ref, .prism-editor-wrapper, .cm-editor, .monaco-editor";

export function isTypingTarget(target: TargetLike | null | undefined): boolean {
  if (!target) return false;
  const tag = target.tagName?.toUpperCase();
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (target.isContentEditable) return true;
  return !!target.closest?.(EDITABLE);
}

export interface ChordState {
  /** When `g` was pressed, or null */
  gAt: number | null;
}

/**
 * Maps a keydown to an action. Returns the action (or null) and the new chord
 * state. Callers check typing targets and open dialogs before calling.
 */
export function resolveDocsKey(e: KeyLike, state: ChordState, now: number): { action: DocsKeyAction | null; state: ChordState } {
  if (e.ctrlKey || e.metaKey || e.altKey || e.isComposing) return { action: null, state: { gAt: null } };
  const pendingG = state.gAt !== null && now - state.gAt <= CHORD_MS;
  if (pendingG) {
    return { action: e.key === "h" ? "home" : null, state: { gAt: null } };
  }
  if (e.key === "g" && !e.repeat) return { action: null, state: { gAt: now } };
  const action = SINGLE[e.key] ?? null;
  // Held-down `[` / `]` would race through pages
  if (e.repeat && (action === "prev" || action === "next" || action === "help" || action === "search")) return { action: null, state: { gAt: null } };
  return { action, state: { gAt: null } };
}

/**
 * Index of the heading to jump to. `tops` are the headings' viewport tops in
 * page order, `line` is where a heading sits after a jump (the sticky header
 * plus scroll margin). Returns -1 when there is nowhere to go.
 */
export function headingStep(tops: number[], dir: 1 | -1, line: number): number {
  const slack = 4;
  if (dir === 1) return tops.findIndex((t) => t > line + slack);
  for (let i = tops.length - 1; i >= 0; i--) if (tops[i] < line - slack) return i;
  return -1;
}

export interface DocsKeysOptions {
  onAction: (action: DocsKeyAction) => void;
  /** Any open dialog, sheet or menu pauses the shortcuts */
  isBlocked?: () => boolean;
}

/** True when a reka-ui dialog, sheet or menu is open */
export function hasOpenOverlay(doc: Document = document): boolean {
  return !!doc.querySelector(
    '[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"], [role="menu"][data-state="open"], [role="listbox"][data-state="open"]',
  );
}

export function useDocsKeys({ onAction, isBlocked = () => hasOpenOverlay() }: DocsKeysOptions) {
  let state: ChordState = { gAt: null };
  function onKeydown(e: KeyboardEvent) {
    if (e.defaultPrevented || isTypingTarget(e.target as TargetLike | null) || isBlocked()) {
      state = { gAt: null };
      return;
    }
    const res = resolveDocsKey(e, state, Date.now());
    state = res.state;
    if (!res.action) return;
    e.preventDefault();
    onAction(res.action);
  }
  onMounted(() => window.addEventListener("keydown", onKeydown));
  onBeforeUnmount(() => window.removeEventListener("keydown", onKeydown));
}
