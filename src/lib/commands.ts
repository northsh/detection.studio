/**
 * The Studio's commands: one list that the ⌘K palette and the keyboard
 * shortcuts both read. A component registers the commands it can run while it
 * is on screen (useCommands), so the palette never offers one that would do nothing.
 */
import { type Component, onBeforeUnmount, onMounted, ref, shallowReactive } from "vue";
import { hasOpenOverlay } from "@/lib/useDocsKeys";

export interface Command {
  id: string;
  title: string;
  /** Section heading in the palette */
  group: string;
  /** Words people may type that the title does not hold */
  keywords?: string;
  icon?: Component;
  /** The icon tells entries apart, so menus show it: a vendor's logo */
  logo?: boolean;
  /** Beside the title in a menu, in grey */
  detail?: string;
  /** Deletes something */
  danger?: boolean;
  /** "mod+s": ⌘ on a Mac, Ctrl elsewhere */
  shortcut?: string;
  /** Runs from its keys alone, and is not listed */
  hidden?: boolean;
  /** Another component answers the keys; the palette only shows them */
  keysElsewhere?: boolean;
  /** For a command that switches something: whether it is on. Menus show a tick */
  checked?: () => boolean;
  /** Why it cannot run now, or nothing when it can */
  disabled?: () => string | undefined;
  run: () => unknown;
}

const registry = shallowReactive(new Map<string, Command>());
export const allCommands = () => [...registry.values()];
export const findCommand = (id: string) => registry.get(id);

/** Adds commands and returns a function that takes them away again */
export function registerCommands(commands: Command[]): () => void {
  for (const c of commands) registry.set(c.id, c);
  return () => {
    // A later registration under the same id stays
    for (const c of commands) if (registry.get(c.id) === c) registry.delete(c.id);
  };
}

/** The component's commands, for as long as it is mounted */
export function useCommands(commands: Command[]) {
  let remove: (() => void) | undefined;
  onMounted(() => (remove = registerCommands(commands)));
  onBeforeUnmount(() => remove?.());
}

/** What the palette shows: everything, files alone, a line to go to, or closed */
export const palette = ref<"all" | "files" | "line" | null>(null);

// ── Menus ───────────────────────────────────────────────────────

/** What a menu lists: a command or its id, a submenu, a heading, or null for a line */
export type MenuEntry = string | Command | { label: string; entries: () => MenuEntry[] } | { heading: string } | null;
export type MenuRow = { key: string } & ({ line: true } | { heading: string } | { command: Command } | { label: string; rows: MenuRow[] });

/** An entry for a menu alone, such as a workspace to switch to: the palette lists those itself */
export const menuItem = (id: string, title: string, run: () => unknown, more: Partial<Command> = {}): Command => ({ id, title, group: "", run, ...more });

/**
 * The rows of a menu as they are now. Commands of components that are not on
 * screen, empty submenus and lines with nothing between them are left out.
 */
export function menuRows(entries: MenuEntry[]): MenuRow[] {
  const rows = entries.flatMap((e, i): MenuRow[] => {
    if (e === null) return [{ key: `line-${i}`, line: true }];
    if (typeof e === "string") {
      const command = findCommand(e);
      return command ? [{ key: e, command }] : [];
    }
    if ("heading" in e) return [{ key: `heading-${i}`, heading: e.heading }];
    if ("run" in e) return [{ key: e.id, command: e }];
    const inner = menuRows(e.entries());
    return inner.some((r) => "command" in r) ? [{ key: e.label, label: e.label, rows: inner }] : [];
  });
  return rows.filter(
    (r, i) => !("line" in r) || (i > 0 && i < rows.length - 1 && !("line" in rows[i + 1]) && rows.slice(i + 1).some((later) => !("line" in later))),
  );
}

// ── Matching ────────────────────────────────────────────────────

/**
 * How well `query` fits a title, higher is better, 0 for no match. Every word
 * has to appear in the title or in `extra`, in any order.
 */
export function matchScore(query: string, title: string, extra = ""): number {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);
  const t = title.toLowerCase();
  const all = `${t} ${extra.toLowerCase()}`;
  let score = 1;
  for (const w of words) {
    const at = t.indexOf(w);
    if (at === 0) score += 4;
    else if (at > 0) score += /[\s/_.-]/.test(t[at - 1]) ? 3 : 2;
    else if (all.includes(w)) score += 1;
    else return 0;
    // A whole word: "tool_7" means tool_7 before tool_79
    if (at >= 0 && !/[a-z0-9]/.test(t[at + w.length] ?? "")) score += 0.5;
  }
  return score;
}

/** The items that match, best first. Ties keep their order. */
export function rank<T>(items: T[], query: string, text: (item: T) => [title: string, extra?: string], limit = Infinity): T[] {
  if (!query.trim()) return items.slice(0, limit);
  return items
    .map((item) => ({ item, score: matchScore(query, ...text(item)) }))
    .filter((r) => r.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, limit)
    .map((r) => r.item);
}

// ── Shortcuts ───────────────────────────────────────────────────

export const isMac = () => typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);

type KeyEvent = Pick<KeyboardEvent, "key" | "metaKey" | "ctrlKey" | "shiftKey" | "altKey">;

export function matchesShortcut(e: KeyEvent, shortcut: string, mac: boolean): boolean {
  const parts = shortcut.split("+");
  const key = parts.pop();
  const mod = mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
  return e.key.toLowerCase() === key && mod === parts.includes("mod") && e.shiftKey === parts.includes("shift") && !e.altKey;
}

/** The keys as they are printed on the keyboard: ["⌘", "S"] or ["Ctrl", "S"] */
export function shortcutKeys(shortcut: string, mac: boolean): string[] {
  const names: Record<string, string> = { mod: mac ? "⌘" : "Ctrl", shift: mac ? "⇧" : "Shift", alt: mac ? "⌥" : "Alt", up: "↑", down: "↓" };
  return shortcut.split("+").map((p) => names[p] ?? p.toUpperCase());
}

/** Runs the command whose shortcut was pressed. Dialogs keep their keys to themselves. */
export function useCommandKeys() {
  function onKeydown(e: KeyboardEvent) {
    if (e.isComposing) return;
    const command = allCommands().find((c) => c.shortcut && !c.keysElsewhere && matchesShortcut(e, c.shortcut, isMac()));
    if (!command) return;
    // The browser's own action (save the page, print) is never what was meant here
    e.preventDefault();
    e.stopPropagation();
    if (e.repeat || (hasOpenOverlay() && !palette.value)) return;
    if (!command.disabled?.()) command.run();
  }
  // Capture, so the editor does not take the key first
  onMounted(() => window.addEventListener("keydown", onKeydown, true));
  onBeforeUnmount(() => window.removeEventListener("keydown", onKeydown, true));
}
