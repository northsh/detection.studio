import { describe, expect, it } from "bun:test";
import { CHORD_MS, DOCS_SHORTCUTS, headingStep, isTypingTarget, resolveDocsKey, type ChordState } from "@/lib/useDocsKeys";

const idle: ChordState = { gAt: null };
const press = (key: string, extra: object = {}, state: ChordState = idle, now = 10_000) => resolveDocsKey({ key, ...extra }, state, now);

describe("resolveDocsKey", () => {
  it("maps single keys", () => {
    expect(press("/").action).toBe("search");
    expect(press("[").action).toBe("prev");
    expect(press("]").action).toBe("next");
    expect(press("j").action).toBe("section-next");
    expect(press("k").action).toBe("section-prev");
    expect(press("?", { shiftKey: true }).action).toBe("help");
    expect(press("x").action).toBeNull();
  });

  it("ignores every modifier but Shift", () => {
    for (const mod of ["ctrlKey", "metaKey", "altKey"]) expect(press("/", { [mod]: true }).action).toBeNull();
    expect(press("?", { shiftKey: true }).action).toBe("help");
    expect(press("j", { isComposing: true }).action).toBeNull();
  });

  it("goes home on g then h within the chord window", () => {
    const g = press("g", {}, idle, 1000);
    expect(g.action).toBeNull();
    expect(g.state.gAt).toBe(1000);
    expect(press("h", {}, g.state, 1000 + CHORD_MS).action).toBe("home");
  });

  it("drops the chord after the window or on another key", () => {
    const g = press("g", {}, idle, 1000);
    const late = press("h", {}, g.state, 1000 + CHORD_MS + 1);
    expect(late.action).toBeNull();
    const other = press("j", {}, g.state, 1001);
    expect(other.action).toBeNull();
    expect(other.state.gAt).toBeNull();
    expect(press("h").action).toBeNull();
  });

  it("does not repeat page turns when a key is held", () => {
    expect(press("]", { repeat: true }).action).toBeNull();
    expect(press("j", { repeat: true }).action).toBe("section-next");
  });

  it("lists every shortcut it handles", () => {
    expect(DOCS_SHORTCUTS.map((s) => s.keys.join(" "))).toEqual(["/", "[", "]", "j", "k", "g h", "?"]);
  });
});

describe("isTypingTarget", () => {
  const el = (tagName: string, opts: { editable?: boolean; inside?: string[] } = {}) => ({
    tagName,
    isContentEditable: opts.editable ?? false,
    closest: (sel: string) => (opts.inside?.some((c) => sel.includes(c)) ? {} : null),
  });

  it("treats fields and editors as typing", () => {
    expect(isTypingTarget(el("INPUT"))).toBe(true);
    expect(isTypingTarget(el("textarea"))).toBe(true);
    expect(isTypingTarget(el("SELECT"))).toBe(true);
    expect(isTypingTarget(el("DIV", { editable: true }))).toBe(true);
    expect(isTypingTarget(el("PRE", { inside: [".prism-editor-wrapper"] }))).toBe(true);
    expect(isTypingTarget(el("DIV", { inside: [".cm-editor"] }))).toBe(true);
  });

  it("lets page elements through", () => {
    expect(isTypingTarget(el("BODY"))).toBe(false);
    expect(isTypingTarget(el("A"))).toBe(false);
    expect(isTypingTarget(null)).toBe(false);
  });
});

describe("headingStep", () => {
  const tops = [-400, 72, 500, 1200];

  it("finds the next heading below the line", () => {
    expect(headingStep(tops, 1, 72)).toBe(2);
    expect(headingStep([100, 300], 1, 72)).toBe(0);
    expect(headingStep([-300, -100], 1, 72)).toBe(-1);
  });

  it("finds the previous heading above the line", () => {
    expect(headingStep(tops, -1, 72)).toBe(0);
    expect(headingStep([-300, -100, 400], -1, 72)).toBe(1);
    expect(headingStep([100, 300], -1, 72)).toBe(-1);
  });
});
