import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import { createPinia, setActivePinia } from "pinia";
import { useSigmaRulesStore, type SigmaRule } from "../SigmaBrowserStore";

const rule = { id: "a", title: "A", path: "rules/a.yml" } as SigmaRule;
const realFetch = globalThis.fetch;
const answer = (...answers: (string | Error)[]) => {
  globalThis.fetch = (async () => {
    const next = answers.shift()!;
    if (next instanceof Error) throw next;
    return new Response(next);
  }) as unknown as typeof fetch;
};

describe("opening a rule", () => {
  beforeEach(() => setActivePinia(createPinia()));
  afterEach(() => void (globalThis.fetch = realFetch));

  it("asks again when the connection drops once", async () => {
    answer(new Error("Failed to fetch"), "title: A");
    const store = useSigmaRulesStore();
    await store.setCurrentRule(rule);
    expect([store.currentRuleContent, store.ruleError]).toEqual(["title: A", null]);
  });

  it("keeps the list when a rule cannot be loaded, and clears the error on the next try", async () => {
    answer(new Error("Failed to fetch"), new Error("Failed to fetch"), "title: A");
    const store = useSigmaRulesStore();
    await store.setCurrentRule(rule);
    // error replaces the whole list, so it is only for the list
    expect([store.error, store.ruleError]).toEqual([null, "Failed to fetch"]);
    await store.setCurrentRule(rule);
    expect(store.ruleError).toBeNull();
  });
});
