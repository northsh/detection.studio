/** The deploy's edge rules: what the pull zone is told to do with the handbook's Markdown copies. */
import { describe, expect, it } from "bun:test";
// @ts-expect-error a plain Node script, run by the deploy job without a build
import { planRules, RULES } from "../../../scripts/bunny-edge-rules.mjs";

describe("bunny edge rules", () => {
  it("serves the handbook's Markdown copies as text/plain", () => {
    const rule = RULES.find((r: { ActionParameter1: string }) => r.ActionParameter1 === "Content-Type");
    expect(rule.ActionType).toBe(5);
    expect(rule.ActionParameter2).toBe("text/plain; charset=utf-8");
    expect(rule.Triggers[0].PatternMatches).toEqual(["*/docs.md", "*/docs/*.md"]);
  });

  it("adds a rule the zone lacks, and updates the one with the same description", () => {
    expect(planRules([])[0].Guid).toBeUndefined();
    const [plan] = planRules([
      { Guid: "abc", Description: RULES[0].Description },
      { Guid: "other", Description: "someone else's rule" },
    ]);
    expect(plan.Guid).toBe("abc");
    expect(plan.ActionParameter2).toBe(RULES[0].ActionParameter2);
  });
});
