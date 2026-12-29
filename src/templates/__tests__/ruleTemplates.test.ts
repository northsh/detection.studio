import { expect, it } from "bun:test";
import * as yaml from "js-yaml";
import { RULE_TEMPLATES } from "@/templates/ruleTemplates";

const load = (text: string) => yaml.loadAll(text) as Record<string, any>[];

it("gives every template its own id", () => {
  expect(new Set(RULE_TEMPLATES.map((t) => t.id)).size).toBe(RULE_TEMPLATES.length);
});

for (const t of RULE_TEMPLATES)
  it(`writes a complete rule: ${t.title}`, () => {
    const docs = load(t.content("A. Author"));
    const names = new Set(docs.map((d) => d.name).filter(Boolean));
    expect(new Set(docs.map((d) => d.id)).size).toBe(docs.length);
    for (const doc of docs) {
      expect(doc.title).toBeTruthy();
      if (doc.correlation) for (const name of doc.correlation.rules) expect(names).toContain(name);
      else {
        expect(doc.logsource).toBeTruthy();
        // Every part of a condition such as "1 of filter_main_*" exists
        for (const [, prefix] of String(doc.detection.condition).matchAll(/of (\w+)_?\*/g))
          expect(Object.keys(doc.detection).some((k) => k.startsWith(prefix))).toBe(true);
      }
    }
    expect(docs.some((d) => d.correlation)).toBe(t.type === "correlation");
  });
