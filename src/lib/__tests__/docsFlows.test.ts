/**
 * Every <Flow> in the docs, laid out at every width and held to the diagram
 * invariants (packages/diagrams/src/check.ts): no overlap, every word inside its
 * box, every arrow joining its two steps, nothing outside the figure.
 */
import { describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { checkScene, layoutFlow, type FlowStep } from "@northsh/diagrams/core";

const ROOT = join(import.meta.dir, "../../docs/pages");

function* pages(dir: string): Generator<string> {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) yield* pages(join(dir, e.name));
    else if (e.name.endsWith(".md")) yield join(dir, e.name);
  }
}

/** Each diagram's steps, read from its :steps attribute the way Vue would */
export function flowsIn(source: string): { title: string; steps: FlowStep[] }[] {
  return [...source.matchAll(/<Flow\b([\s\S]*?)\/>/g)].map(([, attrs]) => {
    const steps = attrs.match(/:steps="([\s\S]*?)"(?=\s*(?:\/|$|[\w:]+=))/)?.[1];
    if (!steps) throw new Error(`a <Flow> without :steps: ${attrs.slice(0, 80)}`);
    const title = attrs.match(/\btitle="([^"]*)"/)?.[1] ?? "(untitled)";
    return { title, steps: new Function(`return ${steps}`)() as FlowStep[] };
  });
}

const flows = [...pages(ROOT)].flatMap((file) => flowsIn(readFileSync(file, "utf8")).map((f) => ({ ...f, page: relative(ROOT, file) })));

describe("docs flow diagrams", () => {
  it("finds the diagrams", () => {
    expect(flows.length).toBeGreaterThan(20);
  });

  for (const { page, title, steps } of flows) {
    it(`${page}: ${title}`, () => {
      const problems = layoutFlow(steps).flatMap((scene) => checkScene(scene).map((p) => `${scene.layout} ${scene.range[0]}px: ${p}`));
      expect(problems).toEqual([]);
    });
  }
});
