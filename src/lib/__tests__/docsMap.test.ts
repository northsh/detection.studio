import { describe, expect, it } from "bun:test";
import { docsMapSections } from "@/lib/docsMap";

const page = (path: string) => ({ path });

describe("docsMapSections", () => {
  const groups = [
    { title: "Prologue", items: [page("")] },
    { title: "Getting started", items: [page("introduction"), page("first-rule")] },
    { title: "Principles", section: "First principles", items: [page("principles")] },
    { title: "Team", items: [page("setup")] },
    { title: "Empty", section: "Nothing yet", items: [] },
    { title: "Changelog", section: "About", items: [page("changelog")] },
  ];

  it("lists every page in the nav except the home page, in nav order", () => {
    const listed = docsMapSections(groups).flatMap((s) => s.groups.flatMap((g) => g.items.map((p) => p.path)));
    expect(listed).toEqual(["introduction", "first-rule", "principles", "setup", "changelog"]);
  });

  it("puts groups under the section that opens them", () => {
    expect(docsMapSections(groups).map((s) => [s.title, s.groups.map((g) => g.title)])).toEqual([
      ["Start here", ["Getting started"]],
      ["First principles", ["Principles", "Team"]],
      ["About", ["Changelog"]],
    ]);
  });
});
