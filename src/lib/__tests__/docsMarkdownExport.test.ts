import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "bun:test";
import {
  absolutiseLinks,
  buildLlmsFull,
  buildLlmsTxt,
  docsPathOf,
  pageMarkdown,
  parseNavSource,
  stripFrontmatter,
  type ExportPage,
} from "@/lib/docsMarkdownExport";
import { generateDocsMarkdown } from "@/lib/plugins/docsMarkdownPlugin";

vi.mock("virtual:docs-frontmatter", () => ({ default: {} }));

const root = resolve(__dirname, "../../..");
const pagesDir = resolve(root, "src/docs/pages");
const navFile = resolve(root, "src/docs/nav.ts");

describe("stripFrontmatter", () => {
  it("removes the YAML block and leading blank lines", () => {
    expect(stripFrontmatter("---\ntitle: A\n---\n\nBody\n")).toBe("Body\n");
  });
  it("leaves a page without frontmatter alone", () => {
    expect(stripFrontmatter("Body\n---\nmore")).toBe("Body\n---\nmore");
  });
});

describe("docsPathOf", () => {
  it("maps index files to their folder", () => {
    expect(docsPathOf("index.md")).toBe("");
    expect(docsPathOf("splunk/index.md")).toBe("splunk");
    expect(docsPathOf("deeper/dcsync.md")).toBe("deeper/dcsync");
  });
});

describe("absolutiseLinks", () => {
  it("rewrites site links outside code fences only", () => {
    const body = "See [CI](/docs/ci) and <img src=\"/images/a.png\">\n```md\n[x](/docs/y)\n```\n[ext](https://a.example)";
    expect(absolutiseLinks(body, "https://s.example")).toBe(
      "See [CI](https://s.example/docs/ci) and <img src=\"https://s.example/images/a.png\">\n```md\n[x](/docs/y)\n```\n[ext](https://a.example)",
    );
  });
});

const pages: ExportPage[] = [
  { path: "", title: "Prologue", description: "Start here", body: "Intro" },
  { path: "ci", title: "CI", body: "Run [it](/docs)." },
  { path: "orphan", title: "Orphan", body: "Alone" },
];
const nav = [
  { title: "Prologue", pages: [""] },
  { title: "Running detections", pages: ["ci", "missing"] },
];

describe("pageMarkdown", () => {
  it("adds a title, description and source line", () => {
    expect(pageMarkdown(pages[0], "https://s.example")).toBe(
      "# Prologue\n\n> Start here\n\nSource: https://s.example/docs\n\nIntro\n",
    );
  });
});

describe("buildLlmsTxt", () => {
  it("lists pages by nav group, then pages in no group", () => {
    expect(buildLlmsTxt(pages, nav, "https://s.example")).toContain(
      [
        "## Prologue",
        "",
        "- [Prologue](https://s.example/docs.md): Start here",
        "",
        "## Running detections",
        "",
        "- [CI](https://s.example/docs/ci.md)",
        "",
        "## Other pages",
        "",
        "- [Orphan](https://s.example/docs/orphan.md)",
      ].join("\n"),
    );
  });
});

describe("buildLlmsFull", () => {
  it("concatenates pages in nav order", () => {
    const full = buildLlmsFull(pages, nav, "https://s.example");
    expect(full.indexOf("# Prologue")).toBeLessThan(full.indexOf("# CI"));
    expect(full.indexOf("# CI")).toBeLessThan(full.indexOf("# Orphan"));
    expect(full).toContain("Run [it](https://s.example/docs).");
  });
});

describe("parseNavSource", () => {
  it("matches the real NAV", async () => {
    const { NAV } = await import("@/docs/nav");
    expect(parseNavSource(readFileSync(navFile, "utf8"))).toEqual(NAV.map((g) => ({ title: g.title, pages: g.pages })));
  });
});

describe("generateDocsMarkdown", () => {
  const files = generateDocsMarkdown(pagesDir, navFile);
  it("writes a copy of every page plus llms.txt and llms-full.txt", () => {
    expect(files.has("docs.md")).toBe(true);
    expect(files.has("llms.txt")).toBe(true);
    expect(files.has("llms-full.txt")).toBe(true);
    const md = [...files.keys()].filter((k) => k.endsWith(".md"));
    expect(md.length).toBeGreaterThan(20);
    for (const k of md) {
      expect(files.get(k)!.startsWith("# ")).toBe(true);
      expect(files.get(k)!.split("\n").slice(0, 8).join("\n")).not.toContain("\n---\n");
    }
  });
  it("links every page from llms.txt", () => {
    const index = files.get("llms.txt")!;
    for (const k of files.keys()) if (k.endsWith(".md")) expect(index).toContain(`https://detection.studio/${k})`);
  });
});
