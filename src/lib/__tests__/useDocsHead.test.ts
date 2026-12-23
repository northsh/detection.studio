import { describe, expect, it, mock } from "bun:test";
import type { DocPage } from "@/docs/nav";

mock.module("virtual:docs-git", () => ({ default: { "deeper/dcsync": { created: "2026-12-18T10:00:00Z", updated: "2026-12-23T10:00:00Z" } } }));
const { docsHeadFor, docsJsonLd } = await import("@/lib/useDocsHead");

const page = { path: "deeper/dcsync", url: "/docs/deeper/dcsync", frontmatter: { title: "DCSync", description: "Replication </script> rights." } } as DocPage;

describe("docs page head", () => {
  it("dates the article and names each linked breadcrumb once", () => {
    const [article, crumbs] = docsJsonLd(page, [{ label: "Techniques" }, { label: "Credential access", url: "/docs" }])["@graph"] as any[];
    expect(article).toMatchObject({ headline: "DCSync", datePublished: "2026-12-18T10:00:00Z", dateModified: "2026-12-23T10:00:00Z" });
    expect(crumbs.itemListElement.map((c: { item: string }) => c.item)).toEqual([
      "https://detection.studio/docs",
      "https://detection.studio/docs/deeper/dcsync",
    ]);
  });

  it("writes JSON that can't close its script tag", () => {
    const { innerHTML } = (docsHeadFor(page) as { script: { innerHTML: string }[] }).script[0];
    expect(innerHTML).not.toContain("</");
    expect(JSON.parse(innerHTML)["@graph"][0].description).toBe("Replication </script> rights.");
  });
});
