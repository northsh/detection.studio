import { describe, expect, it } from "bun:test";
import { DOCS_LANGUAGES, preferredSpec, preferredTab } from "../docsLanguage";
import { platformOf } from "../docsPlatforms";

describe("docs query language", () => {
  const specs = ["splunk", "esql@ecs_windows", "kusto@microsoft_xdr", "sqlite"];

  it("opens a box in the picked language", () => {
    expect(preferredSpec(specs, "elastic")).toBe("esql@ecs_windows");
    expect(preferredSpec(specs, "sqlite")).toBe("sqlite");
  });

  it("keeps the page's first language without a pick, or when the box has no query for it", () => {
    expect(preferredSpec(specs, "")).toBe("splunk");
    expect(preferredSpec(specs, "loki")).toBe("splunk");
    expect(preferredTab(["Splunk", "Sentinel"], "")).toBe(0);
    expect(preferredTab(["Splunk", "Sentinel"], "loki")).toBe(0);
  });

  it("falls back to the other KQL product", () => {
    expect(preferredSpec(specs, "sentinel")).toBe("kusto@microsoft_xdr");
    expect(preferredSpec(["splunk", "kusto@microsoft_xdr", "kusto@sentinel_asim"], "sentinel")).toBe("kusto@sentinel_asim");
    expect(preferredTab(["Splunk", "Sentinel"], "defender")).toBe(1);
  });

  it("matches the tab titles of hand-written queries", () => {
    const titles = ["Hand-written: Splunk", "Hand-written: ES|QL", "Hand-written: Sentinel"];
    expect(preferredTab(titles, "elastic")).toBe(1);
    expect(preferredTab(titles, "sentinel")).toBe(2);
  });

  it("gives each language the logo of its own platform", () => {
    for (const l of DOCS_LANGUAGES) expect(platformOf(l.spec)?.id).toBe(l.id);
  });
});
