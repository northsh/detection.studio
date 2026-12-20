import { describe, expect, it } from "bun:test";
import { platformOf, platformsFor } from "../docsPlatforms";
import { pageTargets } from "@/docs/markdown";

describe("docs platforms", () => {
  it("folds query languages into their platform", () => {
    expect(platformOf("esql")?.id).toBe("elastic");
    expect(platformOf("eql")?.id).toBe("elastic");
    expect(platformOf("kusto@microsoft_xdr")?.id).toBe("defender");
    expect(platformOf("kusto@sentinel_asim")?.id).toBe("sentinel");
    expect(platformOf("kusto")?.id).toBe("sentinel");
    expect(platformOf("athena")?.id).toBe("datalake");
    expect(platformOf("carbon_black")).toBeUndefined();
  });

  it("lists each platform once, in sidebar order", () => {
    expect(platformsFor(["kusto@microsoft_xdr", "esql", "splunk", "eql", "kusto@microsoft_xdr"]).map((p) => p.id)).toEqual(["splunk", "elastic", "defender"]);
  });

  it("reads the targets of a page's live blocks, with the default for a block that names none", () => {
    const md = ['```sigma live targets="loki,sqlite"', "title: a", "```", "", "```sigma live", "title: b", "```", "```yaml", "x: 1", "```"].join("\n");
    expect(pageTargets(md)).toEqual(["loki", "sqlite", "splunk", "esql", "kusto@microsoft_xdr"]);
  });
});
