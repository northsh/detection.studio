import { describe, expect, it } from "bun:test";
import type { SigmaRule } from "@/stores/SigmaBrowserStore";
import { extractLogsourceOptions, generateLogsourceMapping, getLevelBadgeClass } from "@/components/sigma/utils";

const rule = (logsource: SigmaRule["logsource"]): SigmaRule =>
  ({ id: "x", title: "x", description: "", status: "test", author: "", date: "", modified: "", tags: [], level: "low", path: "", logsource }) as SigmaRule;

describe("generateLogsourceMapping", () => {
  it.each([
    ["a product", [{ product: "windows" }], "windows", "product"],
    ["a category with a product", [{ product: "windows", category: "process_creation" }], "process_creation", "category"],
    ["a service with a product", [{ product: "windows", service: "security" }], "security", "service"],
    // Rules without a product used to leave these untyped
    ["a category without a product", [{ category: "proxy" }], "proxy", "category"],
    ["a service without a product", [{ service: "auditd" }], "auditd", "service"],
    ["a product also used as its own service", [{ product: "okta", service: "okta" }], "okta", "product"],
    ["a product first seen as a service", [{ service: "okta" }, { product: "okta", service: "okta" }], "okta", "product"],
    ["a category also seen later as a service", [{ category: "firewall" }, { service: "firewall" }], "firewall", "category"],
  ] as [string, SigmaRule["logsource"][], string, string][])("types %s", (_label, logsources, value, type) => {
    expect(generateLogsourceMapping(logsources.map(rule))[value]?.type).toBe(type);
  });

  it("lists a product's categories and services", () => {
    const mapping = generateLogsourceMapping([
      rule({ product: "windows", category: "process_creation" }),
      rule({ product: "windows", service: "security" }),
      rule({ category: "proxy" }),
      rule(undefined),
    ]);
    expect([...mapping.windows.items]).toEqual(["process_creation", "security"]);
    expect(Object.keys(mapping).sort()).toEqual(["process_creation", "proxy", "security", "windows"]);
  });

  it("gives every option extractLogsourceOptions offers a type", () => {
    const rules = [
      rule({ product: "windows", category: "process_creation" }),
      rule({ category: "webserver" }),
      rule({ service: "sshd" }),
    ];
    const mapping = generateLogsourceMapping(rules);
    for (const option of extractLogsourceOptions(rules)) expect(mapping[option], option).toBeDefined();
  });
});

describe("getLevelBadgeClass", () => {
  it.each([
    ["critical", "bg-red-600"],
    ["HIGH", "bg-red-500"],
    ["Medium", "bg-amber-500"],
    ["low", "bg-blue-500"],
    ["informational", "bg-green-500"],
    ["unknown", "bg-gray-500"],
  ])("%s", (level, cls) => {
    expect(getLevelBadgeClass(level)).toContain(cls);
  });
});
