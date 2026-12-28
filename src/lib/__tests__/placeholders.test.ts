import { describe, expect, it } from "bun:test";
import * as yaml from "js-yaml";
import type { FileItem } from "@/types/types";
import { ruleSeed } from "../githubRule";
import { placeholdersOf, planPlaceholders } from "../placeholders";
import { validatePipeline } from "../sigma/validatePipeline";

const rule = `title: Pinned service account
detection:
  selection:
    actor.id|expand: '%account_ids%'
  filter:
    - ip|expand: ['%account_ips%', 192.0.2.1]
    - path: '%TEMP%'
  condition: selection and not filter
`;
const file = (content: string, more: Partial<FileItem> = {}) => ({ id: "p", name: "placeholders", type: "pipeline", content, ...more }) as FileItem;
const step = "transformations:\n  - type: value_placeholders\n";
const vars = (text: string) => (yaml.load(text) as { vars: Record<string, string[]> }).vars;

describe("placeholdersOf", () => {
  it("reads expand values with their field, and leaves other percent signs alone", () => {
    expect([...placeholdersOf(rule)]).toEqual([
      ["account_ids", "actor.id"],
      ["account_ips", "ip"],
    ]);
    expect(placeholdersOf("detection: [").size).toBe(0);
    expect([...placeholdersOf("detection:\n  s:\n    User|expand: ['%DC-MACHINE-NAME%', '100\\%x%']").keys()]).toEqual(["DC-MACHINE-NAME"]);
  });
});

describe("planPlaceholders", () => {
  it("adds nothing for a rule without placeholders", () => {
    expect(planPlaceholders("detection:\n  s:\n    Image: '%TEMP%'", [])).toBeNull();
  });

  it("makes a valid pipeline with a list for each placeholder", () => {
    const plan = planPlaceholders(rule, [])!;
    expect([plan.fileId, plan.name]).toEqual([null, "placeholders"]);
    expect(vars(plan.content)).toEqual({ account_ids: ["REPLACE_account_ids"], account_ips: ["REPLACE_account_ips"] });
    expect(validatePipeline(plan.content)).toEqual([]);
  });

  it("quotes a name that needs it", () => {
    expect(vars(planPlaceholders("detection:\n  s:\n    User|expand: '%DC-NAME%'", [])!.content)).toEqual({ "DC-NAME": ["REPLACE_DC-NAME"] });
  });

  it("uses lists the workspace has, from any pipeline that applies", () => {
    const mine = file(`name: mine\nvars:\n  account_ids: [a]\n  account_ips: [b]\n${step}`, { name: "mine" });
    expect(planPlaceholders(rule, [mine])).toBeNull();
    expect(planPlaceholders(rule, [{ ...mine, off: true }])?.fileId).toBeNull();
    expect(planPlaceholders(rule, [mine], () => false)?.fileId).toBeNull();
    // A list that no step reads fills nothing
    expect(planPlaceholders(rule, [{ ...mine, content: "vars:\n  account_ids: [a]\n  account_ips: [b]\n" }])).not.toBeNull();
    expect(planPlaceholders(rule, [{ ...mine, content: "transformations:\n  - type: wildcard_placeholders\n" }])).toBeNull();
  });

  it("adds only the missing lists to the file it made, and keeps its text", () => {
    const made = `# Ours\nname: Placeholders\nvars:\n    # Team list\n    account_ids: [real] # checked\n${step}`;
    const plan = planPlaceholders(rule, [file(made)])!;
    expect(plan.fileId).toBe("p");
    expect(vars(plan.content)).toEqual({ account_ips: ["REPLACE_account_ips"], account_ids: ["real"] });
    for (const line of made.trim().split("\n")) expect(plan.content).toContain(line);
  });

  it("turns its file back on as it is when the lists are there", () => {
    const made = `vars:\n  account_ids: [a]\n  account_ips: [b]\n${step}`;
    expect(planPlaceholders(rule, [file(made, { off: true })])).toEqual({ fileId: "p", name: "placeholders", content: made });
  });

  it("adds a second file when the first cannot take a list", () => {
    const plan = planPlaceholders(rule, [file(`vars: {account_ids: [a]}\n${step}`)])!;
    expect([plan.fileId, plan.name, vars(plan.content)]).toEqual([null, "placeholders_2", { account_ips: ["REPLACE_account_ips"] }]);
  });
});

it("opens a linked rule together with its pipeline", () => {
  expect(ruleSeed(rule, "https://raw.githubusercontent.com/a/b/main/pinned.yml").files.map((f) => [f.name, f.type])).toEqual([
    ["pinned", "sigma"],
    ["placeholders", "pipeline"],
  ]);
});
