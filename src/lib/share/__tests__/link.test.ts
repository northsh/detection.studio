import { describe, expect, it } from "bun:test";
import { createHash } from "node:crypto";
import { deflateSync } from "fflate";
import dictionary1 from "../dictionary1.json";
import { MAX_UNPACKED, packLink, unpackLink } from "../link";
import { fromPayload, toPayload } from "../payload";

const rule =
  "title: Whoami\nlogsource:\n    product: windows\n    category: process_creation\ndetection:\n    selection:\n        Image|endswith: '\\\\whoami.exe'\n    condition: selection\n";
const workspace = {
  name: "Règles 検出 🚀",
  sigmaState: {
    selected_siem: "esql",
    selected_pipelines: ["ecs_windows"],
    output_formats: { esql: "siem_rule" },
    backend_options: {},
    active_sigma_rule_file_id: "r",
  },
  fileState: {
    files: [
      { id: "p", name: "rename", content: "name: rename\n", type: "pipeline", off: true },
      { id: "r", name: "whoami", content: rule, type: "sigma" },
      { id: "f", name: "empty", content: "", type: "filter" },
    ],
    openFiles: ["r", "p"],
    currentlyOpenFileId: "r",
  },
};
const raw = (text: string) =>
  "1." + Buffer.from(deflateSync(new TextEncoder().encode(text), { dictionary: new TextEncoder().encode(dictionary1) })).toString("base64url");

describe("compressed share links", () => {
  it("brings back names, text, settings and which file is which", () => {
    const back = unpackLink(packLink(workspace)!);
    const [p, r, f] = back.fileState!.files;
    expect(back.name).toBe(workspace.name);
    expect([p, r, f].map(({ id: _, ...rest }) => rest)).toEqual(workspace.fileState.files.map(({ id: _, ...rest }) => rest) as any);
    expect(new Set([p.id, r.id, f.id]).size).toBe(3);
    expect(back.fileState).toMatchObject({ openFiles: [r.id, p.id], currentlyOpenFileId: r.id });
    expect(back.sigmaState).toEqual({
      selected_siem: "esql",
      selected_pipelines: ["ecs_windows"],
      output_formats: { esql: "siem_rule" },
      active_sigma_rule_file_id: r.id,
    });
  });

  it("carries a workspace without files", () =>
    expect(unpackLink(packLink({ name: "" })!)).toMatchObject({ name: "", fileState: { files: [], openFiles: [], currentlyOpenFileId: null } }));

  it("uses only characters that need no escaping in a URL", () => expect(packLink(workspace)).toMatch(/^1\.[\w-]+$/));

  it("fits one rule in well under half of its own length", () =>
    expect(packLink({ name: "Default", fileState: { files: [{ name: "a", type: "sigma", content: rule }] } })!.length).toBeLessThan(rule.length / 2));

  it("leaves a file with a NUL to the older format", () => expect(toPayload({ name: "a", fileState: { files: [{ content: "a\0b" }] } })).toBeNull());

  it.each([
    ["cut short", packLink(workspace)!.slice(0, -20)],
    ["changed", packLink(workspace)!.replace(/^(1\.....)..../, "$1AAAA")],
    ["from a newer version", "2.abcd"],
    ["named like an object's own method", "constructor.abcd"],
    ["holding something else", raw("hello")],
    ["missing a file's text", raw('{"n":"a","f":[["x"],["y"]]}\0one')],
  ])("refuses a link that is %s", (_l, hash) => expect(() => unpackLink(hash)).toThrow());

  it("stops unpacking a link that holds far too much", () => expect(() => unpackLink(raw("a".repeat(MAX_UNPACKED + 1)))).toThrow("too much data"));

  it("reads a payload whose positions point nowhere", () =>
    expect(fromPayload('{"n":"a","f":[["x"]],"t":[7],"c":9,"a":-1}\0text')).toMatchObject({
      sigmaState: { active_sigma_rule_file_id: "" },
      fileState: { openFiles: [], currentlyOpenFileId: null },
    }));
});

describe("links people already shared", () => {
  // If this fails, the dictionary changed and every "1." link stopped opening. Put it back, and train a new version instead.
  it("keeps dictionary 1 as it shipped", () =>
    expect(createHash("sha256").update(JSON.stringify(dictionary1)).digest("hex")).toBe("7d26fa44db4f03a0467c9040af980b888579e37eccb85c9d8cd92012edfd5412"));
  it("opens a link made on the day the format shipped", () => {
    const back = unpackLink("1.w24g5CgwkgyCXC1Mar8Hb7LHuo4UM8IxLhLGGgUA");
    expect(back).toMatchObject({ name: "Default", sigmaState: { selected_siem: "splunk" } });
    expect(back.fileState!.files[0]).toMatchObject({ name: "whoami", type: "sigma", content: rule });
  });
});
