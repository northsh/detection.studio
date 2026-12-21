/**
 * Lab tests and guest definitions as Studio workspace files: a test is a
 * scenario without its rules (the workspace's rule files grade it), a VM file
 * names the guest image and what to lay on top of it when it starts.
 */
import * as yaml from "js-yaml";
import { parseRules } from "./rules";
import { validateScenario, type Scenario } from "./scenario";

/** The one guest image this build ships (see lab/vm). */
export const VM_IMAGE = "alpine-3.21-i386";

export const TEST_TEMPLATE = `title: New test
# attack: T1059.004
summary: What the steps do and what the rules should see.
steps:
    # run is one command, or a script of several lines. expect is fire or silent.
    # prereq runs before the step and cleanup after it. Their events are not graded.
    - run: id
      expect: silent
      note: Harmless, so the rules should stay quiet
`;

export const VM_TEMPLATE = `# The Linux guest that lab tests run in. Restart the VM after changing this file.
image: ${VM_IMAGE}
# none, or fetch: the guest's plain HTTP requests are made by this browser
# tab, as HTTPS, and reach only hosts that allow cross-origin requests
# (raw.githubusercontent.com does, Alpine's package mirror does not, so apk add
# fails). No raw TCP, so no TLS, SSH or DNS tools.
network: none
# Files written into the guest when it starts
files:
    /etc/motd: |
        Detection Studio lab guest
# Commands run as root once the files are written. apk add works with no
# network for the packages cached in the image (ls /var/cache/apk): gcc, perl,
# git, socat, ncat, gdb, strace and others.
setup: []
`;

export interface VmDefinition {
  image: string;
  /** The guest's HTTP requests are answered by the browser's fetch(). */
  network: boolean;
  files: Record<string, string>;
  setup: string[];
}

/** A VM file's settings. Throws with a message for the reader when the file asks for something this build cannot do. */
export function parseVm(content: string): VmDefinition {
  // A workspace without a VM file gets the plain image
  const doc = (content.trim() ? (yaml.load(content) ?? {}) : {}) as { image?: unknown; network?: unknown; files?: unknown; setup?: unknown };
  if (typeof doc !== "object" || Array.isArray(doc)) throw new Error("The VM file is not a YAML mapping");
  const image = doc.image === undefined ? VM_IMAGE : String(doc.image);
  if (image !== VM_IMAGE) throw new Error(`This build has one guest image, ${VM_IMAGE}. The VM file asks for ${image}`);
  const net = doc.network === undefined || doc.network === null || doc.network === false ? "none" : String(doc.network);
  if (net !== "none" && net !== "fetch") throw new Error(`network is none or fetch, not ${net}`);
  const files: Record<string, string> = {};
  if (doc.files !== undefined && doc.files !== null) {
    if (typeof doc.files !== "object" || Array.isArray(doc.files)) throw new Error("files is a mapping of path to content");
    for (const [path, value] of Object.entries(doc.files as Record<string, unknown>)) {
      if (!path.startsWith("/")) throw new Error(`files: ${path} is not an absolute path`);
      files[path] = String(value ?? "");
    }
  }
  const setup = doc.setup === undefined || doc.setup === null ? [] : [doc.setup].flat().map(String);
  return { image, network: net === "fetch", files, setup };
}

/** A test file as a scenario the runner takes, graded by `rules` (multi-document YAML). */
export function testScenario(name: string, content: string, rules: string): Scenario {
  const doc = yaml.load(content);
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) throw new Error("The test file is not a YAML mapping");
  const { rule: _rule, id: _id, ...rest } = doc as Partial<Scenario>;
  return validateScenario({ title: name, ...rest, id: name, rule: rules });
}

const slug = (text: string) =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "") || "rule";

/** A scenario (a built-in one, or an imported atomic) as workspace files: the test, and one file per rule it carries. */
export function scenarioFiles(scenario: Scenario): {
  test: { name: string; content: string };
  rules: { name: string; content: string; type: "sigma" | "correlation" }[];
} {
  const { title, attack, summary, setup, steps, gap } = scenario;
  const content = yaml.dump(
    { title, ...(attack ? { attack } : {}), ...(summary ? { summary } : {}), ...(setup?.length ? { setup } : {}), steps, ...(gap ? { gap } : {}) },
    { lineWidth: -1, indent: 4 },
  );
  const rules = parseRules(scenario.rule ?? "").map((rule) => ({
    name: slug(rule.title),
    content: `${rule.yaml}\n`,
    type: rule.correlation ? ("correlation" as const) : ("sigma" as const),
  }));
  return { test: { name: slug(scenario.id), content }, rules };
}
