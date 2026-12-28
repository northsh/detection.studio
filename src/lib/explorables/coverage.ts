/**
 * The Prologue's opening picture: everything that happens in an organisation,
 * the part it logs, the parts its rules read, and an attack path whose steps
 * land in each of them. There are two layouts, wide for desktop and tall for
 * phones, so labels stay readable at either width. The zone of each step is
 * declared, and a unit test checks it against both layouts' geometry, so the
 * drawing never contradicts the text.
 */
import type { SvgMark, SvgScene, SvgText } from "@northsh/diagrams/core";

export interface Circle {
  cx: number;
  cy: number;
  r: number;
}
export interface Ellipse {
  cx: number;
  cy: number;
  rx: number;
  ry: number;
}
export interface Point {
  x: number;
  y: number;
}

export type Zone = "unlogged" | "uncovered" | "excluded" | "caught";
export type StepId = "initial" | "execution" | "credential" | "lateral" | "exfiltration";

/** An attack path: every step has to succeed for the attack to succeed */
export const STEPS: { id: StepId; label: string; zone: Zone }[] = [
  { id: "initial", label: "Initial access", zone: "unlogged" },
  { id: "execution", label: "Execution", zone: "uncovered" },
  { id: "credential", label: "Credential access", zone: "caught" },
  { id: "lateral", label: "Lateral movement", zone: "excluded" },
  { id: "exfiltration", label: "Exfiltration", zone: "uncovered" },
];

export const ZONE_LABELS: Record<Zone, string> = {
  unlogged: "not logged",
  uncovered: "no rule",
  excluded: "filtered out",
  caught: "rule fires",
};

/** Sources in the organisation. `logged` says whether the SIEM receives their events. */
export type DeviceKind = "phones" | "printers" | "saas" | "laptops" | "servers" | "cloud";
export const DEVICE_INFO: Record<DeviceKind, { label: string; logged: boolean }> = {
  phones: { label: "Phones", logged: false },
  printers: { label: "Printers", logged: false },
  saas: { label: "SaaS apps", logged: false },
  laptops: { label: "Laptops", logged: true },
  servers: { label: "Servers", logged: true },
  cloud: { label: "Cloud", logged: true },
};

export interface Label extends Point {
  anchor?: "start" | "middle" | "end";
}
export interface StepPlace extends Point {
  /** Where the step's name goes. Its zone label sits one line further from the dot. */
  label: Label;
}

export interface Layout {
  view: { width: number; height: number };
  world: { x: number; y: number; width: number; height: number; rx: number };
  worldLabel: Label;
  logs: Ellipse;
  logsLabel: Label;
  rules: Circle[];
  rulesLabel: Label;
  /** An exclusion for the organisation's own tools, inside a rule */
  exclusion: Circle;
  exclusionLabel: Label;
  devices: Record<DeviceKind, Point>;
  steps: Record<StepId, StepPlace>;
  /** Font sizes in view units */
  text: { region: number; step: number; small: number };
}

export const WIDE: Layout = {
  view: { width: 640, height: 300 },
  world: { x: 8, y: 8, width: 624, height: 284, rx: 18 },
  worldLabel: { x: 26, y: 34 },
  logs: { cx: 380, cy: 158, rx: 224, ry: 120 },
  logsLabel: { x: 380, y: 264 },
  rules: [
    { cx: 272, cy: 134, r: 46 },
    { cx: 438, cy: 118, r: 46 },
    { cx: 528, cy: 196, r: 32 },
  ],
  rulesLabel: { x: 272, y: 78 },
  exclusion: { cx: 456, cy: 104, r: 17 },
  exclusionLabel: { x: 490, y: 76, anchor: "start" },
  devices: {
    phones: { x: 64, y: 82 },
    printers: { x: 64, y: 148 },
    saas: { x: 64, y: 214 },
    laptops: { x: 306, y: 210 },
    servers: { x: 380, y: 210 },
    cloud: { x: 454, y: 210 },
  },
  steps: {
    initial: { x: 132, y: 262, label: { x: 146, y: 266, anchor: "start" } },
    execution: { x: 214, y: 206, label: { x: 214, y: 228 } },
    credential: { x: 278, y: 144, label: { x: 278, y: 166 } },
    lateral: { x: 456, y: 104, label: { x: 438, y: 146 } },
    exfiltration: { x: 574, y: 136, label: { x: 586, y: 112, anchor: "end" } },
  },
  text: { region: 13, step: 13, small: 11 },
};

export const TALL: Layout = {
  view: { width: 360, height: 470 },
  world: { x: 6, y: 6, width: 348, height: 458, rx: 16 },
  worldLabel: { x: 22, y: 32 },
  logs: { cx: 180, cy: 292, rx: 160, ry: 160 },
  logsLabel: { x: 180, y: 430 },
  rules: [
    { cx: 110, cy: 250, r: 44 },
    { cx: 242, cy: 252, r: 40 },
    { cx: 262, cy: 338, r: 28 },
  ],
  rulesLabel: { x: 110, y: 196 },
  exclusion: { cx: 122, cy: 236, r: 16 },
  exclusionLabel: { x: 160, y: 214, anchor: "start" },
  devices: {
    phones: { x: 50, y: 70 },
    printers: { x: 120, y: 70 },
    saas: { x: 190, y: 70 },
    laptops: { x: 130, y: 384 },
    servers: { x: 196, y: 384 },
    cloud: { x: 262, y: 384 },
  },
  steps: {
    initial: { x: 300, y: 100, label: { x: 300, y: 84 } },
    execution: { x: 290, y: 190, label: { x: 290, y: 172 } },
    credential: { x: 242, y: 246, label: { x: 242, y: 272 } },
    lateral: { x: 122, y: 236, label: { x: 110, y: 280 } },
    exfiltration: { x: 84, y: 340, label: { x: 84, y: 362 } },
  },
  text: { region: 14, step: 14, small: 12 },
};

export const LAYOUTS = { wide: WIDE, tall: TALL };

const inCircle = (c: Circle, p: Point) => (p.x - c.cx) ** 2 + (p.y - c.cy) ** 2 <= c.r ** 2;
const inEllipse = (e: Ellipse, p: Point) => ((p.x - e.cx) / e.rx) ** 2 + ((p.y - e.cy) / e.ry) ** 2 <= 1;

export const inLogs = (l: Layout, p: Point) => inEllipse(l.logs, p);
export const inAnyRule = (l: Layout, p: Point) => l.rules.some((c) => inCircle(c, p));

/** Where a point falls, from the geometry alone */
export function zoneAt(l: Layout, p: Point): Zone {
  if (!inEllipse(l.logs, p)) return "unlogged";
  if (inCircle(l.exclusion, p)) return "excluded";
  if (l.rules.some((c) => inCircle(c, p))) return "caught";
  return "uncovered";
}

/** The story, one idea at a time. `focus` names what the drawing brings forward. */
export type Focus = "world" | "logs" | "rules" | "path" | "hide" | "caught";
export const STORY: { focus: Focus; title: string; text: string }[] = [
  {
    focus: "world",
    title: "Activity in the organisation",
    text: "Every process, sign-in and request on every device. Most of it goes unlogged.",
  },
  {
    focus: "logs",
    title: "Events in your SIEM",
    text: "Licence cost and storage decide which sources reach the SIEM. Rules can only read these.",
  },
  {
    focus: "rules",
    title: "Events a rule matches",
    text: "Each rule matches a narrow slice of one source. A filter inside it drops your own admin tools.",
  },
  {
    focus: "path",
    title: "Attack steps (ATT&CK)",
    text: "An intrusion is a chain of techniques, and one caught step is enough to start a response.",
  },
  {
    focus: "hide",
    title: "Steps that go unseen",
    text: "A step goes unseen when it isn't logged, when it matches no rule, or when a filter drops it.",
  },
  {
    focus: "caught",
    title: "Choosing steps to detect",
    text: "Write rules for the steps an attacker can't skip, on sources that reach the SIEM.",
  },
];

const box = (c: Point, half: number, role: string): SvgMark => ({ x: c.x - half, y: c.y - half, w: 2 * half, h: 2 * half, role });

export interface CoverageScene extends SvgScene {
  texts: (SvgText & { key: string })[];
}

/** Every text and the marks it must avoid, for one step of the story. `key` finds a text's place in the drawing. */
export function coverageScene(l: Layout, focus: Focus): CoverageScene {
  const shown = (f: Focus) => STORY.findIndex((s) => s.focus === focus) >= STORY.findIndex((s) => s.focus === f);
  const texts: CoverageScene["texts"] = [];
  const marks: SvgMark[] = [];
  const add = (key: string, role: string, text: string, at: Label, size: number, weight: 400 | 600 = 400) =>
    texts.push({ key, role, text, x: at.x, y: at.y, anchor: at.anchor ?? "middle", size, weight });

  add("world", "region", "Your organisation", { ...l.worldLabel, anchor: "start" }, l.text.region, 600);
  for (const [k, info] of Object.entries(DEVICE_INFO) as [DeviceKind, { label: string }][]) {
    add(`device-${k}`, "device", info.label, { x: l.devices[k].x, y: l.devices[k].y + 25 }, l.text.small);
    marks.push(box(l.devices[k], 10, `${info.label} icon`));
  }
  if (shown("logs")) add("logs", "region", "Events in your SIEM", l.logsLabel, l.text.region, 600);
  if (shown("rules")) {
    add("rules", "region", "Sigma rules", l.rulesLabel, l.text.region, 600);
    add("filter", "note", "filter", l.exclusionLabel, l.text.small);
  }
  if (shown("path"))
    for (const s of STEPS) {
      const p = l.steps[s.id];
      add(`step-${s.id}`, "step", s.label, p.label, l.text.step, 600);
      marks.push(box(p, focus === "caught" && s.zone === "caught" ? 8 : 5.5, `${s.label} dot`));
      if (!shown("hide")) continue;
      // The zone goes one line further from the dot than the step's name
      const line = l.text.small + 3;
      add(`zone-${s.id}`, "zone", ZONE_LABELS[s.zone], { ...p.label, y: p.label.y < p.y ? p.label.y - line - 2 : p.label.y + line }, l.text.small);
    }
  return { ...l.view, texts, marks };
}
