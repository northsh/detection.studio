/**
 * The three-circle coverage model: techniques attackers use, techniques your
 * logs record, and techniques a rule matches. Real coverage is the part all
 * three share. Each failure shrinks one circle without raising an error, and
 * the shared part shrinks with it. Areas are measured by sampling a grid, so
 * the drawing, the percentage and the unit test all read the same geometry.
 */
import type { SvgScene, SvgText } from "@northsh/diagrams/core";

export interface Circle {
  cx: number;
  cy: number;
  r: number;
}
export interface Point {
  x: number;
  y: number;
}

export type CircleId = "attackers" | "logs" | "rules";
export type Circles = Record<CircleId, Circle>;

export const VIEW = { width: 400, height: 366 };

export const BASE: Circles = {
  attackers: { cx: 200, cy: 128, r: 96 },
  logs: { cx: 142, cy: 222, r: 96 },
  rules: { cx: 258, cy: 222, r: 96 },
};

export const CIRCLE_LABELS: Record<CircleId, { text: string; x: number; y: number; anchor: "start" | "middle" | "end" }> = {
  attackers: { text: "Techniques attackers use", x: 200, y: 20, anchor: "middle" },
  logs: { text: "Techniques your\nlogs record", x: 60, y: 342, anchor: "start" },
  rules: { text: "Techniques a\nrule matches", x: 340, y: 342, anchor: "end" },
};

export type FailureId = "renamed" | "late" | "exclusion";

export interface Failure {
  id: FailureId;
  label: string;
  /** The circle this failure shrinks */
  circle: CircleId;
  /** The circle's radius is multiplied by this */
  scale: number;
  /** One line on what happened, in concrete terms */
  caption: string;
}

export const FAILURES: Failure[] = [
  {
    id: "renamed",
    label: "Renamed field",
    circle: "rules",
    scale: 0.72,
    caption: "A parser update renamed CommandLine to process.command_line. The rule still runs and matches nothing.",
  },
  {
    id: "late",
    label: "Source arriving late",
    circle: "logs",
    scale: 0.74,
    caption: "A forwarder change delays proxy logs by 40 minutes. Rules that look back 15 minutes search a window those events haven't reached yet.",
  },
  {
    id: "exclusion",
    label: "Exclusion grown too wide",
    circle: "rules",
    scale: 0.82,
    caption: "An exclusion written for one backup agent now drops every process under C:\\ProgramData\\, where attackers stage tools too.",
  },
];

/** The circles with the active failures applied. Centres stay put, so every shrunk circle sits inside its original. */
export function circlesWith(active: Iterable<FailureId>): Circles {
  const out: Circles = { attackers: { ...BASE.attackers }, logs: { ...BASE.logs }, rules: { ...BASE.rules } };
  for (const id of new Set(active)) {
    const f = FAILURES.find((x) => x.id === id);
    if (f) out[f.circle].r *= f.scale;
  }
  return out;
}

export const inCircle = (c: Circle, p: Point) => (p.x - c.cx) ** 2 + (p.y - c.cy) ** 2 <= c.r ** 2;

export type Region = "centre" | "noRule" | "noLog" | "noAttacker";

/** Which of the labelled regions a point falls in, if any */
export function regionAt(c: Circles, p: Point): Region | null {
  const a = inCircle(c.attackers, p);
  const l = inCircle(c.logs, p);
  const r = inCircle(c.rules, p);
  if (a && l && r) return "centre";
  if (a && l) return "noRule";
  if (a && r) return "noLog";
  if (l && r) return "noAttacker";
  return null;
}

export const REGION_LABELS: Record<Region, string> = {
  centre: "Real coverage",
  noRule: "logged, no rule",
  noLog: "rule, no log",
  noAttacker: "no attacker",
};

/** Area and centroid of each region, sampled on a grid of `step` view units */
export function measure(c: Circles, step = 2): Record<Region, { area: number; centroid: Point | null }> {
  const acc: Record<Region, { n: number; x: number; y: number }> = {
    centre: { n: 0, x: 0, y: 0 },
    noRule: { n: 0, x: 0, y: 0 },
    noLog: { n: 0, x: 0, y: 0 },
    noAttacker: { n: 0, x: 0, y: 0 },
  };
  for (let y = step / 2; y < VIEW.height; y += step)
    for (let x = step / 2; x < VIEW.width; x += step) {
      const region = regionAt(c, { x, y });
      if (!region) continue;
      const a = acc[region];
      a.n++;
      a.x += x;
      a.y += y;
    }
  const out = {} as Record<Region, { area: number; centroid: Point | null }>;
  for (const [k, a] of Object.entries(acc) as [Region, (typeof acc)[Region]][])
    out[k] = { area: a.n * step * step, centroid: a.n ? { x: a.x / a.n, y: a.y / a.n } : null };
  return out;
}

const BASE_CENTRE = measure(BASE).centre.area;

/** Real coverage left, as a whole percentage of the healthy starting overlap */
export function coveragePercent(active: Iterable<FailureId>): number {
  return Math.round((100 * measure(circlesWith(active)).centre.area) / BASE_CENTRE);
}

/** Every text of the drawing with these failures on */
export function threeCirclesScene(active: Iterable<FailureId>): SvgScene {
  const texts: SvgText[] = Object.values(CIRCLE_LABELS).flatMap((l) =>
    l.text.split("\n").map((text, i) => ({ text, x: l.x, y: l.y + 16 * i, anchor: l.anchor, size: 13, weight: 600 as const, role: "circle" })),
  );
  const regions = measure(circlesWith(active));
  for (const r of Object.keys(REGION_LABELS) as Region[]) {
    const c = regions[r].centroid;
    if (!c) continue;
    const centre = r === "centre";
    texts.push({ text: REGION_LABELS[r], x: c.x, y: c.y + 4, anchor: "middle", size: centre ? 12 : 11, weight: centre ? 600 : 400, role: r });
  }
  return { ...VIEW, texts, marks: [] };
}
