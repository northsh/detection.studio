/**
 * The Prologue's opening picture: everything that happens in an organisation,
 * the part it logs, the parts its rules read, and an attack path whose steps
 * land in each of them. The zone of each step is declared, and a unit test
 * checks it against the geometry, so the drawing never contradicts the text.
 */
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

export const VIEW = { width: 640, height: 300 };
/** Everything that happens: processes, logins, requests */
export const WORLD = { x: 8, y: 8, width: 624, height: 284, rx: 18 };
/** What the organisation logs */
export const LOGS: Ellipse = { cx: 370, cy: 160, rx: 230, ry: 112 };
/** What its rules read */
export const RULES: Circle[] = [
  { cx: 262, cy: 132, r: 50 },
  { cx: 440, cy: 118, r: 50 },
  { cx: 470, cy: 214, r: 38 },
];
/** An exclusion written for the organisation's own tools, inside a rule */
export const EXCLUSION: Circle = { cx: 462, cy: 102, r: 20 };

export type Zone = "unlogged" | "uncovered" | "excluded" | "caught";

export interface Step {
  label: string;
  x: number;
  y: number;
  zone: Zone;
}

/** An attack path: every step has to succeed for the attack to succeed */
export const PATH: Step[] = [
  { label: "Initial access", x: 70, y: 214, zone: "unlogged" },
  { label: "Execution", x: 182, y: 220, zone: "uncovered" },
  { label: "Credential access", x: 272, y: 124, zone: "caught" },
  { label: "Lateral movement", x: 462, y: 104, zone: "excluded" },
  { label: "Exfiltration", x: 566, y: 196, zone: "uncovered" },
];

export const ZONE_LABELS: Record<Zone, string> = {
  unlogged: "not logged",
  uncovered: "logged, no rule reads it",
  excluded: "read, then excluded",
  caught: "a rule fires",
};

const inCircle = (c: Circle, x: number, y: number) => (x - c.cx) ** 2 + (y - c.cy) ** 2 <= c.r ** 2;
const inEllipse = (e: Ellipse, x: number, y: number) => ((x - e.cx) / e.rx) ** 2 + ((y - e.cy) / e.ry) ** 2 <= 1;

/** Where a point falls, from the geometry alone */
export function zoneAt(x: number, y: number): Zone {
  if (!inEllipse(LOGS, x, y)) return "unlogged";
  if (inCircle(EXCLUSION, x, y)) return "excluded";
  if (RULES.some((c) => inCircle(c, x, y))) return "caught";
  return "uncovered";
}

/** The story, one idea at a time. `focus` names what the drawing brings forward. */
export type Focus = "world" | "logs" | "rules" | "path" | "hide" | "caught";
export const STORY: { focus: Focus; title: string; text: string }[] = [
  {
    focus: "world",
    title: "Activity in the organisation",
    text: "Every process start, sign-in and HTTP request on every host and cloud account. Most of it is never written to a log.",
  },
  {
    focus: "logs",
    title: "Events in your SIEM",
    text: "Licence cost and storage limit what reaches Splunk, Elasticsearch or Sentinel, so each team ingests a subset. A rule reads only these events.",
  },
  {
    focus: "rules",
    title: "Events a rule matches",
    text: "Each rule matches a narrow slice of one log source, and a filter inside it drops the events from your own admin tools.",
  },
  {
    focus: "path",
    title: "Attack steps (ATT&CK)",
    text: "An intrusion runs as a chain of ATT&CK techniques, and the attacker needs every step to succeed. One rule that fires on any step is enough to start a response.",
  },
  {
    focus: "hide",
    title: "Steps no rule catches",
    text: "A step goes unseen when its events are never ingested, when no rule matches them, or when a filter drops them. A filter is the cheapest place to hide, because the SIEM reads the event and then discards it.",
  },
  {
    focus: "caught",
    title: "Choosing steps to detect",
    text: "Pick the techniques an intrusion of this kind cannot skip, such as credential access before lateral movement. Check that their events reach the SIEM, then write a rule that still matches when the attacker renames the tool.",
  },
];
