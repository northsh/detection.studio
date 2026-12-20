/**
 * What each kind of step looks like. Every step is the same shaded rounded box; the
 * kind decides the box's hue (its tone) and the icon inside it. No two kinds share an
 * icon (checked in the tests), so a Sigma rule (a file) never looks like Filebeat (a
 * service), and the key under each figure names the kinds it uses.
 *
 * Kinds fall into four tones, each one hue: data at rest, running software, activity,
 * and the logic that reads it. Colour groups related kinds; the icon tells every kind
 * apart, so the figure reads without colour.
 */
import type { NodeKind } from "./types";

export type Tone = "data" | "software" | "activity" | "logic";

/** Each tone's hue in OKLCH degrees */
export const TONES: Record<Tone, { hue: number }> = {
  data: { hue: 235 },
  software: { hue: 160 },
  activity: { hue: 60 },
  logic: { hue: 300 },
};

export interface Shape {
  /** The kind's name in the diagram's key */
  name: string;
  tone: Tone;
}

export const SHAPES: Record<NodeKind, Shape> = {
  file: { name: "File", tone: "data" },
  store: { name: "Store", tone: "data" },
  field: { name: "Field", tone: "data" },
  service: { name: "Service", tone: "software" },
  process: { name: "Process", tone: "software" },
  host: { name: "Host", tone: "software" },
  action: { name: "Action", tone: "activity" },
  event: { name: "Event", tone: "activity" },
  account: { name: "Account", tone: "activity" },
  query: { name: "Query", tone: "logic" },
  decision: { name: "Decision", tone: "logic" },
  state: { name: "State", tone: "logic" },
  concept: { name: "Concept", tone: "logic" },
};

export const KINDS = Object.keys(SHAPES) as NodeKind[];
