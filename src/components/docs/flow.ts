/** Types and helpers shared by <Flow> and its nodes. */
import type { Component } from "vue";
import { Database, Download, Layers, Shuffle } from "lucide-vue-next";

export type EtlStage = "extract" | "transform" | "load" | "buffer";

export interface FlowStep {
  label: string;
  /** A second, muted line */
  sub?: string;
  /** Kept for old pages: labels are never monospace now */
  code?: boolean;
  /** An icon from src/docs/icons.ts; guessed from the label when left out */
  icon?: string;
  /** Text on the arrow leading into this step */
  via?: string;
  /** Highlight the step, usually where the reader's rule runs */
  accent?: boolean;
  /** ETL stages this step performs */
  etl?: EtlStage[];
  /** The system this step runs on; consecutive steps with the same group share a band */
  group?: string;
  /** Separate destinations this step fans out to, drawn side by side in place of this one */
  branches?: Omit<FlowStep, "branches" | "group" | "via">[];
}

export const ETL_GLYPHS: { stage: EtlStage; label: string; icon: Component }[] = [
  { stage: "extract", label: "Extract: reads the source", icon: Download },
  { stage: "transform", label: "Transform: parses and renames fields", icon: Shuffle },
  { stage: "load", label: "Load: writes to storage", icon: Database },
  { stage: "buffer", label: "Buffer: queues events during an outage", icon: Layers },
];

/** A step's icon guessed from what its label names */
const GUESSES: [RegExp, string][] = [
  [/splunk/i, "splunk"],
  [/elastic|kibana|logstash/i, "elastic"],
  [/loki|grafana|promtail|alloy/i, "loki"],
  [/sentinel|defender|kusto|kql|log analytics/i, "defender"],
  [/sqlite/i, "sqlite"],
  [/sigma|rules?\b|\.yml/i, "rule"],
  [/cloudflare|edge|waf/i, "edge"],
  [/s3|r2\b|bucket|index|table|data stream|storage|archive/i, "database"],
  [/cloudtrail|aws|azure|gcp|cloud|okta|entra|tenant/i, "cloud"],
  [/agent|forwarder|beat|collector|syslog|relay|\buf\b|\bhf\b/i, "agent"],
  [/windows|host|event log|sysmon|machine|server|vm\b|appliance|firewall|domain controller/i, "windows"],
  [/ci\b|github|actions|pull request|terraform/i, "ci"],
  [/pipeline/i, "pipeline"],
  [/filter/i, "filter"],
  [/alert|page|ticket|analyst|triage/i, "target"],
  [/test|match|lab/i, "test"],
  [/attacker|actor|phish|lure|spray/i, "shield"],
];

export function guessIcon(step: Pick<FlowStep, "label" | "sub">): string | undefined {
  return GUESSES.find(([re]) => re.test(`${step.label} ${step.sub ?? ""}`))?.[1];
}

/** The icon for a group's band, guessed from its name */
export function groupIcon(name: string): string {
  return guessIcon({ label: name }) ?? "database";
}

/**
 * A label split where a line may break inside a word: after `_ . / -` and at a
 * camelCase hump. FlowNode puts a <wbr> between the parts, so `full_access_as_app`
 * wraps at its underscores instead of mid-letter or out of its column.
 */
export function breakParts(text: string): string[] {
  return text.split(/(?<=\w[_./-])(?=[^\s_./-])|(?<=[a-z])(?=[A-Z])/);
}

/** Characters in the longest run of a text that can't wrap */
export function longestRun(text = ""): number {
  return Math.max(
    0,
    ...text
      .split(/\s+/)
      .flatMap(breakParts)
      .map((p) => p.length),
  );
}

/* Rough glyph widths, in pixels, of the step label (13px semibold), sub line (12px) and arrow label (11px) */
const LABEL_PX = 7.4;
const SUB_PX = 6.6;
const VIA_PX = 6;

/** Narrowest column a step's tile and text fit in without a word overflowing */
export function stepMinWidth(step: Pick<FlowStep, "label" | "sub">): number {
  return Math.max(76, longestRun(step.label) * LABEL_PX, longestRun(step.sub) * SUB_PX);
}

/** Narrowest arrow that keeps its label's words whole */
export function linkMinWidth(via?: string): number {
  return Math.max(44, longestRun(via) * VIA_PX + 14);
}

/**
 * Width in pixels the left-to-right layout needs. Columns share the width equally
 * (a fan-out column takes 1.3 shares), so the widest step sets every column.
 */
export function horizontalMinWidth(steps: FlowStep[]): number {
  const branchSteps = steps.filter((s) => s.branches?.length);
  const plain = steps.length - branchSteps.length;
  const column = Math.max(
    0,
    ...steps.filter((s) => !s.branches?.length).map(stepMinWidth),
    // A fan-out row is a tile, a gap and the text beside it
    ...branchSteps.flatMap((s) => s.branches!.map((b) => (52 + stepMinWidth(b) * 0.8) / 1.3)),
  );
  const links = steps.slice(1).reduce((sum, s) => sum + Math.min(112, Math.max(linkMinWidth(s.via), column * 0.55)), 0);
  const bands = new Set(steps.map((s) => s.group).filter(Boolean)).size;
  return Math.ceil(column * (plain + 1.3 * branchSteps.length) + links + bands * 24);
}

/**
 * Container-query classes that show the left-to-right layout only where it fits and
 * the rail everywhere else, so a long flow never scrolls sideways on a desktop. Spelt
 * out in full for Tailwind. Docs articles give a figure about 726px, so a flow that
 * needs more than 720 reads down the rail at every width.
 */
export const FIT_BUCKETS: [number, { rail: string; row: string }][] = [
  [440, { rail: "@min-[440px]:hidden", row: "@min-[440px]:flex" }],
  [480, { rail: "@min-[480px]:hidden", row: "@min-[480px]:flex" }],
  [520, { rail: "@min-[520px]:hidden", row: "@min-[520px]:flex" }],
  [560, { rail: "@min-[560px]:hidden", row: "@min-[560px]:flex" }],
  [600, { rail: "@min-[600px]:hidden", row: "@min-[600px]:flex" }],
  [640, { rail: "@min-[640px]:hidden", row: "@min-[640px]:flex" }],
  [680, { rail: "@min-[680px]:hidden", row: "@min-[680px]:flex" }],
  [720, { rail: "@min-[720px]:hidden", row: "@min-[720px]:flex" }],
];

/** The classes for a flow needing `width` pixels; empty when it never fits */
export function fitClasses(width: number): { rail: string; row: string } {
  return FIT_BUCKETS.find(([min]) => min >= width)?.[1] ?? { rail: "", row: "" };
}

/** Width a phone's rail gives a fan-out, after the figure's and the rail's padding */
const PHONE_FANOUT_PX = 300;

/**
 * Whether a fan-out on the rail splits side by side. Up to three destinations do,
 * when their words fit the narrower columns. Longer lists stack as a tree.
 */
export function splitsSideBySide(branches: Pick<FlowStep, "label" | "sub">[]): boolean {
  const n = branches.length;
  if (n < 2 || n > 3) return false;
  const column = (PHONE_FANOUT_PX - 8 * (n - 1)) / n - 12;
  return branches.every((b) => longestRun(b.label) * LABEL_PX <= column && longestRun(b.sub) * SUB_PX <= column);
}
