/** Icon keys guessed from a step's words, and the hook the site uses to supply its icon set. */
import type { Component, InjectionKey } from "vue";
import { Database, Download, Layers, Shuffle } from "lucide-vue-next";
import type { EtlStage, FlowStep } from "./types";

export interface DiagramIcon {
  icon: Component;
  /** Classes for the tile: text colour, a soft background and a ring */
  tint: string;
}

export type IconResolver = (key: string) => DiagramIcon | undefined;

export const ICONS: InjectionKey<IconResolver> = Symbol("diagram-icons");

export const ETL_GLYPHS: { stage: EtlStage; label: string; icon: Component }[] = [
  { stage: "extract", label: "Extract: reads the source", icon: Download },
  { stage: "transform", label: "Transform: parses and renames fields", icon: Shuffle },
  { stage: "load", label: "Load: writes to storage", icon: Database },
  { stage: "buffer", label: "Buffer: queues events during an outage", icon: Layers },
];

/** A step's icon guessed from what its label names. Whole words only, so "pager" is not "page". */
const GUESSES: [RegExp, string][] = [
  [/\bsplunk/i, "splunk"],
  [/\b(elastic|kibana|logstash)/i, "elastic"],
  [/\b(loki|grafana|promtail|alloy)\b/i, "loki"],
  [/\b(sentinel|defender|kusto|kql|log analytics)\b/i, "defender"],
  [/\bsqlite\b/i, "sqlite"],
  [/\bsigma\b|\brules?\b|\.yml\b/i, "rule"],
  [/\b(cloudflare|edge|waf)\b/i, "edge"],
  [/\b(s3|r2|bucket|index|table|data stream|storage|archive)\b/i, "database"],
  [/\b(cloudtrail|aws|azure|gcp|cloud|okta|entra|tenant)\b/i, "cloud"],
  [/\b(agent|forwarder|beats?|collector|syslog|relay|uf|hf)\b/i, "agent"],
  [/\b(windows|host|event log|sysmon|machine|server|vm|appliance|firewall|domain controller)\b/i, "windows"],
  [/\b(ci|github|actions|pull request|terraform)\b/i, "ci"],
  [/\bpipelines?\b/i, "pipeline"],
  [/\bfilters?\b/i, "filter"],
  [/\b(alerts?|pages?|tickets?|analysts?|triage)\b/i, "target"],
  [/\b(tests?|lab)\b/i, "test"],
  [/\b(attackers?|actors?|phish\w*|lures?|spray\w*)\b/i, "shield"],
];

export function guessIcon(step: Pick<FlowStep, "label" | "sub">): string | undefined {
  return GUESSES.find(([re]) => re.test(`${step.label} ${step.sub ?? ""}`))?.[1];
}

export function stepIcon(step: Pick<FlowStep, "label" | "sub" | "icon">): string {
  return step.icon ?? guessIcon(step) ?? "pipeline";
}

/** The icon for a band, guessed from its name */
export function groupIcon(name: string): string {
  return guessIcon({ label: name }) ?? "database";
}
