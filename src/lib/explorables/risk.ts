/**
 * Risk-based alerting on one host over a day: behaviour rules write scored
 * risk events, and a risk incident rule fires on the running total. Three
 * incident rules: a plain sum, a sum with the RBA community's stacking limit
 * (each rule counts for at most three times its highest single score), and a
 * count of distinct rules.
 */

export interface RiskEvent {
  rule: string;
  score: number;
  /** Hours after midnight */
  hour: number;
}

export type Incident = "sum" | "capped" | "distinct";

export const THRESHOLD: Record<Incident, number> = { sum: 100, capped: 100, distinct: 4 };

export interface Contribution {
  rule: string;
  events: RiskEvent[];
  raw: number;
  counted: number;
}

/** What each rule adds to the total under the incident rule */
export function contributions(events: RiskEvent[], mode: Incident): Contribution[] {
  const byRule = new Map<string, RiskEvent[]>();
  for (const e of events) byRule.set(e.rule, [...(byRule.get(e.rule) ?? []), e]);
  return [...byRule.entries()].map(([rule, list]) => {
    const raw = list.reduce((s, e) => s + e.score, 0);
    const cap = 3 * Math.max(...list.map((e) => e.score));
    const counted = mode === "distinct" ? 1 : mode === "capped" ? Math.min(raw, cap) : raw;
    return { rule, events: list, raw, counted };
  });
}

export const total = (events: RiskEvent[], mode: Incident) => contributions(events, mode).reduce((s, c) => s + c.counted, 0);

/** The hour of the first risk event that takes the total over the threshold, or null */
export function firesAt(events: RiskEvent[], mode: Incident): number | null {
  const sorted = [...events].sort((a, b) => a.hour - b.hour);
  for (let i = 0; i < sorted.length; i++) {
    if (total(sorted.slice(0, i + 1), mode) >= THRESHOLD[mode]) return sorted[i].hour;
  }
  return null;
}

const every = (rule: string, score: number, hours: number[]) => hours.map((hour) => ({ rule, score, hour }));

export const HOSTS: { id: string; label: string; host: string; attack: boolean; events: RiskEvent[] }[] = [
  {
    id: "intrusion",
    label: "Intrusion",
    host: "fin-ws-042",
    attack: true,
    events: [
      { rule: "Office spawns PowerShell", score: 30, hour: 9.2 },
      { rule: "Encoded PowerShell", score: 40, hour: 9.25 },
      { rule: "Certutil download", score: 30, hour: 9.5 },
      { rule: "New service from Temp", score: 45, hour: 11 },
      { rule: "Discovery commands burst", score: 25, hour: 11.2 },
    ],
  },
  {
    id: "noisy",
    label: "Noisy rule",
    host: "build-07",
    attack: false,
    events: every("Compiler spawns shell", 25, [1, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23]),
  },
  {
    id: "credential",
    label: "Credential theft",
    host: "fin-ws-017",
    attack: true,
    events: [
      { rule: "LSASS memory access", score: 80, hour: 14 },
      { rule: "Encoded PowerShell", score: 40, hour: 13.8 },
    ],
  },
];
