/**
 * Three correlation rules on the same failed-logon base rule, each grouping
 * the failures differently, against three attack shapes and a background of
 * ordinary failures. Each shape is caught by one grouping and missed by the
 * other two, which is why the spraying page runs more than one.
 */

export interface Attempt {
  ip: string;
  user: string;
  /** Failed logons in the window */
  n: number;
  attacker: boolean;
}

export type GroupBy = "ip" | "user" | "none";

export const RULES: Record<GroupBy, { type: "value_count" | "event_count"; threshold: number; counts: string }> = {
  ip: { type: "value_count", threshold: 10, counts: "distinct accounts per source" },
  user: { type: "event_count", threshold: 10, counts: "failures per account" },
  none: { type: "value_count", threshold: 20, counts: "distinct accounts across the domain" },
};

/** Failures that happen every day: users behind the VPN gateway, and one mistyped password */
export const BACKGROUND: Attempt[] = [
  ...["jsmith", "mlee", "akhan", "rpatel", "tnguyen", "cwu"].map((user) => ({ ip: "192.0.2.10", user, n: 1, attacker: false })),
  { ip: "192.0.2.44", user: "carol", n: 4, attacker: false },
];

const pad = (i: number) => String(i).padStart(2, "0");

export const SHAPES: { id: string; label: string; attempts: Attempt[] }[] = [
  {
    id: "spray",
    label: "One source",
    attempts: Array.from({ length: 16 }, (_, i) => ({ ip: "203.0.113.7", user: `user${pad(i + 1)}`, n: 1, attacker: true })),
  },
  {
    id: "brute",
    label: "One account",
    attempts: [{ ip: "203.0.113.7", user: "alice", n: 14, attacker: true }],
  },
  {
    id: "distributed",
    label: "Rotating sources",
    attempts: Array.from({ length: 24 }, (_, i) => ({ ip: `198.51.100.${i + 1}`, user: `user${pad(i + 1)}`, n: 1, attacker: true })),
  },
];

export interface Group {
  key: string;
  count: number;
  attacker: boolean;
  fires: boolean;
}

/** The rule's groups, largest first */
export function groups(attempts: Attempt[], by: GroupBy): Group[] {
  const keyOf = (a: Attempt) => (by === "ip" ? a.ip : by === "user" ? a.user : "every source");
  const map = new Map<string, { users: Set<string>; n: number; attacker: boolean }>();
  for (const a of attempts) {
    const g = map.get(keyOf(a)) ?? { users: new Set(), n: 0, attacker: false };
    g.users.add(a.user);
    g.n += a.n;
    g.attacker ||= a.attacker;
    map.set(keyOf(a), g);
  }
  const { type, threshold } = RULES[by];
  return [...map.entries()]
    .map(([key, g]) => {
      const count = type === "value_count" ? g.users.size : g.n;
      return { key, count, attacker: g.attacker, fires: count >= threshold };
    })
    .sort((a, b) => b.count - a.count || a.key.localeCompare(b.key));
}

/** Whether the rule raises an alert on a group that holds the attack */
export const catches = (attempts: Attempt[], by: GroupBy) => groups(attempts, by).some((g) => g.fires && g.attacker);
