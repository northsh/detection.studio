/**
 * Process chains from a web shell in IIS and the Sysmon event 1 records each
 * produces, for the docs' process tree explorer. Each record is one parent
 * and child pair, which is all a single-event rule can read.
 */

export interface Proc {
  image: string;
  commandLine: string;
}

export interface Hop {
  parent: Proc;
  child: Proc;
}

const W3WP: Proc = { image: "w3wp.exe", commandLine: "w3wp.exe -ap DefaultAppPool" };
const WHOAMI: Proc = { image: "whoami.exe", commandLine: "whoami /all" };

export const CHAINS: { id: string; label: string; procs: Proc[] }[] = [
  { id: "direct", label: "direct", procs: [W3WP, WHOAMI] },
  { id: "cmd", label: "cmd", procs: [W3WP, { image: "cmd.exe", commandLine: "cmd.exe /c whoami /all" }, WHOAMI] },
  { id: "pwsh", label: "PowerShell", procs: [W3WP, { image: "powershell.exe", commandLine: "powershell.exe -c whoami /all" }, WHOAMI] },
  {
    id: "bat",
    label: "batch",
    procs: [W3WP, { image: "cmd.exe", commandLine: "cmd.exe /c C:\\inetpub\\temp\\r.bat" }, WHOAMI],
  },
];

/** Consecutive pairs, one Sysmon event 1 each */
export const hops = (procs: Proc[]): Hop[] => procs.slice(1).map((child, i) => ({ parent: procs[i], child }));

const SHELLS = ["cmd.exe", "powershell.exe"];
const TOOLS = ["whoami", "net ", "nltest", "systeminfo"];

export const RULES = [
  {
    id: "pair",
    label: "w3wp starts whoami",
    test: (h: Hop) => h.parent.image === "w3wp.exe" && h.child.image === "whoami.exe",
  },
  {
    id: "first",
    label: "w3wp starts a shell running a tool",
    test: (h: Hop) =>
      h.parent.image === "w3wp.exe" &&
      (h.child.image === "whoami.exe" || (SHELLS.includes(h.child.image) && TOOLS.some((t) => h.child.commandLine.includes(t)))),
  },
  {
    id: "shell",
    label: "w3wp starts any shell",
    test: (h: Hop) => h.parent.image === "w3wp.exe" && (SHELLS.includes(h.child.image) || h.child.image === "whoami.exe"),
  },
] as const;

export type RuleId = (typeof RULES)[number]["id"];

/** Whether a rule fires on any event of the chain */
export const firesOn = (rule: (typeof RULES)[number], procs: Proc[]) => hops(procs).some(rule.test);
