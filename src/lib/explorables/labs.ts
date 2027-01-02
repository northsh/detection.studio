/**
 * The figures behind the Labs diagrams in the docs. Those worked out from public/labs come from
 * `virtual:labs-figures` (src/docs/labsFigures.ts). The ones below were measured in the lab itself and
 * change only when a measurement is repeated.
 */

/** Tests that at least one of the chosen logs matches: `sets` as in LogOrder */
export const covered = (sets: [mask: number, tests: number][], on: number) => sets.reduce((sum, [mask, tests]) => (mask & on ? sum + tests : sum), 0);

export interface LogStep {
  log: string;
  on: boolean;
  /** Tests matched with the logs above it switched on, and what this one adds */
  before: number;
  adds: number;
}

/** Each log in turn, with what it adds to the switched on ones above it */
export function logSteps(logs: string[], sets: [number, number][], on: number): LogStep[] {
  let mask = 0;
  return logs.map((log, i) => {
    const before = covered(sets, mask);
    const isOn = !!(on & (1 << i));
    if (isOn) mask |= 1 << i;
    return { log, on: isOn, before, adds: covered(sets, mask | (1 << i)) - before };
  });
}

/** What each log is called on the docs pages, and what switches it on */
export const LOG_NAMES: Record<string, { name: string; setting: string }> = {
  process_creation: { name: "Process starts", setting: "With the full command line" },
  ps_script: { name: "PowerShell scripts", setting: "Script block logging, event 4104" },
  registry_set: { name: "Registry values", setting: "Sysmon event 13" },
  file_event: { name: "New files", setting: "Sysmon, or Endpoint Security" },
  security: { name: "Security log", setting: "Audit policy" },
  network_connection: { name: "Network connections", setting: "Sysmon event 3" },
  auditd: { name: "File and call watches", setting: "auditd rules" },
  linux: { name: "System log", setting: "syslog or journald" },
  other: { name: "Other logs", setting: "Each adds a few tests" },
};

export interface SysmonSetup {
  id: string;
  name: string;
  /** Events an hour between the tests */
  volume: number;
  /** Tests with a match in any Windows log, Sysmon's included */
  tests: number;
  /** Events an hour by Sysmon's event number */
  events: Record<number, number>;
}

/** 102 recordings on Windows Server 2022, 6.9 quiet hours, December 2026. Replayed through each configuration */
export const SYSMON: SysmonSetup[] = [
  {
    id: "full",
    name: "Nearly all of Sysmon",
    volume: 103_675,
    tests: 1237,
    events: { 1: 471, 2: 1300, 3: 95, 9: 97, 10: 703, 11: 4125, 12: 69_576, 13: 25_215, 17: 250, 18: 219, 22: 99, 26: 1256, 29: 268 },
  },
  {
    id: "labs",
    name: "Labs",
    volume: 9261,
    tests: 1237,
    events: { 1: 471, 2: 64, 3: 95, 9: 97, 10: 8, 11: 2009, 12: 356, 13: 4533, 17: 250, 18: 219, 22: 43, 26: 847, 29: 268 },
  },
  {
    id: "modular-plus",
    name: "sysmon-modular with additions",
    volume: 2720,
    tests: 1200,
    events: { 1: 174, 2: 22, 3: 18, 11: 1568, 12: 6, 13: 537, 17: 128, 22: 13, 26: 137, 29: 117 },
  },
  {
    id: "modular",
    name: "sysmon-modular",
    volume: 2636,
    tests: 1058,
    events: { 1: 103, 2: 22, 3: 18, 11: 1568, 12: 6, 13: 524, 17: 128, 22: 13, 26: 137, 29: 117 },
  },
  {
    id: "swift-plus",
    name: "SwiftOnSecurity with additions",
    volume: 1058,
    tests: 1177,
    events: { 1: 161, 2: 21, 3: 3, 10: 8, 11: 329, 12: 4, 13: 249, 22: 13, 29: 268 },
  },
  { id: "swift", name: "SwiftOnSecurity", volume: 768, tests: 1141, events: { 1: 161, 2: 21, 3: 3, 11: 329, 12: 4, 13: 236, 22: 13 } },
];

export const SYSMON_EVENTS: Record<number, string> = {
  1: "Process start",
  2: "File time changed",
  3: "Network connection",
  9: "Raw disk read",
  10: "Process opened",
  11: "File created",
  12: "Registry key made or deleted",
  13: "Registry value set",
  17: "Pipe created",
  18: "Pipe connected",
  22: "DNS query",
  26: "File deleted",
  29: "Program file created",
};

export type Sensor = "audit" | "tetragon" | "falco" | "hubble";
export const SENSORS: { id: Sensor; name: string }[] = [
  { id: "audit", name: "Audit log" },
  { id: "tetragon", name: "Tetragon" },
  { id: "falco", name: "Falco" },
  { id: "hubble", name: "Hubble" },
];

export interface SensorTest {
  id: string;
  name: string;
  /** The attack itself is in the log */
  full: Sensor[];
  /** Only something around it is, and what */
  part?: Partial<Record<Sensor, string>>;
}

/** One recording on a cluster of one node, 25 December 2026 */
export const SENSOR_TESTS: SensorTest[] = [
  { id: "T1552.007-1", name: "List all secrets", full: ["audit"] },
  { id: "T1552.007-2", name: "List a namespace's secrets", full: ["audit"] },
  { id: "T1053.007-1", name: "List cron jobs", full: ["audit"] },
  { id: "T1053.007-2", name: "Create a cron job", full: ["audit"] },
  { id: "T1609-1", name: "Run a command in a pod", full: ["audit", "tetragon"] },
  { id: "T1136.001-10", name: "Add a user inside a pod", full: ["tetragon", "falco"], part: { audit: "The pod" } },
  { id: "T1053.002-3", name: "Schedule a job with at in a pod", full: ["tetragon", "falco"], part: { audit: "The pod", hubble: "The download" } },
];

export const seenBy = (tests: SensorTest[], on: Sensor[]) => tests.filter((t) => t.full.some((s) => on.includes(s))).length;

export type Engine = "esql" | "eql" | "lucene";
export const ENGINES: { id: Engine; name: string; passed: number; causes: { text: string; cases: number; silent: boolean }[] }[] = [
  {
    id: "esql",
    name: "ES|QL",
    passed: 6130,
    causes: [
      { text: "Keyword search has no translation", cases: 84, silent: false },
      { text: "Text field compared with a number or true/false", cases: 58, silent: false },
      { text: "\\b or \\r in a regular expression", cases: 36, silent: false },
      { text: "Query too complex", cases: 14, silent: false },
      { text: "“not X” where the field is missing", cases: 5, silent: true },
      { text: "Address field searched as text", cases: 2, silent: false },
      { text: "Query too large to send", cases: 1, silent: false },
    ],
  },
  {
    id: "eql",
    name: "EQL",
    passed: 6161,
    causes: [
      { text: "Keyword search has no translation", cases: 84, silent: false },
      { text: "\\b or \\r in a regular expression", cases: 36, silent: false },
      { text: "Backslashes or quotes", cases: 34, silent: false },
      { text: "Query too complex", cases: 12, silent: false },
      { text: "Address field searched as text", cases: 2, silent: false },
      { text: "Query too large to send", cases: 1, silent: false },
    ],
  },
  {
    id: "lucene",
    name: "Lucene",
    passed: 5893,
    causes: [
      { text: "Upper and lower case", cases: 394, silent: true },
      { text: "\\b or \\r in a regular expression", cases: 36, silent: false },
      { text: "Query too complex", cases: 6, silent: true },
      { text: "Query too large to send", cases: 1, silent: false },
    ],
  },
];
/** Checks on recorded events in the run of 24 December 2026, on Elasticsearch 9.6.0 */
export const ENGINE_CASES = 6330;

/** The parts of a run that exist at each step of it */
export interface RunStep {
  title: string;
  text: string;
  /** The run's `status`, as Kubernetes returns it */
  status: string[];
  alive: ("run" | "operator" | "job" | "machine" | "logs")[];
  /** What the step is about */
  focus: RunStep["alive"][number];
}

export const RUN_STEPS: RunStep[] = [
  {
    title: "Ask for a run",
    text: "You save a LabCollectionRun in the cluster. It is a short file that names a test, a system and a logging setup.",
    status: ["phase: Pending"],
    alive: ["run", "operator"],
    focus: "run",
  },
  {
    title: "Check it",
    text: "The operator reads the file. It refuses a system it does not know or a time limit over three hours, before any machine starts.",
    status: ["phase: Pending", "message: waiting for the VM to start"],
    alive: ["run", "operator"],
    focus: "operator",
  },
  {
    title: "Start a machine",
    text: "The operator starts one new virtual machine with that logging setup, and one Kubernetes Job to drive it.",
    status: ["phase: Running", "startedAt: 10:00", "deadline: 11:00"],
    alive: ["run", "operator", "job", "machine"],
    focus: "machine",
  },
  {
    title: "Run the test",
    text: "The Job signs in over SSH and runs the attack. The system writes its logs as it would on any other machine.",
    status: ["phase: Running", "startedAt: 10:00", "deadline: 11:00"],
    alive: ["run", "operator", "job", "machine"],
    focus: "job",
  },
  {
    title: "Keep the logs",
    text: "The Job copies every event to storage in the cluster. The machine gets no password for that storage.",
    status: ["phase: Running", "startedAt: 10:00", "deadline: 11:00"],
    alive: ["run", "operator", "job", "machine", "logs"],
    focus: "logs",
  },
  {
    title: "Throw the machine away",
    text: "The operator deletes the machine and only then reports the result. It does the same when the deadline passes.",
    status: ["phase: Succeeded", "finishedAt: 10:24"],
    alive: ["run", "operator", "logs"],
    focus: "operator",
  },
];
