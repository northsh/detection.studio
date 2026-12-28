/**
 * The Pyramid of Pain as attacker moves: what a rule at each level matches,
 * the change that evades it, and the drawing's bands with their labels.
 */
import { svgTextWidth, type SvgScene, type SvgText } from "@northsh/diagrams/core";

export const LEVELS: { name: string; short?: string; pain: string; match: string; move: string; cost: string }[] = [
  {
    name: "Hash values",
    pain: "Trivial",
    match: "Hashes|contains: 'SHA256=4F2A…'",
    move: "Rebuilds Mimikatz from source",
    cost: "minutes",
  },
  {
    name: "IP addresses",
    pain: "Easy",
    match: "DestinationIp: '203.0.113.7'",
    move: "Moves the server to a new VPS",
    cost: "minutes",
  },
  {
    name: "Domain names",
    pain: "Simple",
    match: "QueryName|endswith: '.example.net'",
    move: "Registers another domain",
    cost: "hours",
  },
  {
    name: "Network and host artifacts",
    short: "Artifacts",
    pain: "Annoying",
    match: "CommandLine|contains: 'sekurlsa::logonpasswords'",
    move: "Runs it interactively, no arguments",
    cost: "hours",
  },
  {
    name: "Tools",
    pain: "Challenging",
    match: "OriginalFileName: 'mimikatz.exe'",
    move: "Switches to a custom dumper",
    cost: "days to weeks",
  },
  {
    name: "TTPs",
    pain: "Tough",
    match: "TargetImage|endswith: '\\lsass.exe'\nGrantedAccess: '0x1010'",
    move: "Must stop reading LSASS memory",
    cost: "gives up the technique",
  },
];

const WIDTH = 360;
const H = 280;
const APEX = 12;
const HALF = 168;
const BAND = (H - APEX) / LEVELS.length;
/** Half the pyramid's width at height `y` */
const half = (y: number) => (HALF * (y - APEX)) / (H - APEX);

export interface Band {
  label: SvgText;
  path: string;
}
export interface PyramidScene extends SvgScene {
  bands: Band[];
}

export const PYRAMID: PyramidScene = (() => {
  const mid = WIDTH / 2;
  const bands = LEVELS.map((level, k): Band => {
    const bottom = H - BAND * k;
    const top = bottom - BAND;
    const [hb, ht] = [half(bottom), half(top)];
    // The top band narrows to a point, so its label sits lower
    const y = (top + bottom) / 2 + (k === LEVELS.length - 1 ? 9 : 4);
    return {
      label: { text: level.short ?? level.name, x: mid, y, anchor: "middle", size: k >= 4 ? 11 : 12, weight: 600, role: "level" },
      path: `M ${mid - hb} ${bottom} L ${mid + hb} ${bottom} L ${mid + ht} ${top} L ${mid - ht} ${top} Z`,
    };
  });
  return { width: WIDTH, height: 292, texts: bands.map((b) => b.label), marks: [], bands };
})();

/** Labels wider than their band at the top of the letters. Empty when they all fit. */
export const outsideBand = (scene: PyramidScene): string[] => scene.texts.filter((t) => svgTextWidth(t) / 2 > half(t.y - 0.75 * t.size)).map((t) => t.text);
