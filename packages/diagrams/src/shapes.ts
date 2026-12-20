/**
 * One outline per kind of step, drawn in a 40 by 40 box. The shapes follow flowchart
 * and C4 habits where one exists: a cylinder for a store, a page for a file, a
 * parallelogram for data in flight, a diamond for a decision. No two kinds share a
 * shape (checked in the tests), so a reader can tell a file from a service at a glance.
 */
import type { NodeKind } from "./types";

export interface Shape {
  /** The kind's name in the diagram's key */
  name: string;
  /** SVG path data in a 40 by 40 box */
  d: string;
  /** Whether an icon fits inside the outline */
  holdsIcon: boolean;
}

export const SHAPES: Record<NodeKind, Shape> = {
  file: { name: "File", d: "M8 2.5H26L33.5 10V37.5H8Z M26 2.5V10H33.5", holdsIcon: true },
  service: {
    name: "Service",
    d: "M12 3.5H28A8.5 8.5 0 0 1 36.5 12V28A8.5 8.5 0 0 1 28 36.5H12A8.5 8.5 0 0 1 3.5 28V12A8.5 8.5 0 0 1 12 3.5Z",
    holdsIcon: true,
  },
  process: { name: "Process", d: "M2.5 5.5H37.5V34.5H2.5Z M7.5 5.5V34.5 M32.5 5.5V34.5", holdsIcon: true },
  store: { name: "Store", d: "M5.5 9.5A14.5 5 0 0 1 34.5 9.5V30.5A14.5 5 0 0 1 5.5 30.5Z M5.5 9.5A14.5 5 0 0 0 34.5 9.5", holdsIcon: true },
  action: { name: "Action", d: "M2.5 6.5H28L37.5 20L28 33.5H2.5Z", holdsIcon: true },
  event: { name: "Event", d: "M10 6.5H38L30 33.5H2Z", holdsIcon: true },
  field: { name: "Field", d: "M2.5 11.5H37.5V28.5H2.5Z M13.5 11.5V28.5", holdsIcon: false },
  query: { name: "Query", d: "M2.5 7.5H37.5L30 32.5H10Z", holdsIcon: true },
  decision: { name: "Decision", d: "M20 2L38 20L20 38L2 20Z", holdsIcon: true },
  state: { name: "State", d: "M20 3A17 17 0 1 1 19.99 3Z", holdsIcon: true },
  account: { name: "Account", d: "M20 5.5A6.5 6.5 0 1 1 19.99 5.5Z M6.5 36.5A13.5 12 0 0 1 33.5 36.5Z", holdsIcon: false },
  concept: { name: "Concept", d: "M11 4H29L37.5 20L29 36H11L2.5 20Z", holdsIcon: true },
  host: { name: "Host", d: "M3.5 5.5H36.5V28.5H3.5Z M13 35.5H27 M20 28.5V35.5", holdsIcon: true },
};

export const KINDS = Object.keys(SHAPES) as NodeKind[];
