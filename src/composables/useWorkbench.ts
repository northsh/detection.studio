/**
 * Which panes the Studio shows, which one is in use and which one fills the
 * window. Remembered on this computer, like a desktop app's window layout.
 */
import { nextTick, reactive } from "vue";

/** The panes of a Labs recording */
export type LabsPane = "film" | "command" | "detections" | "moments" | "runs" | "logs" | "details";
export type PaneId = "files" | "editor" | "problems" | "output" | "lab" | "data" | "inspector" | "rules" | "rule" | LabsPane;
type Toggled = "files" | "problems" | "data" | "inspector";
export type OutputMode = "query" | "compare" | "all";

const defaults = { files: true, problems: false, data: true, inspector: true };

export const workbench = reactive({
  open: { ...defaults } as Record<Toggled, boolean>,
  active: null as PaneId | null,
  maximised: null as PaneId | null,
  output: "query" as OutputMode,
  /** Long lines of a file run on under each other */
  wrap: false,
});

const KEY = "workbench";

/** Reads the saved layout. After mounting: the page is prerendered with the defaults */
export function restoreWorkbench() {
  try {
    const saved = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    for (const pane of Object.keys(defaults) as Toggled[]) if (typeof saved[pane] === "boolean") workbench.open[pane] = saved[pane];
    workbench.wrap = saved.wrap === true;
  } catch {
    // No storage, or not ours: the defaults stay
  }
}
function save() {
  try {
    localStorage.setItem(KEY, JSON.stringify({ ...workbench.open, wrap: workbench.wrap }));
  } catch {
    // Private windows may refuse
  }
}

export function toggleWrap() {
  workbench.wrap = !workbench.wrap;
  save();
}

let moving: ViewTransition | undefined;
/**
 * Changes the layout with every pane gliding from its old place to its new
 * one. Browsers without view transitions, and readers who ask for less motion,
 * get the new layout at once.
 */
export function moveLayout(change: () => void) {
  if (typeof document === "undefined") return change();
  if (!document.startViewTransition || document.hidden || matchMedia("(prefers-reduced-motion: reduce)").matches) return change();
  const root = document.documentElement;
  root.dataset.layoutMoving = "";
  const mine = document.startViewTransition(async () => {
    change();
    // The splitter sizes its panels a few ticks after they appear
    await nextTick();
    await new Promise((resolve) => setTimeout(resolve));
    await nextTick();
  });
  moving = mine;
  const done = () => {
    if (moving === mine) delete root.dataset.layoutMoving;
  };
  mine.ready.catch(() => {});
  mine.finished.then(done, done);
}

export function setPane(pane: Toggled, open: boolean) {
  if (workbench.open[pane] === open && !workbench.maximised) {
    if (open) workbench.active = pane;
    return;
  }
  moveLayout(() => {
    workbench.open[pane] = open;
    // A pane that opens behind a maximised one would not be seen
    workbench.maximised = null;
    if (open) workbench.active = pane;
    else if (workbench.active === pane) workbench.active = null;
    // In here, as the change itself waits for the transition to start
    save();
  });
}
export const togglePane = (pane: Toggled) => setPane(pane, !workbench.open[pane]);

export function maximise(pane: PaneId | null) {
  moveLayout(() => {
    workbench.maximised = workbench.maximised === pane ? null : pane;
    if (pane) workbench.active = pane;
  });
}

export function setOutput(mode: OutputMode) {
  if (workbench.output === mode) {
    workbench.active = "output";
    return;
  }
  moveLayout(() => {
    workbench.output = mode;
    workbench.active = "output";
    if (workbench.maximised && workbench.maximised !== "output") workbench.maximised = null;
  });
}

/** Splitter positions are saved by reka-ui under these keys */
const SIZES = ["studio-phone", "studio-phone-wide", "studio-rows-4", "studio-columns", "editor-desktop", "editor-mobile"];
export const layoutVersion = reactive({ n: 0 });
export function resetLayout() {
  moveLayout(() => {
    try {
      for (const key of Object.keys(localStorage)) if (SIZES.some((s) => key.endsWith(s))) localStorage.removeItem(key);
    } catch {
      // Nothing saved, nothing to forget
    }
    Object.assign(workbench.open, defaults);
    workbench.maximised = null;
    layoutVersion.n++;
    save();
  });
}
