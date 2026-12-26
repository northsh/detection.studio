/**
 * What a compressed share link says, before compression: a line of JSON with
 * the settings and file names, then the files' text, each after a NUL. Ids are
 * left out, since a shared workspace gets new ones. The positions and the order
 * of TYPES are part of every link that was ever shared: add to them, never
 * change them.
 */
import type { FileItem, FileType } from "@/types/types";

/** The parts of a workspace that a link carries (ShareStore.ts) */
export interface SharedWorkspace {
  name: string;
  plan?: string;
  sigmaState?: Record<string, any>;
  fileState?: Record<string, any>;
}

const TYPES: readonly FileType[] = ["sigma", "correlation", "filter", "pipeline", "test", "vm"];

interface Header {
  /** Workspace name */
  n: string;
  /** Files: name, position in TYPES (0 is left out), 1 when it is turned off */
  f: [string, number?, number?][];
  /** SIEM */
  s?: string;
  /** Built-in pipelines */
  p?: string[];
  /** Output format of each SIEM */
  o?: Record<string, string>;
  /** Backend options of each SIEM */
  b?: Record<string, unknown>;
  /** Positions of the files in tabs, the file on screen and the active rule */
  t?: number[];
  c?: number;
  a?: number;
}

/** The start of a typical link, which ends the dictionary because it comes up in every one */
export const PAYLOAD_SAMPLE = '{"n":"Default","f":[["new_sigma_rule"]],"s":"splunk","t":[0],"c":0,"a":0}\0title: ';

/** The payload of a workspace, or null when a file holds a NUL, which the format cannot carry */
export function toPayload({ name, sigmaState = {}, fileState = {} }: SharedWorkspace): string | null {
  const files: FileItem[] = fileState.files ?? [];
  if (files.some((f) => f.content.includes("\0"))) return null;
  const at = (id: unknown) => files.findIndex((f) => f.id === id);
  const position = (id: unknown) => (at(id) >= 0 ? at(id) : undefined);
  const filled = <T extends object>(value: T | undefined) => (value && Object.keys(value).length ? value : undefined);
  const header: Header = {
    n: name,
    f: files.map((f) => {
      const type = Math.max(0, TYPES.indexOf(f.type));
      return f.off ? [f.name, type, 1] : type ? [f.name, type] : [f.name];
    }),
    s: sigmaState.selected_siem,
    p: filled(sigmaState.selected_pipelines),
    o: filled(sigmaState.output_formats),
    b: filled(sigmaState.backend_options),
    t: filled((fileState.openFiles ?? []).map(at).filter((i: number) => i >= 0)),
    c: position(fileState.currentlyOpenFileId),
    a: position(sigmaState.active_sigma_rule_file_id),
  };
  return [JSON.stringify(header), ...files.map((f) => f.content)].join("\0");
}

/** The workspace a payload describes. Throws when it is not one. Its values are checked where every link's are (ShareStore.ts). */
export function fromPayload(payload: string, newId: () => string = () => crypto.randomUUID()): SharedWorkspace {
  const [head, ...contents] = payload.split("\0");
  const header = JSON.parse(head) as Header;
  if (typeof header?.n !== "string" || !Array.isArray(header.f) || header.f.length !== contents.length) throw new Error("Not a workspace share");
  const files = header.f.map(([name, type = 0, off], i) => ({ id: newId(), name, type: TYPES[type], content: contents[i], ...(off === 1 && { off: true }) }));
  const id = (i: number | undefined) => (i === undefined ? undefined : files[i]?.id);
  return {
    name: header.n,
    sigmaState: {
      ...(typeof header.s === "string" && { selected_siem: header.s }),
      ...(Array.isArray(header.p) && { selected_pipelines: header.p }),
      ...(header.o && { output_formats: header.o }),
      ...(header.b && { backend_options: header.b }),
      active_sigma_rule_file_id: id(header.a) ?? "",
    },
    fileState: {
      files,
      openFiles: (Array.isArray(header.t) ? header.t : []).map(id).filter(Boolean),
      currentlyOpenFileId: id(header.c) ?? null,
    },
  };
}
