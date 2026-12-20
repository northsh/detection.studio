/** The input a page writes, and the scene the layout returns for the renderer to draw. */

export type EtlStage = "extract" | "transform" | "load" | "buffer";

/**
 * What a step is. Each kind has its own shape (shapes.ts), so two different kinds of
 * object, such as a Sigma rule file and the Filebeat service, are never drawn alike.
 */
type DataKind = "file" | "store" | "field";
type SoftwareKind = "service" | "process" | "host";
type ActivityKind = "action" | "event" | "account";
type LogicKind = "query" | "decision" | "state" | "concept";
export type NodeKind = DataKind | SoftwareKind | ActivityKind | LogicKind;

export interface FlowStep {
  label: string;
  /** What the step is; decides its shape. Required on every drawn step. */
  kind?: NodeKind;
  /** A second, muted line */
  sub?: string;
  /** Kept for old pages: labels are never monospace now */
  code?: boolean;
  /** An icon key from the site's icon set, such as a vendor logo, drawn inside the shape */
  icon?: string;
  /** Text on the arrow leading into this step */
  via?: string;
  /** Highlight the step, usually where the reader's rule runs */
  accent?: boolean;
  /** ETL stages this step performs */
  etl?: EtlStage[];
  /** The system this step runs on; consecutive steps with the same group share a band */
  group?: string;
  /** Separate destinations (or sources) drawn side by side in place of this step */
  branches?: Omit<FlowStep, "branches" | "group" | "via">[];
}

/**
 * A horizontal position that depends on the drawing's width C: `p * C + o` px.
 * Every horizontal constraint in a scene is linear in C, so a scene that is
 * correct at both ends of its width range is correct at every width between.
 */
export interface X {
  p: number;
  o: number;
}

export interface TextLine {
  text: string;
  /** Left edge */
  x: X;
  /** Top of the line box */
  y: number;
  /** Measured width, fixed whatever C is */
  w: number;
}

export type TextRole = "label" | "sub" | "via" | "band";

export interface TextBlock {
  role: TextRole;
  /** The step or band the text belongs to */
  owner: string;
  /** The text as written, before line breaking */
  source: string;
  /** Left and right edges of the space the lines may fill */
  left: X;
  right: X;
  align: "left" | "center";
  lines: TextLine[];
  lineHeight: number;
}

export interface Tile {
  /** "s3" for the fourth step, "s3.1" for that step's second branch */
  id: string;
  step: FlowStep;
  /** Centre */
  cx: X;
  top: number;
  accent: boolean;
  kind?: NodeKind;
  icon?: string;
  /** ETL glyphs, a row of 14px squares under the text */
  etl: { stages: EtlStage[]; x: X; y: number } | null;
}

/** A straight horizontal or vertical stroke */
export interface Segment {
  x1: X;
  y1: number;
  x2: X;
  y2: number;
}

export interface Head {
  /** The arrow's tip */
  x: X;
  y: number;
  dir: "right" | "down";
  /** The tile the arrow points at */
  to: string;
}

export interface Band {
  name: string;
  left: X;
  right: X;
  top: number;
  bottom: number;
  /** Tiles inside the band */
  members: string[];
  /** Owners of every tile, text and glyph drawn inside the band */
  parts: string[];
}

export interface Scene {
  layout: "row" | "rail";
  /** Widths of the drawing this scene is valid for, [min, max) */
  range: [number, number];
  height: number;
  tiles: Tile[];
  texts: TextBlock[];
  segments: Segment[];
  heads: Head[];
  bands: Band[];
  /** Pairs of tiles an arrow must join, in reading order */
  links: { from: string; to: string }[];
}

export const at = (x: X, width: number) => x.p * width + x.o;
export const px = (o: number): X => ({ p: 0, o });
export const plus = (x: X, o: number): X => ({ p: x.p, o: x.o + o });
