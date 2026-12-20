/** The hook the site uses to supply brand logos, and the ETL stage glyphs. No glyph may match a kind's icon. */
import type { Component, InjectionKey } from "vue";
import {
  Activity,
  Bookmark,
  Database,
  Download,
  FileText,
  Flag,
  Layers,
  Monitor,
  Search,
  Server,
  Shuffle,
  Split,
  SquareTerminal,
  Tag,
  Upload,
  User,
  Zap,
} from "lucide-vue-next";
import type { EtlStage, NodeKind } from "./types";

export interface DiagramIcon {
  icon: Component;
  /** A logo keeps its own colours; other icons take the text colour */
  logo?: boolean;
}

export type IconResolver = (key: string) => DiagramIcon | undefined;

export const ICONS: InjectionKey<IconResolver> = Symbol("diagram-icons");

export const ETL_GLYPHS: { stage: EtlStage; label: string; icon: Component }[] = [
  { stage: "extract", label: "Extract: reads the source", icon: Download },
  { stage: "transform", label: "Transform: parses and renames fields", icon: Shuffle },
  { stage: "load", label: "Load: writes to storage", icon: Upload },
  { stage: "buffer", label: "Buffer: queues events during an outage", icon: Layers },
];

/** The icon inside each kind's box. Every kind has its own; a step's `icon` is a badge beside it. */
export const KIND_ICONS: Record<NodeKind, Component> = {
  file: FileText,
  store: Database,
  field: Tag,
  service: Server,
  process: SquareTerminal,
  host: Monitor,
  action: Zap,
  event: Activity,
  account: User,
  query: Search,
  decision: Split,
  state: Flag,
  concept: Bookmark,
};
