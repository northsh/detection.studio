/** The hook the site uses to supply brand logos, and the ETL stage glyphs. No glyph may look like a node shape. */
import type { Component, InjectionKey } from "vue";
import { Download, Layers, Shuffle, Upload } from "lucide-vue-next";
import type { EtlStage } from "./types";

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
