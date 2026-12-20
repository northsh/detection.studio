/**
 * Icons for the docs: SIEM logos for the tracks, Lucide icons for everything
 * else. Each has a tint, used for the icon tiles on cards and in the nav.
 */
import type { Component } from "vue";
import {
  BookOpen,
  Clock,
  FlaskConical,
  Rocket,
  ScanSearch,
  MonitorCog,
  Bot,
  Database,
  Shield,
  Waves,
  Workflow,
  Crosshair,
  Cable,
  Cloud,
  GitBranch,
  Globe,
  ListFilter,
  Eye,
  Sparkles,
  SlidersHorizontal,
  Users,
  Layers,
  Microscope,
  Wrench,
  Server,
  Swords,
  Library,
  SquareCode,
} from "lucide-vue-next";
import splunk from "@/images/splunk.svg?component";
import elastic from "@/images/elasticsearch.svg?component";
import grafana from "@/images/grafana.svg?component";
import kql from "@/images/kql.svg?component";
import sqlite from "@/images/sqlite.svg?component";
import sigma from "@/images/sigma.svg?component";
import crowdstrike from "@/images/crowdstrike.svg?component";
import secops from "@/images/secops.svg?component";
import okta from "@/images/okta.svg?component";
import microsoft from "@/images/microsoft.svg?component";
import google from "@/images/google.svg?component";
import aws from "@/images/aws.svg?component";
import github from "@/images/github.svg?component";
import cloudflare from "@/images/cloudflare-icon.svg?component";

export interface DocsIcon {
  icon: Component;
  /** Tailwind classes for the tile: text colour and a soft background */
  tint: string;
  /** A logo keeps its own colours; Lucide icons take the tint's text colour */
  logo?: boolean;
}

const tile = (hue: string) => `text-${hue}-600 bg-${hue}-500/10 ring-${hue}-500/20 dark:text-${hue}-400`;

export const DOCS_ICONS: Record<string, DocsIcon> = {
  start: { icon: Rocket, tint: tile("violet") },
  basics: { icon: Layers, tint: tile("rose") },
  deeper: { icon: Microscope, tint: tile("indigo") },
  engineering: { icon: Wrench, tint: tile("teal") },
  platforms: { icon: Server, tint: tile("sky") },
  techniques: { icon: Swords, tint: tile("amber") },
  studio: { icon: SquareCode, tint: tile("violet") },
  browser: { icon: Library, tint: tile("emerald") },
  rule: { icon: sigma, tint: tile("sky"), logo: true },
  test: { icon: FlaskConical, tint: tile("emerald") },
  splunk: { icon: splunk, tint: tile("lime"), logo: true },
  windows: { icon: MonitorCog, tint: tile("sky") },
  clock: { icon: Clock, tint: tile("amber") },
  elastic: { icon: elastic, tint: tile("teal"), logo: true },
  agent: { icon: Bot, tint: tile("teal") },
  loki: { icon: grafana, tint: tile("orange"), logo: true },
  sqlite: { icon: sqlite, tint: tile("sky"), logo: true },
  crowdstrike: { icon: crowdstrike, tint: tile("rose"), logo: true },
  secops: { icon: secops, tint: tile("blue"), logo: true },
  defender: { icon: kql, tint: tile("blue"), logo: true },
  okta: { icon: okta, tint: tile("blue"), logo: true },
  microsoft: { icon: microsoft, tint: tile("sky"), logo: true },
  google: { icon: google, tint: tile("sky"), logo: true },
  aws: { icon: aws, tint: tile("zinc"), logo: true },
  github: { icon: github, tint: tile("zinc"), logo: true },
  cloudflare: { icon: cloudflare, tint: tile("orange"), logo: true },
  hunt: { icon: ScanSearch, tint: tile("blue") },
  database: { icon: Database, tint: tile("sky") },
  shield: { icon: Shield, tint: tile("rose") },
  stream: { icon: Waves, tint: tile("orange") },
  book: { icon: BookOpen, tint: tile("violet") },
  pipeline: { icon: Workflow, tint: tile("violet") },
  target: { icon: Crosshair, tint: tile("rose") },
  onboard: { icon: Cable, tint: tile("teal") },
  cloud: { icon: Cloud, tint: tile("amber") },
  ci: { icon: GitBranch, tint: tile("emerald") },
  edge: { icon: Globe, tint: tile("orange") },
  filter: { icon: ListFilter, tint: tile("violet") },
  why: { icon: Eye, tint: tile("fuchsia") },
  ai: { icon: Sparkles, tint: tile("fuchsia") },
  tune: { icon: SlidersHorizontal, tint: tile("amber") },
  community: { icon: Users, tint: tile("sky") },
};

/** Class names Tailwind must keep, since tile() builds them at runtime. */
export const DOCS_ICON_SAFELIST = `
text-violet-600 bg-violet-500/10 ring-violet-500/20 dark:text-violet-400
text-sky-600 bg-sky-500/10 ring-sky-500/20 dark:text-sky-400
text-emerald-600 bg-emerald-500/10 ring-emerald-500/20 dark:text-emerald-400
text-lime-600 bg-lime-500/10 ring-lime-500/20 dark:text-lime-400
text-amber-600 bg-amber-500/10 ring-amber-500/20 dark:text-amber-400
text-teal-600 bg-teal-500/10 ring-teal-500/20 dark:text-teal-400
text-orange-600 bg-orange-500/10 ring-orange-500/20 dark:text-orange-400
text-blue-600 bg-blue-500/10 ring-blue-500/20 dark:text-blue-400
text-rose-600 bg-rose-500/10 ring-rose-500/20 dark:text-rose-400
text-fuchsia-600 bg-fuchsia-500/10 ring-fuchsia-500/20 dark:text-fuchsia-400
text-zinc-600 bg-zinc-500/10 ring-zinc-500/20 dark:text-zinc-400
`;

export function docsIcon(name?: string): DocsIcon | undefined {
  return name ? DOCS_ICONS[name] : undefined;
}
