/**
 * Icons for the docs: SIEM logos for the tracks, Phosphor duotone icons for
 * everything else. Each has a tint, used for the icon tiles on cards and in the nav.
 */
import type { Component } from "vue";
import {
  PhBinoculars,
  PhBookOpen,
  PhBooks,
  PhClock,
  PhCloud,
  PhCrosshair,
  PhDatabase,
  PhDesktop,
  PhEye,
  PhFlask,
  PhFlowArrow,
  PhFunnel,
  PhGitBranch,
  PhGlobe,
  PhHardDrives,
  PhLaptop,
  PhMicroscope,
  PhMonitorPlay,
  PhPalette,
  PhPlug,
  PhRobot,
  PhRocketLaunch,
  PhShield,
  PhSliders,
  PhSparkle,
  PhStack,
  PhSword,
  PhUsers,
  PhWaves,
  PhWrench,
} from "@phosphor-icons/vue";
import splunk from "@/images/splunk.svg?component";
import elastic from "@/images/elasticsearch.svg?component";
import grafana from "@/images/grafana.svg?component";
import kql from "@/images/kql.svg?component";
import sqlite from "@/images/sqlite.svg?component";
import rsigma from "@/images/rsigma.svg?component";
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
  /** A logo keeps its own colours; Phosphor icons take the tint's text colour, in two tones */
  logo?: boolean;
}

const tile = (hue: string) => `text-${hue}-600 bg-${hue}-500/10 ring-${hue}-500/20 dark:text-${hue}-400`;

export const DOCS_ICONS: Record<string, DocsIcon> = {
  start: { icon: PhRocketLaunch, tint: tile("violet") },
  basics: { icon: PhStack, tint: tile("emerald") },
  deeper: { icon: PhMicroscope, tint: tile("rose") },
  engineering: { icon: PhWrench, tint: tile("teal") },
  platforms: { icon: PhHardDrives, tint: tile("sky") },
  techniques: { icon: PhSword, tint: tile("amber") },
  studio: { icon: PhPalette, tint: tile("violet") },
  browser: { icon: PhBooks, tint: tile("emerald") },
  labs: { icon: PhMonitorPlay, tint: tile("rose") },
  rule: { icon: sigma, tint: tile("sky"), logo: true },
  test: { icon: PhFlask, tint: tile("emerald") },
  splunk: { icon: splunk, tint: tile("lime"), logo: true },
  windows: { icon: PhDesktop, tint: tile("sky") },
  mac: { icon: PhLaptop, tint: tile("zinc") },
  clock: { icon: PhClock, tint: tile("amber") },
  elastic: { icon: elastic, tint: tile("teal"), logo: true },
  agent: { icon: PhRobot, tint: tile("teal") },
  loki: { icon: grafana, tint: tile("orange"), logo: true },
  sqlite: { icon: sqlite, tint: tile("sky"), logo: true },
  rsigma: { icon: rsigma, tint: tile("orange"), logo: true },
  crowdstrike: { icon: crowdstrike, tint: tile("rose"), logo: true },
  secops: { icon: secops, tint: tile("blue"), logo: true },
  defender: { icon: kql, tint: tile("blue"), logo: true },
  okta: { icon: okta, tint: tile("blue"), logo: true },
  microsoft: { icon: microsoft, tint: tile("sky"), logo: true },
  google: { icon: google, tint: tile("sky"), logo: true },
  aws: { icon: aws, tint: tile("zinc"), logo: true },
  github: { icon: github, tint: tile("zinc"), logo: true },
  cloudflare: { icon: cloudflare, tint: tile("orange"), logo: true },
  hunt: { icon: PhBinoculars, tint: tile("blue") },
  database: { icon: PhDatabase, tint: tile("sky") },
  shield: { icon: PhShield, tint: tile("rose") },
  stream: { icon: PhWaves, tint: tile("orange") },
  book: { icon: PhBookOpen, tint: tile("violet") },
  handbook: { icon: PhBookOpen, tint: tile("blue") },
  pipeline: { icon: PhFlowArrow, tint: tile("violet") },
  target: { icon: PhCrosshair, tint: tile("rose") },
  onboard: { icon: PhPlug, tint: tile("teal") },
  cloud: { icon: PhCloud, tint: tile("amber") },
  ci: { icon: PhGitBranch, tint: tile("emerald") },
  edge: { icon: PhGlobe, tint: tile("orange") },
  filter: { icon: PhFunnel, tint: tile("violet") },
  why: { icon: PhEye, tint: tile("fuchsia") },
  ai: { icon: PhSparkle, tint: tile("fuchsia") },
  tune: { icon: PhSliders, tint: tile("amber") },
  community: { icon: PhUsers, tint: tile("sky") },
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
