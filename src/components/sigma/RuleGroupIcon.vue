<script setup lang="ts">
/** The icon of a group: a product's logo, or a drawing of the log, tactic, severity or date */
import { computed, type Component } from "vue";
import {
  PhAppleLogo,
  PhArchive,
  PhArrowsLeftRight,
  PhBird,
  PhBroadcast,
  PhBrowser,
  PhBug,
  PhCalendarBlank,
  PhCloud,
  PhCode,
  PhCompass,
  PhCrosshairSimple,
  PhCube,
  PhDatabase,
  PhDoorOpen,
  PhDownloadSimple,
  PhExport,
  PhFile,
  PhFingerprint,
  PhGearSix,
  PhGlobe,
  PhKey,
  PhLightning,
  PhLinuxLogo,
  PhNetwork,
  PhPlugs,
  PhPushPin,
  PhPuzzlePiece,
  PhScroll,
  PhShieldCheck,
  PhShieldSlash,
  PhSkull,
  PhStack,
  PhSyringe,
  PhTerminalWindow,
  PhToolbox,
  PhTreeStructure,
  PhTrendUp,
  PhWindowsLogo,
} from "@phosphor-icons/vue";
import aws from "@/images/aws.svg?component";
import github from "@/images/github.svg?component";
import google from "@/images/google.svg?component";
import microsoft from "@/images/microsoft.svg?component";
import okta from "@/images/okta.svg?component";
import LevelMark from "@/components/workbench/LevelMark.vue";
import type { RuleIcon } from "@/lib/ruleTree";

const props = defineProps<{ icon: RuleIcon }>();

const LOGOS: Record<string, unknown> = { aws, github, gcp: google, azure: microsoft, m365: microsoft, okta };
const PRODUCTS: Record<string, Component> = {
  windows: PhWindowsLogo,
  linux: PhLinuxLogo,
  macos: PhAppleLogo,
  "": PhStack,
  zeek: PhBroadcast,
  opencanary: PhBird,
  kubernetes: PhCube,
  cisco: PhNetwork,
  juniper: PhNetwork,
  huawei: PhNetwork,
  fortigate: PhShieldCheck,
  rpc_firewall: PhShieldCheck,
  onelogin: PhKey,
  "1password": PhKey,
};
const TACTICS: Record<string, Component> = {
  reconnaissance: PhCompass,
  "resource-development": PhToolbox,
  "initial-access": PhDoorOpen,
  execution: PhLightning,
  persistence: PhPushPin,
  "privilege-escalation": PhTrendUp,
  stealth: PhFingerprint,
  "defense-evasion": PhFingerprint,
  "defense-impairment": PhShieldSlash,
  "credential-access": PhKey,
  discovery: PhCrosshairSimple,
  "lateral-movement": PhArrowsLeftRight,
  collection: PhArchive,
  "command-and-control": PhBroadcast,
  exfiltration: PhExport,
  impact: PhSkull,
};
/** The first pattern that fits a category or service */
const LOGS: [RegExp, Component][] = [
  [/^process_creation/, PhTerminalWindow],
  [/^registry/, PhTreeStructure],
  [/^ps_|powershell/, PhCode],
  [/^(file|create_stream|smb)/, PhFile],
  [/^(image_load|driver_load|codeintegrity)/, PhPuzzlePiece],
  [/^(process_access|create_remote)/, PhSyringe],
  [/^(pipe|network_connection|bgp|ldp|firewall|dce_rpc|rdp)/, PhPlugs],
  [/^dns/, PhGlobe],
  [/^(proxy|webserver|http|nginx|apache|iis)/, PhBrowser],
  [/^(antivirus|windefend|clamav)/, PhBug],
  [/^(security|pim|riskdetection|threat|applocker)/, PhShieldCheck],
  [/^(signinlogs|ntlm|kerberos|sshd|aaa)/, PhKey],
  [/^bits/, PhDownloadSimple],
  [/^(system|wmi|taskscheduler|cron|appx)/, PhGearSix],
  [/^(cloudtrail|activitylogs|gcp|google)/, PhCloud],
  [/^database/, PhDatabase],
];
const logo = computed(() => (props.icon.kind === "product" ? (LOGOS[props.icon.name] as Component | undefined) : undefined));
const drawing = computed((): Component => {
  const { kind, name } = props.icon;
  if (kind === "product") return PRODUCTS[name] ?? PhDatabase;
  if (kind === "tactic") return TACTICS[name] ?? PhStack;
  if (kind === "date") return PhCalendarBlank;
  return LOGS.find(([pattern]) => pattern.test(name))?.[1] ?? PhScroll;
});
</script>

<template>
  <LevelMark v-if="icon.kind === 'level'" :level="icon.name" aria-hidden="true" />
  <component :is="logo" v-else-if="logo" class="size-3.5 shrink-0" aria-hidden="true" />
  <component
    :is="drawing"
    v-else
    weight="duotone"
    class="size-4 shrink-0"
    :class="icon.kind === 'product' ? 'text-(--pane-accent)' : 'text-muted-foreground'"
    aria-hidden="true"
  />
</template>
