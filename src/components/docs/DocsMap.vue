<script setup lang="ts">
/**
 * One section of the handbook as cards, for the home page: <DocsMap section="Platforms" />.
 * The pages come from the nav, so the cards and the sidebar list the same ones.
 * Each section has its own layout:
 * - a page in FEATURED gets a wide card with a small picture;
 * - other guides get half or third width cards;
 * - platforms and log sources become logo tiles;
 * - techniques become link columns with their ATT&CK IDs.
 */
import { ArrowRight } from "lucide-vue-next";
import { computed, reactive } from "vue";
import { NAV_SECTIONS, type DocPage } from "@/docs/nav";
import { LEVELS } from "@/lib/explorables/pyramid";
import IconTile from "./IconTile.vue";
import SiemMark from "./SiemMark.vue";

const props = defineProps<{ section: string }>();

type Art = "rule" | "pyramid" | "circles" | "hops";
/** Pages that get a wide card, and the picture drawn in it */
const FEATURED: Record<string, Art> = {
  "first-detection": "rule",
  behaviour: "pyramid",
  coverage: "circles",
  platforms: "hops",
};

/** A line for a small card, where the page's own description is too long */
const BLURBS: Record<string, string> = {
  methodology: "The testing discipline from software engineering, applied to detections.",
  studio: "Workspaces, conversion targets, sample data and exports.",
  "deeper/windash": "A slash or a Unicode dash in place of the hyphen.",
  "deeper/encoded": "Match encoded text at each of its three offsets.",
  "command-line-matching": "Argument order, quoting, spacing and truncation.",
  "executable-identity": "Name, path, signature or hash, and which an attacker writes.",
  "process-relationships": "Parent and child fields, and where they stop being true.",
  "field-availability": "Missing, unmapped, empty and misread fields per SIEM.",
  filtering: "Exclusions in filter files, with an owner and an expiry date.",
  testing: "Events that must match, must not, and near misses.",
  thresholds: "Event counts, distinct values, volume and ratios.",
  baselining: "Stack-count a rule across the fleet, then approve what belongs.",
  correlation: "Chain quiet rules into one alert per entity.",
  enrichment: "Join asset, identity and indicator data to a match.",
  time: "Look-back windows, late events and false timestamps.",
  resilience: "Rules that check a preventive control still holds.",
  health: "Canary rules, traced markers and a weekly rerun.",
  scoring: "Severity, measured precision and asset criticality.",
  labs: "Real attacks, the events they log and the rules that match.",
  "labs/kubernetes": "One run through the cluster, step by step.",
  "labs/results": "Matched, detected, and why a rule stayed quiet.",
  "labs/tests": "Three ways to do it, and a harmless look-alike.",
};

const RULE_LINES = ["selection:", "  eventName: ConsoleLogin", "  userIdentity.type: Root", "condition: selection"];
const TARGETS = ["splunk", "esql", "kusto", "loki", "sqlite"];
/** The pyramid of pain from the top, as on the page */
const PYRAMID = LEVELS.map((l) => l.short ?? l.name).reverse();
const HOPS = ["Log source", "Parser", "Index", "Scheduled rule"];
/** Techniques listed per group before "Show all" */
const SHOWN = 5;

const found = computed(() => NAV_SECTIONS.find((s) => s.title === props.section));
const groups = computed(() => (found.value?.groups ?? []).map((g) => ({ ...g, items: g.items.filter((p) => p.path !== "") })));
const isTechniques = computed(() => props.section === "Techniques");
const isPlatforms = computed(() => props.section === "Platforms");

const all = computed(() => groups.value.flatMap((g) => (g.parent ? [g.parent, ...g.items] : g.items)));
const featured = computed(() => all.value.filter((p) => FEATURED[p.path]));
/** Groups with a header in the sidebar keep it here */
const titled = computed(() => (isTechniques.value ? [] : groups.value.filter((g) => !g.flat)));
const loose = computed(() => groups.value.filter((g) => g.flat).flatMap((g) => g.items.filter((p) => !FEATURED[p.path])));
const thirds = computed(() => loose.value.length % 3 === 0);

const open = reactive<Record<string, boolean>>({});
const blurb = (page: DocPage) => BLURBS[page.path] ?? page.frontmatter.description;
const attackUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
</script>

<template>
  <div v-if="found" class="not-prose mt-4 mb-10 flex flex-col gap-3" data-test-id="docs-map">
    <!-- A wide card with a picture -->
    <RouterLink v-for="page in featured" :key="page.path" :to="page.url" class="docs-card map-card group grid sm:grid-cols-[minmax(0,1fr)_16rem]">
      <span class="flex flex-col gap-2 p-5">
        <span class="flex items-center gap-2.5">
          <IconTile :name="page.frontmatter.icon" />
          <span class="text-base font-semibold text-foreground">{{ page.frontmatter.title }}</span>
        </span>
        <span class="text-sm leading-relaxed text-muted-foreground">{{ page.frontmatter.description }}</span>
        <span class="mt-auto flex items-center gap-1.5 pt-1 text-sm font-medium text-primary">
          Read
          <span v-if="page.frontmatter.minutes" class="font-normal text-muted-foreground tabular-nums">{{ page.frontmatter.minutes }} min</span>
          <ArrowRight class="size-4 transition-transform group-hover:translate-x-0.5" />
        </span>
      </span>
      <span class="hidden flex-col items-center justify-center gap-3 border-l bg-muted/40 p-4 sm:flex" aria-hidden="true">
        <template v-if="FEATURED[page.path] === 'rule'">
          <span class="map-code w-full p-2.5"
            ><span v-for="line in RULE_LINES" :key="line" class="block truncate whitespace-pre">{{ line }}</span></span
          >
          <span class="flex gap-2.5"><SiemMark v-for="id in TARGETS" :key="id" :spec="id" /></span>
        </template>
        <span v-else-if="FEATURED[page.path] === 'pyramid'" class="flex w-full flex-col items-center gap-1 text-[11px] text-muted-foreground">
          <span
            v-for="(level, i) in PYRAMID"
            :key="level"
            class="truncate rounded border bg-background px-1 py-px text-center"
            :class="{ 'border-primary/50 font-medium text-foreground': i === 0 }"
            :style="{ width: `${40 + i * 12}%` }"
            >{{ level }}</span
          >
        </span>
        <svg v-else-if="FEATURED[page.path] === 'circles'" viewBox="20 10 160 150" class="h-32 w-auto text-foreground/60">
          <defs>
            <clipPath id="map-a"><circle cx="100" cy="62" r="48" /></clipPath>
            <clipPath id="map-b"><circle cx="71" cy="109" r="48" /></clipPath>
          </defs>
          <g clip-path="url(#map-a)"><circle cx="129" cy="109" r="48" class="fill-primary/50" clip-path="url(#map-b)" /></g>
          <circle
            v-for="[x, y] in [
              [100, 62],
              [71, 109],
              [129, 109],
            ]"
            :key="x"
            :cx="x"
            :cy="y"
            r="48"
            fill="none"
            stroke="currentColor"
            stroke-width="1.5"
          />
        </svg>
        <span v-else class="flex w-full flex-col gap-1.5 text-xs text-muted-foreground">
          <span v-for="hop in HOPS" :key="hop" class="rounded-md border bg-background px-2 py-1 text-center">{{ hop }}</span>
        </span>
      </span>
    </RouterLink>

    <!-- Platforms as logo tiles -->
    <div v-if="isPlatforms" class="grid grid-cols-2 gap-3 sm:grid-cols-3">
      <RouterLink v-for="page in loose" :key="page.path" :to="page.url" class="docs-card map-card map-tile" :title="page.frontmatter.description">
        <IconTile :name="page.frontmatter.icon" />
        <span class="min-w-0 text-sm font-medium text-foreground">{{ page.frontmatter.title }}</span>
      </RouterLink>
    </div>

    <!-- Half or third width cards -->
    <div
      v-else-if="loose.length && !isTechniques"
      class="grid gap-3"
      :class="[thirds ? 'sm:grid-cols-3' : 'sm:grid-cols-2', { 'order-last': titled.length > 1 }]"
    >
      <RouterLink v-for="page in loose" :key="page.path" :to="page.url" class="docs-card map-card flex flex-col gap-1.5 p-4">
        <span class="flex items-center gap-2.5">
          <IconTile :name="page.frontmatter.icon" size="sm" />
          <span class="text-sm font-semibold text-foreground">{{ page.frontmatter.title }}</span>
        </span>
        <span class="text-[13px] leading-snug text-muted-foreground">{{ blurb(page) }}</span>
      </RouterLink>
    </div>

    <!-- Groups with a name: link lists -->
    <div v-if="titled.length" class="grid gap-3" :class="{ 'sm:grid-cols-3': titled.length > 1 }">
      <div v-for="group in titled.filter((g) => g.items.length)" :key="group.title" class="rounded-xl border bg-card p-4">
        <div class="mb-2.5 text-sm font-semibold text-foreground">
          <RouterLink v-if="group.parent" :to="group.parent.url" class="docs-card hover:text-primary">{{ group.title }}</RouterLink>
          <template v-else>{{ group.title }}</template>
        </div>
        <div class="grid gap-x-4 gap-y-2" :class="{ 'grid-cols-2 sm:grid-cols-3': group.logos, 'sm:grid-cols-2': titled.length === 1 }">
          <RouterLink
            v-for="page in group.items"
            :key="page.path"
            :to="page.url"
            class="docs-card flex items-center gap-2 text-[13px] leading-snug text-muted-foreground hover:text-primary"
            :title="page.frontmatter.description"
          >
            <IconTile v-if="group.logos" :name="page.frontmatter.icon" size="sm" />
            {{ page.frontmatter.title }}
          </RouterLink>
        </div>
      </div>
    </div>

    <!-- Technique groups as link columns -->
    <div v-if="isTechniques" class="gap-3 sm:columns-2">
      <div v-for="group in groups" :key="group.title" class="mb-3 break-inside-avoid rounded-xl border bg-card p-4">
        <div class="mb-2.5 text-sm font-semibold text-foreground">
          <RouterLink v-if="group.parent" :to="group.parent.url" class="docs-card hover:text-primary">{{ group.title }}</RouterLink>
          <template v-else>{{ group.title }}</template>
        </div>
        <div class="space-y-1.5">
          <div
            v-for="(page, i) in group.items"
            v-show="open[group.title] || i < SHOWN || group.items.length === SHOWN + 1"
            :key="page.path"
            class="flex items-baseline gap-2 text-[13px] leading-snug"
          >
            <RouterLink :to="page.url" class="docs-card min-w-0 text-muted-foreground hover:text-primary" :title="page.frontmatter.description">
              {{ page.frontmatter.title }}
            </RouterLink>
            <a
              v-if="page.frontmatter.attack?.length"
              :href="attackUrl(page.frontmatter.attack[0])"
              target="_blank"
              rel="noopener"
              class="docs-card ml-auto shrink-0 text-xs text-muted-foreground tabular-nums hover:text-foreground"
              :title="`ATT&CK ${page.frontmatter.attack[0]}`"
              >{{ page.frontmatter.attack[0] }}</a
            >
          </div>
        </div>
        <button
          v-if="!open[group.title] && group.items.length > SHOWN + 1"
          type="button"
          class="mt-2.5 text-[13px] font-medium text-primary hover:underline pointer-coarse:py-1"
          @click="open[group.title] = true"
        >
          Show all {{ group.items.length }}
        </button>
      </div>
    </div>
  </div>
</template>

<style scoped>
.map-card {
  overflow: hidden;
  border: 1px solid var(--border);
  border-radius: var(--radius-xl);
  background: var(--card);
  transition:
    border-color 150ms,
    box-shadow 150ms;
}
.map-card:hover {
  border-color: color-mix(in oklab, var(--primary) 40%, transparent);
  box-shadow: 0 4px 12px -4px color-mix(in oklab, var(--primary) 12%, transparent);
}
.map-tile {
  display: flex;
  align-items: center;
  gap: 0.625rem;
  padding: 0.625rem 0.75rem;
}
.map-code {
  border: 1px solid var(--border);
  border-radius: 0.375rem;
  background: var(--background);
  color: var(--muted-foreground);
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11px;
  line-height: 1.6;
}
</style>
