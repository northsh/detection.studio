<script setup lang="ts">
/**
 * Every docs page by nav section and group, built from the nav so it lists the
 * same pages as the sidebar. Laid out like a product docs home page:
 * - a featured page gets a wide card with a small picture (FEATURED below);
 * - groups of two to four guides get half or third width cards;
 * - technique groups (every page tagged with ATT&CK IDs) become link columns;
 * - SIEM guides become logo tiles.
 */
import { ArrowRight } from "lucide-vue-next";
import { computed } from "vue";
import { NAV_PAGES, type DocPage } from "@/docs/nav";
import { docsMapSections, type MapGroup } from "@/lib/docsMap";
import IconTile from "./IconTile.vue";
import SiemMark from "./SiemMark.vue";

/** Pages that get a wide card, and the picture drawn in it */
const FEATURED: Record<string, "quote" | "rule" | "circles" | "sources"> = {
  prologue: "quote",
  introduction: "rule",
  principles: "circles",
  sources: "sources",
};
const RULE_LINES = ["detection:", "  selection:", "    ParentImage|endswith: '\\w3wp.exe'", "    Image|endswith: '\\whoami.exe'", "  condition: selection"];
const TARGETS = ["splunk", "esql", "kusto", "loki", "sqlite"];
const SOURCE_LOGOS = ["okta", "microsoft", "google", "aws", "github"];

/** One line under each section heading, telling the reader when to open it */
const NOTES: Record<string, string> = {
  "Start here":
    "Convert your first rule, then learn the two files that make Sigma work in a real estate: pipelines for field names and filters for your own noise.",
  "First principles": "The ideas every detection rests on. Read them in order once, and come back when a rule goes quiet and you can't say why.",
  "Log sources":
    "A rule only matches what reaches your SIEM. Each page covers collecting one source, the fields rules read, and the settings attackers turn off first.",
  "Digging deeper":
    "One technique per page, each with a broken rule to fix, the filter that keeps it quiet and test events that prove it fires. Start with the one you're worried about this week.",
  Advanced: "Nation-state and infrastructure tradecraft that chains several techniques into one intrusion. Open these once the single techniques pass.",
  "SIEM guides": "Field names, query quirks and deployment for the platform you run. Read yours straight after the Introduction.",
};

type Group = MapGroup<DocPage>;
type Block =
  | { kind: "heading"; title: string }
  | { kind: "feature"; page: DocPage; art: "quote" | "rule" | "circles" | "sources" }
  | { kind: "cards"; pages: DocPage[]; cols: 2 | 3 }
  | { kind: "columns"; groups: Group[] }
  | { kind: "tiles"; groups: Group[] };

const slugify = (text: string) =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
/** A section of technique pages: most of its pages carry ATT&CK IDs */
const isTechniqueSection = (groups: Group[]) => {
  const pages = groups.flatMap((g) => g.items);
  return pages.filter((p) => p.frontmatter.attack?.length).length * 2 > pages.length;
};
/** SIEM guide tiles; a title used twice ("Hunting and tuning") gets its group's name in front */
const tiles = (groups: Group[]) => {
  const titles = groups.flatMap((g) => g.items.map((p) => p.frontmatter.title));
  return groups.flatMap((g) =>
    g.items.map((page) => {
      const t = page.frontmatter.title;
      const label = titles.filter((x) => x === t).length > 1 ? `${g.title} ${t.charAt(0).toLowerCase()}${t.slice(1)}` : t;
      return { page, label };
    }),
  );
};
const attackUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;

/** Turn each nav section into blocks of differently sized cards */
const sections = computed(() =>
  docsMapSections(NAV_PAGES).map((section) => {
    const blocks: Block[] = [];
    if (section.title === "SIEM guides") blocks.push({ kind: "tiles", groups: section.groups });
    else if (isTechniqueSection(section.groups)) blocks.push({ kind: "columns", groups: section.groups });
    else
      for (const group of section.groups) {
        if (group.title !== section.title) blocks.push({ kind: "heading", title: group.title });
        const rest = group.items.filter((page) => {
          const art = FEATURED[page.path];
          if (art) blocks.push({ kind: "feature", page, art });
          return !art;
        });
        if (rest.length) blocks.push({ kind: "cards", pages: rest, cols: rest.length % 3 === 0 ? 3 : 2 });
      }
    return { ...section, blocks };
  }),
);
</script>

<template>
  <div class="not-prose my-8 space-y-14" data-test-id="docs-map">
    <p class="rounded-xl border bg-muted/40 px-4 py-3 text-sm leading-relaxed text-muted-foreground">
      New to Sigma? Start with the
      <RouterLink to="/docs/introduction" class="font-medium text-foreground underline underline-offset-2">Introduction</RouterLink>. The
      <RouterLink to="/docs/prologue" class="font-medium text-foreground underline underline-offset-2">Prologue</RouterLink> sets out the opinions these docs
      are built on. Already shipping rules? Read the
      <RouterLink to="/docs/principles" class="font-medium text-foreground underline underline-offset-2">first principles</RouterLink>, or find the technique
      you're chasing under <a href="#digging-deeper" class="font-medium text-foreground underline underline-offset-2">Digging deeper</a>.
    </p>
    <section v-for="section in sections" :key="section.title">
      <h2
        :id="slugify(section.title)"
        class="scroll-mt-20 text-xl font-semibold tracking-tight text-foreground"
        :class="NOTES[section.title] ? 'mb-1.5' : 'mb-5'"
      >
        {{ section.title }}
      </h2>
      <p v-if="NOTES[section.title]" class="mb-5 max-w-2xl text-sm leading-relaxed text-muted-foreground">{{ NOTES[section.title] }}</p>

      <div class="space-y-4">
        <template v-for="(block, i) in section.blocks" :key="i">
          <h3 v-if="block.kind === 'heading'" class="pt-3 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            {{ block.title }}
          </h3>

          <!-- A wide card with a picture -->
          <RouterLink
            v-else-if="block.kind === 'feature'"
            :to="block.page.url"
            class="map-card group grid overflow-hidden rounded-xl border bg-card sm:grid-cols-[minmax(0,1fr)_15rem]"
          >
            <div class="flex flex-col gap-2 p-5">
              <IconTile :name="block.page.frontmatter.icon" />
              <span class="mt-1 text-base font-semibold text-foreground">{{ block.page.frontmatter.title }}</span>
              <span class="text-sm leading-relaxed text-muted-foreground">{{ block.page.frontmatter.description }}</span>
              <span class="mt-auto flex items-center gap-1 pt-2 text-sm font-medium text-primary">
                Read<span v-if="block.page.frontmatter.minutes" class="font-normal text-muted-foreground"> · {{ block.page.frontmatter.minutes }} min</span>
                <ArrowRight class="size-4 transition-transform group-hover:translate-x-0.5" />
              </span>
            </div>
            <div class="relative hidden items-center justify-center border-l bg-muted/40 p-4 sm:flex" aria-hidden="true">
              <p v-if="block.art === 'quote'" class="border-l-2 border-primary/60 pl-3 text-sm italic leading-relaxed text-foreground/80">
                Ask which attacks they can prove they'd catch, and the room goes quiet.
              </p>
              <div v-else-if="block.art === 'rule'" class="w-full space-y-3">
                <pre
                  class="overflow-hidden rounded-lg border bg-background p-2.5 font-mono text-[10px] leading-relaxed text-muted-foreground"
                ><span v-for="line in RULE_LINES" :key="line" class="block truncate">{{ line }}</span></pre>
                <div class="flex justify-center gap-2"><SiemMark v-for="id in TARGETS" :key="id" :spec="id" /></div>
              </div>
              <svg v-else-if="block.art === 'circles'" viewBox="0 0 200 170" class="h-36 w-auto text-foreground/60">
                <defs>
                  <pattern id="map-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
                    <line x1="0" y1="0" x2="0" y2="6" class="stroke-rose-500" stroke-width="2" />
                  </pattern>
                  <clipPath id="map-a"><circle cx="100" cy="62" r="48" /></clipPath>
                  <clipPath id="map-b"><circle cx="71" cy="109" r="48" /></clipPath>
                </defs>
                <g clip-path="url(#map-a)"><circle cx="129" cy="109" r="48" fill="url(#map-hatch)" clip-path="url(#map-b)" /></g>
                <circle cx="100" cy="62" r="48" fill="none" stroke="currentColor" stroke-width="1.5" />
                <circle cx="71" cy="109" r="48" fill="none" stroke="currentColor" stroke-width="1.5" />
                <circle cx="129" cy="109" r="48" fill="none" stroke="currentColor" stroke-width="1.5" />
              </svg>
              <div v-else class="flex w-full flex-col gap-3">
                <div class="flex flex-col gap-1.5 font-mono text-[10px] text-muted-foreground">
                  <span
                    v-for="hop in ['Endpoint agent', 'Forwarder', 'Parser', 'SIEM index']"
                    :key="hop"
                    class="rounded-md border bg-background px-2 py-1 text-center"
                    >{{ hop }}</span
                  >
                </div>
                <div class="flex justify-center gap-1.5"><IconTile v-for="id in SOURCE_LOGOS" :key="id" :name="id" size="sm" /></div>
              </div>
            </div>
          </RouterLink>

          <!-- Half or third width cards -->
          <div v-else-if="block.kind === 'cards'">
            <div class="grid gap-3" :class="block.cols === 3 ? 'sm:grid-cols-3' : 'sm:grid-cols-2'">
              <RouterLink v-for="page in block.pages" :key="page.path" :to="page.url" class="map-card group flex flex-col gap-2 rounded-xl border bg-card p-4">
                <span class="flex items-center gap-2.5">
                  <IconTile :name="page.frontmatter.icon" :size="block.cols === 3 ? 'sm' : 'md'" />
                  <span class="text-sm font-semibold text-foreground">{{ page.frontmatter.title }}</span>
                </span>
                <span class="text-[13px] leading-snug text-muted-foreground" :class="block.cols === 3 ? 'line-clamp-3' : 'line-clamp-2'">{{
                  page.frontmatter.description
                }}</span>
                <span v-if="page.frontmatter.minutes" class="mt-auto text-xs text-muted-foreground">{{ page.frontmatter.minutes }} min</span>
              </RouterLink>
            </div>
          </div>

          <!-- Technique groups as link columns -->
          <div v-else-if="block.kind === 'columns'" class="columns-1 gap-3 sm:columns-2">
            <div v-for="group in block.groups" :key="group.title" class="mb-3 break-inside-avoid rounded-xl border bg-card p-4">
              <h3 class="mb-2 text-sm font-semibold text-foreground">{{ group.title }}</h3>
              <ul class="space-y-1">
                <li v-for="page in group.items" :key="page.path" class="flex items-baseline gap-2 text-[13px]">
                  <RouterLink
                    :to="page.url"
                    class="min-w-0 truncate text-muted-foreground hover:text-primary hover:underline underline-offset-2"
                    :title="page.frontmatter.description"
                  >
                    {{ page.frontmatter.title }}
                  </RouterLink>
                  <a
                    v-for="id in (page.frontmatter.attack ?? []).slice(0, 1)"
                    :key="id"
                    :href="attackUrl(id)"
                    target="_blank"
                    rel="noopener"
                    class="ml-auto shrink-0 font-mono text-[11px] text-muted-foreground/70 tabular-nums hover:text-foreground"
                    :title="`ATT&CK ${id}`"
                    >{{ id }}</a
                  >
                </li>
              </ul>
            </div>
          </div>

          <!-- SIEM guides as logo tiles -->
          <div v-else class="grid grid-cols-2 gap-3 sm:grid-cols-3">
            <RouterLink
              v-for="{ page, label } in tiles(block.groups)"
              :key="page.path"
              :to="page.url"
              class="map-card group flex items-center gap-2.5 rounded-xl border bg-card px-3 py-2.5"
              :title="page.frontmatter.description"
            >
              <IconTile :name="page.frontmatter.icon" size="sm" />
              <span class="truncate text-sm font-medium text-foreground">{{ label }}</span>
            </RouterLink>
          </div>
        </template>
      </div>
    </section>
  </div>
</template>

<style scoped>
.map-card {
  transition:
    border-color 150ms,
    box-shadow 150ms,
    transform 150ms;
}
.map-card:hover {
  transform: translateY(-1px);
  border-color: color-mix(in oklab, var(--primary) 30%, transparent);
  box-shadow: 0 4px 12px -4px color-mix(in oklab, var(--primary) 12%, transparent);
}
</style>
