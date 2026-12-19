<script setup lang="ts">
/**
 * The docs changelog (/docs/changelog), in two parts so the page's own h2s
 * give it an "on this page" list:
 * - `part="pages"`: pages added and updated per month over the last six
 *   months, from each page's git dates (virtual:docs-git). A page is listed
 *   once a month, under "Added" if it was added that month.
 * - `part="releases"`: the app's release notes from public/changelogs
 *   (virtual:app-releases), newest first, as shown in the Studio's dialog.
 */
import { computed } from "vue";
import dates from "virtual:docs-git";
import releases from "virtual:app-releases";
import { PAGES, type DocPage } from "@/docs/nav";
import { markdownToHtml } from "@/composables/useChangelog";
import { isoDay, isoMonth, longDate, monthLabel } from "@/lib/docsDates";

const props = defineProps<{ part: "pages" | "releases" }>();

const MONTHS_SHOWN = 6;

interface Change {
  page: DocPage;
  date: string;
}
interface Month {
  key: string;
  label: string;
  added: Change[];
  updated: Change[];
}

const months = computed<Month[]>(() => {
  const byMonth = new Map<string, Month>();
  const month = (iso: string) => {
    const key = isoMonth(iso);
    if (!byMonth.has(key)) byMonth.set(key, { key, label: monthLabel(iso), added: [], updated: [] });
    return byMonth.get(key)!;
  };
  for (const page of PAGES) {
    const d = dates[page.path];
    if (!d || page.path === "changelog") continue;
    if (d.created) month(d.created).added.push({ page, date: d.created });
    if (d.updated && (!d.created || isoMonth(d.updated) !== isoMonth(d.created))) month(d.updated).updated.push({ page, date: d.updated });
  }
  const newestFirst = (a: Change, b: Change) => b.date.localeCompare(a.date) || a.page.frontmatter.title.localeCompare(b.page.frontmatter.title);
  const sorted = [...byMonth.values()].sort((a, b) => b.key.localeCompare(a.key));
  if (!sorted.length) return [];
  // Six calendar months back from the newest change, so the list does not depend on the build date
  const [y, m] = sorted[0].key.split("-").map(Number);
  const first = new Date(Date.UTC(y, m - MONTHS_SHOWN, 1)).toISOString().slice(0, 7);
  return sorted.filter((mo) => mo.key >= first).map((mo) => ({ ...mo, added: mo.added.sort(newestFirst), updated: mo.updated.sort(newestFirst) }));
});

const base = import.meta.env.BASE_URL;

/** A release's notes under its own h3: its title line dropped, its sections one level down, videos on demand. */
function releaseHtml(markdown: string): string {
  return markdownToHtml(markdown.replace(/^# .*\n+/, ""))
    .replace(/<h2>/g, '<h4 class="mt-6 mb-1 font-semibold text-foreground">')
    .replace(/<\/h2>/g, "</h4>")
    .replace(/(src|href)="\/(?!\/)/g, `$1="${base}`)
    .replace(/<video\b([^>]*)>/gi, (_tag, attrs: string) => `<video${attrs.replace(/\s+autoplay\b/i, "")} controls preload="none">`);
}

const releaseList = computed(() => releases.map((r) => ({ ...r, html: releaseHtml(r.markdown) })));
</script>

<template>
  <div v-if="props.part === 'pages'" class="not-prose my-6 space-y-8" data-test-id="docs-changelog-pages">
    <section v-for="mo in months" :key="mo.key">
      <h3 class="mb-2 text-base font-semibold text-foreground">{{ mo.label }}</h3>
      <template
        v-for="list in [
          { name: 'Added', items: mo.added },
          { name: 'Updated', items: mo.updated },
        ]"
        :key="list.name"
      >
        <template v-if="list.items.length">
          <h4 class="mt-4 mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{{ list.name }}</h4>
          <ul class="divide-y border-y">
            <li v-for="c in list.items" :key="c.page.path" class="grid gap-x-4 py-2 sm:grid-cols-[minmax(0,1fr)_auto]">
              <span class="text-sm">
                <RouterLink :to="c.page.url" class="font-medium text-foreground hover:text-primary hover:underline underline-offset-2">{{
                  c.page.frontmatter.title
                }}</RouterLink>
                <span v-if="c.page.group && c.page.group !== c.page.frontmatter.title" class="text-muted-foreground"> in {{ c.page.group }}</span>
              </span>
              <time :datetime="isoDay(c.date)" class="text-xs text-muted-foreground tabular-nums sm:text-right">{{ longDate(c.date) }}</time>
            </li>
          </ul>
        </template>
      </template>
    </section>
    <p v-if="!months.length" class="text-sm text-muted-foreground">This build has no git history, so page changes are not listed.</p>
  </div>

  <div v-else class="my-6 space-y-10" data-test-id="docs-changelog-releases">
    <section v-for="r in releaseList" :key="r.version">
      <h3 class="mb-0!">{{ r.version }}</h3>
      <p class="mt-0! text-sm text-muted-foreground">
        <time :datetime="r.date">{{ longDate(r.date) }}</time>
      </p>
      <div v-html="r.html" />
    </section>
  </div>
</template>
