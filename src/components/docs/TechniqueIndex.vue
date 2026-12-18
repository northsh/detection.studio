<script setup lang="ts">
/**
 * Every "Digging deeper" page, grouped as in the nav: its title, what it
 * catches (the page description) and the ATT&CK techniques it covers (the
 * page's `attack` frontmatter). Read from the nav, so it never goes stale.
 */
import { computed } from "vue";
import { NAV_PAGES } from "@/docs/nav";

const groups = computed(() => {
  const start = NAV_PAGES.findIndex((g) => g.section === "Digging deeper");
  const end = NAV_PAGES.findIndex((g, i) => i > start && g.section);
  return NAV_PAGES.slice(start, end < 0 ? undefined : end);
});
const attackUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
</script>

<template>
  <div class="not-prose my-6 space-y-6" data-test-id="technique-index">
    <section v-for="group in groups" :key="group.title">
      <h3 class="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{{ group.title }}</h3>
      <ul class="divide-y border-y">
        <li v-for="page in group.items" :key="page.path" class="grid gap-x-4 py-2 sm:grid-cols-[13rem_minmax(0,1fr)_auto]">
          <RouterLink :to="page.url" class="text-sm font-medium text-foreground hover:text-primary hover:underline underline-offset-2">
            {{ page.frontmatter.title }}
          </RouterLink>
          <span class="text-[13px] leading-snug text-muted-foreground">{{ page.frontmatter.description }}</span>
          <span class="flex gap-2 font-mono text-[11.5px] text-muted-foreground sm:justify-end">
            <a
              v-for="id in page.frontmatter.attack ?? []"
              :key="id"
              :href="attackUrl(id)"
              target="_blank"
              rel="noopener"
              class="hover:text-foreground hover:underline"
              :title="`ATT&CK ${id}`"
              >{{ id }}</a
            >
          </span>
        </li>
      </ul>
    </section>
  </div>
</template>
