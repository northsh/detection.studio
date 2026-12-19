<script setup lang="ts">
/**
 * Every docs page by nav section and group, with its description, reading time
 * and ATT&CK techniques. Built from the nav, so it lists the same pages as the sidebar.
 */
import { computed } from "vue";
import { NAV_PAGES } from "@/docs/nav";
import { docsMapSections } from "@/lib/docsMap";

const slugify = (text: string) =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "");
const sections = computed(() => docsMapSections(NAV_PAGES));
const attackUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
</script>

<template>
  <div class="not-prose my-6 space-y-10" data-test-id="docs-map">
    <section v-for="section in sections" :key="section.title">
      <h2 :id="slugify(section.title)" class="mb-4 scroll-mt-20 text-xl font-semibold tracking-tight text-foreground">{{ section.title }}</h2>
      <div class="space-y-6">
        <div v-for="group in section.groups" :key="group.title">
          <h3 v-if="group.title !== section.title" class="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{{ group.title }}</h3>
          <ul class="divide-y border-y">
            <li v-for="page in group.items" :key="page.path" class="grid gap-x-4 py-2 sm:grid-cols-[13rem_minmax(0,1fr)_auto]">
              <RouterLink :to="page.url" class="text-sm font-medium text-foreground hover:text-primary hover:underline underline-offset-2">
                {{ page.frontmatter.title }}
              </RouterLink>
              <span class="text-[13px] leading-snug text-muted-foreground">{{ page.frontmatter.description }}</span>
              <span class="flex gap-2 text-xs text-muted-foreground tabular-nums sm:justify-end">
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
                <span v-if="page.frontmatter.minutes" class="whitespace-nowrap">{{ page.frontmatter.minutes }} min</span>
              </span>
            </li>
          </ul>
        </div>
      </div>
    </section>
  </div>
</template>
