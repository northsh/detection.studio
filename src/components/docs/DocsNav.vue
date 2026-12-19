<script setup lang="ts">
/**
 * The docs nav, shared by the desktop sidebar and the mobile sheet.
 * Each group wears its accent (the colour of the page header label) on its tile and
 * active link. A group with one page is a single link. Collapsible groups stay folded
 * unless they hold the current page or the reader opens them.
 */
import { reactive } from "vue";
import { ChevronRight } from "lucide-vue-next";
import IconTile from "./IconTile.vue";
import { NAV_PAGES } from "@/docs/nav";

const props = defineProps<{ current?: string }>();

const opened = reactive<Record<string, boolean>>({});
const holdsCurrent = (group: (typeof NAV_PAGES)[number]) => group.items.some((p) => p.url === props.current);
const isOpen = (group: (typeof NAV_PAGES)[number]) => !group.collapsible || (opened[group.title] ?? holdsCurrent(group));
const toggle = (group: (typeof NAV_PAGES)[number]) => (opened[group.title] = !isOpen(group));
const accentStyle = (accent?: string) => (accent ? { "--nav-accent": accent } : undefined);
</script>

<template>
  <nav class="docs-nav text-[13px]">
    <div v-for="group in NAV_PAGES" :key="group.title" :style="accentStyle(group.accent)">
      <div v-if="group.section" class="mb-2 mt-5 border-t pt-4 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
        {{ group.section }}
      </div>

      <!-- One page: a plain page link, so it doesn't read as a section heading -->
      <router-link
        v-if="group.items.length === 1 && !group.collapsible"
        :to="group.items[0].url"
        class="mb-1 block py-[3px] leading-snug transition-colors max-lg:py-1.5"
        :class="group.items[0].url === current ? 'nav-active font-medium' : 'text-muted-foreground hover:text-foreground'"
        >{{ group.title }}</router-link
      >

      <template v-else>
        <button
          v-if="group.collapsible"
          type="button"
          class="flex w-full items-center gap-2 rounded-md py-1 text-left font-semibold text-foreground hover:text-foreground/80"
          :aria-expanded="isOpen(group)"
          @click="toggle(group)"
        >
          <IconTile :name="group.icon" :accent="group.accent" size="sm" />
          <span class="min-w-0 flex-1 leading-snug">{{ group.title }}</span>
          <span v-if="!isOpen(group)" class="text-[11px] font-normal tabular-nums text-muted-foreground">{{ group.items.length }}</span>
          <ChevronRight class="size-3.5 shrink-0 text-muted-foreground transition-transform" :class="isOpen(group) && 'rotate-90'" />
        </button>
        <div v-else class="flex items-center gap-2 py-1 font-semibold text-foreground">
          <IconTile :name="group.icon" :accent="group.accent" size="sm" />{{ group.title }}
        </div>

        <ul v-show="isOpen(group)" class="mb-2 ml-2.5 border-l">
          <li v-for="p in group.items" :key="p.url">
            <router-link
              :to="p.url"
              class="-ml-px block border-l py-[3px] pl-3 leading-snug transition-colors max-lg:py-1.5"
              :class="
                p.url === current
                  ? 'nav-active border-current font-medium'
                  : 'border-transparent text-muted-foreground hover:border-foreground/30 hover:text-foreground'
              "
              >{{ p.frontmatter.title }}</router-link
            >
          </li>
        </ul>
      </template>
    </div>
  </nav>
</template>

<style scoped>
.nav-active {
  color: var(--nav-accent, var(--primary));
}
</style>
