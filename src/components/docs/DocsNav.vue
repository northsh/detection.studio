<script setup lang="ts">
/**
 * The docs nav, shared by the desktop sidebar and the mobile sheet: six sections, each
 * with pages listed straight under its heading or in groups one level down. A group
 * with a parent article links its name to that page and has its own expand button.
 * Groups the reader opens or closes stay that way across pages and visits, and the
 * group holding the current page opens when the reader lands on it.
 */
import { nextTick, onMounted, reactive, useTemplateRef, watch } from "vue";
import { ChevronRight } from "lucide-vue-next";
import IconTile from "./IconTile.vue";
import { NAV_SECTIONS } from "@/docs/nav";
import { SITE_LINKS } from "@/lib/siteLinks";

const props = defineProps<{ current?: string }>();

type Group = (typeof NAV_SECTIONS)[number]["groups"][number];
const STORAGE_KEY = "docs-nav-open";

const keyOf = (group: Group) => `${group.section ?? ""}/${group.title}`;
const opened = reactive<Record<string, boolean>>({});
const holdsCurrent = (group: Group) => group.parent?.url === props.current || group.items.some((p) => p.url === props.current);
const isOpen = (group: Group) => opened[keyOf(group)] ?? (holdsCurrent(group) || !group.collapsible);

function save() {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(opened));
  } catch {
    // Private mode or storage full: the nav still works, it just forgets
  }
}
function toggle(group: Group) {
  opened[keyOf(group)] = !isOpen(group);
  save();
}

onMounted(() => {
  try {
    Object.assign(opened, JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}"));
  } catch {
    // A corrupt entry: start from the defaults
  }
  openCurrent();
  nextTick(revealCurrent);
});

const root = useTemplateRef<HTMLElement>("root");
/** On landing, scroll the sidebar (not the page) so the current link shows, for pages deep in Techniques */
function revealCurrent() {
  const link = root.value?.querySelector<HTMLElement>(".nav-active");
  const box = root.value?.parentElement;
  if (!link || !box || box.scrollHeight <= box.clientHeight) return;
  const top = link.getBoundingClientRect().top - box.getBoundingClientRect().top;
  if (top < 0 || top > box.clientHeight - 40) box.scrollTop += top - box.clientHeight / 3;
}

/** Landing on a page opens its group, even one the reader closed earlier */
function openCurrent() {
  for (const section of NAV_SECTIONS)
    for (const group of section.groups) if (!group.flat && holdsCurrent(group) && opened[keyOf(group)] === false) opened[keyOf(group)] = true;
}
watch(() => props.current, openCurrent);

const accentStyle = (accent?: string) => (accent ? { "--nav-accent": accent } : undefined);
const linkClass = (url: string) => (url === props.current ? "nav-active font-medium" : "text-muted-foreground hover:text-foreground");
</script>

<template>
  <nav ref="root" class="docs-nav text-[13px]" aria-label="Documentation">
    <!-- The three parts of the site: these docs, the Studio and the rule browser -->
    <ul class="mb-5 space-y-1 border-b pb-4" aria-label="Site">
      <li v-for="link in SITE_LINKS" :key="link.to">
        <router-link
          :to="link.to"
          class="-mx-2 flex items-center gap-2.5 rounded-md px-2 py-1.5 font-medium transition-colors"
          :class="link.to === '/docs' ? 'bg-accent text-foreground' : 'text-muted-foreground hover:bg-accent/60 hover:text-foreground'"
          :aria-current="link.to === '/docs' ? 'page' : undefined"
          ><IconTile :name="link.icon" size="sm" />{{ link.label }}</router-link
        >
      </li>
    </ul>

    <section v-for="(section, si) in NAV_SECTIONS" :key="section.title" :class="si > 0 && 'mt-5 border-t pt-4'">
      <h2 class="mb-2 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-foreground/80">
        <IconTile v-if="section.icon" :name="section.icon" size="sm" />{{ section.title }}
      </h2>

      <div v-for="group in section.groups" :key="keyOf(group)" :style="accentStyle(group.accent)">
        <!-- Pages straight under the section heading -->
        <ul v-if="group.flat">
          <li v-for="p in group.items" :key="p.url">
            <router-link
              :to="p.url"
              class="flex items-center gap-2 py-[3px] leading-snug transition-colors max-lg:py-1.5"
              :class="[linkClass(p.url), group.logos && 'my-0.5']"
              ><IconTile v-if="group.logos" :name="p.frontmatter.icon" size="sm" />{{ p.frontmatter.title }}</router-link
            >
          </li>
        </ul>

        <template v-else-if="group.items.length || group.parent">
          <div class="mt-1 flex items-center gap-2 py-1">
            <IconTile :name="group.icon" :accent="group.accent" size="sm" />
            <router-link
              v-if="group.parent"
              :to="group.parent.url"
              class="min-w-0 flex-1 font-semibold leading-snug transition-colors"
              :class="group.parent.url === current ? 'nav-active' : 'text-foreground hover:text-foreground/80'"
              >{{ group.title }}</router-link
            >
            <button
              v-else
              type="button"
              class="min-w-0 flex-1 text-left font-semibold leading-snug text-foreground hover:text-foreground/80"
              :aria-expanded="isOpen(group)"
              @click="toggle(group)"
            >
              {{ group.title }}
            </button>
            <span v-if="!isOpen(group)" class="text-[11px] tabular-nums text-muted-foreground">{{ group.items.length }}</span>
            <button
              type="button"
              class="-mr-1 rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
              :aria-expanded="isOpen(group)"
              :aria-label="`${isOpen(group) ? 'Collapse' : 'Expand'} ${group.title}`"
              @click="toggle(group)"
            >
              <ChevronRight class="size-3.5 transition-transform" :class="isOpen(group) && 'rotate-90'" />
            </button>
          </div>

          <ul v-show="isOpen(group)" class="mb-1 ml-2.5 border-l">
            <li v-for="p in group.items" :key="p.url">
              <router-link
                :to="p.url"
                class="-ml-px flex items-center gap-2 border-l py-[3px] pl-3 leading-snug transition-colors max-lg:py-1.5"
                :class="
                  p.url === current
                    ? 'nav-active border-current font-medium'
                    : 'border-transparent text-muted-foreground hover:border-foreground/30 hover:text-foreground'
                "
                ><IconTile v-if="group.logos" :name="p.frontmatter.icon" size="sm" />{{ p.frontmatter.title }}</router-link
              >
            </li>
          </ul>
        </template>
      </div>
    </section>
  </nav>
</template>

<style>
/* The group colour, darkened or lightened to keep 4.5:1 against the page in either theme */
.docs-nav .nav-active {
  color: var(--nav-accent, var(--primary));
  color: oklch(from var(--nav-accent, var(--primary)) min(l, 0.5) c h);
}
.dark .docs-nav .nav-active {
  color: oklch(from var(--nav-accent, var(--primary)) max(l, 0.75) c h);
}
</style>
