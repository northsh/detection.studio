<script setup lang="ts">
/** The docs shell: header with search, nav, the page, "on this page" and prev / next. */
import { computed, ref, useTemplateRef, watch } from "vue";
import { useRoute, useRouter } from "vue-router";
import { useHead } from "@unhead/vue";
import { ArrowLeft, ArrowRight, ArrowUpRight, Menu, Moon, Search, Sun } from "lucide-vue-next";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import "@/assets/docs.css";
import DocsSearch from "@/components/docs/DocsSearch.vue";
import DocsNav from "@/components/docs/DocsNav.vue";
import DocsSettings from "@/components/docs/DocsSettings.vue";
import DocsToc from "@/components/docs/DocsToc.vue";
import RulePeek from "@/components/docs/RulePeek.vue";
import PagePlatforms from "@/components/docs/PagePlatforms.vue";
import IconTile from "@/components/docs/IconTile.vue";
import LoadingBar from "@/components/docs/LoadingBar.vue";
import KeyboardShortcuts from "@/components/docs/KeyboardShortcuts.vue";
import PageActions from "@/components/docs/PageActions.vue";
import PageFeedback from "@/components/docs/PageFeedback.vue";
import LastUpdated from "@/components/docs/LastUpdated.vue";
import DocsPageEnhancements from "@/components/docs/DocsPageEnhancements.vue";
import { useDocsHead, type Crumb } from "@/lib/useDocsHead";
import { prefetchWhenIdle, useDocsPrefetch } from "@/lib/prefetch";
import { ORDER, pageFor, type DocPage } from "@/docs/nav";
import { useAppColorMode } from "@/composables/useAppColorMode";
import { reportBug } from "@/lib/reportBug";

const route = useRoute();
const notFound = computed(() => route.matched.some((r) => r.meta.notFound));
// The layout only reads these fields from a page, so a small stand-in gives the 404 the docs header
const NOT_FOUND_PAGE = {
  path: "404",
  url: "/404",
  file: "",
  load: async () => ({ default: {} }),
  frontmatter: {
    icon: "hunt",
    title: "Page not found",
    description: "The address does not match a page in the handbook or the app.",
    badges: ["404"],
  },
} as unknown as DocPage;
const page = computed(() => (notFound.value ? NOT_FOUND_PAGE : pageFor(route.path)));
const index = computed(() => ORDER.findIndex((p) => p.url === page.value?.url));
const prev = computed(() => (index.value > 0 ? ORDER[index.value - 1] : undefined));
const next = computed(() => (index.value >= 0 ? ORDER[index.value + 1] : undefined));

// Page chunks load on hover, focus or touch of a docs link, and the next page's when idle
const router = useRouter();
useDocsPrefetch(router);
watch(next, (n) => n && prefetchWhenIdle(router, n.url), { immediate: true });

// SIEM tracks wear their brand: logo in the header, colour in the label and glow
const accent = computed(() => page.value?.navGroup?.accent);
const headerIcon = computed(() => (page.value?.navGroup?.brand ? page.value.navGroup.icon : page.value?.frontmatter.icon));

/** Breadcrumbs: the section, then the group or its parent article when the page sits one level down */
const crumbs = computed(() => {
  const p = page.value;
  if (!p?.section) return [];
  const out: Crumb[] = [{ label: p.section }];
  const g = p.navGroup;
  if (g && !g.flat && g.title !== p.section) {
    const parent = g.page !== undefined ? pageFor(g.page ? `/docs/${g.page}` : "/docs") : undefined;
    if (parent?.url !== p.url) out.push({ label: g.title, url: parent?.url });
  }
  return out;
});
useDocsHead(
  computed(() => (notFound.value ? undefined : page.value)),
  crumbs,
);
useHead(computed(() => (notFound.value ? { title: "Page not found · Detection Studio docs", meta: [{ name: "robots", content: "noindex" }] } : {})));

const searchOpen = ref(false);
const navOpen = ref(false);
watch(
  () => route.path,
  () => (navOpen.value = false),
);

const { colorMode, isDark } = useAppColorMode();
const toggleTheme = () => (colorMode.value = isDark.value ? "light" : "dark");

function report() {
  // The nav sheet is modal, and would block the form
  navOpen.value = false;
  reportBug();
}

const content = useTemplateRef<HTMLElement>("content");
const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);
</script>

<template>
  <div class="docs relative min-h-screen bg-background text-foreground" data-test-id="docs" :style="accent ? { '--docs-accent': accent } : undefined">
    <!-- Backdrop: dotted grid and a soft glow behind the page header -->
    <LoadingBar />
    <div aria-hidden="true" class="docs-backdrop pointer-events-none absolute inset-x-0 top-0 h-[28rem]"></div>

    <header class="sticky top-0 z-40 border-b bg-background/75 backdrop-blur-xl supports-[backdrop-filter]:bg-background/60">
      <div class="mx-auto flex h-14 max-w-[90rem] items-center gap-3 px-4 lg:px-6">
        <button type="button" class="lg:hidden -ml-1 rounded-md p-1.5 hover:bg-accent" aria-label="Open navigation" @click="navOpen = true">
          <Menu class="size-5" />
        </button>
        <router-link to="/docs" class="flex shrink-0 items-center gap-2.5 font-semibold">
          <img src="/images/logomark_light_64.webp" class="h-5 dark:hidden" alt="" />
          <img src="/images/logomark_dark_64.webp" class="hidden h-5 dark:block" alt="" />
          <span class="hidden text-sm whitespace-nowrap sm:inline">Detection Studio</span>
          <span class="rounded-full border border-primary/30 bg-primary/10 px-2 py-px text-[11px] font-medium text-primary">Docs</span>
        </router-link>

        <button
          type="button"
          class="ml-auto flex h-8 w-full min-w-0 max-w-64 items-center gap-2 rounded-lg border bg-muted/40 px-2.5 text-sm text-muted-foreground transition-colors hover:border-foreground/20 hover:bg-muted md:ml-8"
          data-test-id="docs-search"
          @click="searchOpen = true"
        >
          <Search class="size-3.5" />
          <span>Search</span>
          <kbd class="ml-auto hidden rounded border bg-background px-1.5 text-[10px] sm:inline">{{ isMac ? "⌘" : "Ctrl " }}K</kbd>
        </button>

        <div class="flex items-center gap-1 md:ml-auto">
          <DocsSettings />
          <button
            type="button"
            class="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground"
            aria-label="Toggle theme"
            @click="toggleTheme"
          >
            <Sun v-if="isDark" class="size-4" />
            <Moon v-else class="size-4" />
          </button>
          <router-link
            to="/"
            class="hidden rounded-lg bg-foreground px-3 py-1.5 text-xs font-medium text-background transition-opacity hover:opacity-90 sm:inline-flex"
          >
            Open Studio
          </router-link>
          <router-link
            to="/"
            class="inline-flex rounded-md bg-foreground p-1.5 text-background transition-opacity hover:opacity-90 sm:hidden"
            aria-label="Open Studio"
            title="Open Studio"
          >
            <ArrowUpRight class="size-4" />
          </router-link>
        </div>
      </div>
    </header>

    <div class="relative mx-auto flex max-w-[90rem] px-4 lg:px-6">
      <!-- Nav -->
      <aside class="sticky top-14 -ml-2 hidden h-[calc(100vh-3.5rem)] w-62 shrink-0 overflow-y-auto py-6 pr-5 pl-2 lg:block" data-test-id="docs-nav">
        <DocsNav :current="notFound ? undefined : page?.url" />
        <router-link to="/docs/changelog" class="mt-6 block border-t pt-4 text-[13px] text-muted-foreground hover:text-foreground">Changelog</router-link>
        <button type="button" class="mt-2 block text-[13px] text-muted-foreground hover:text-foreground" @click="report">Report a bug</button>
        <KeyboardShortcuts class="mt-3" :container="content" :prev="prev?.url" :next="next?.url" @search="searchOpen = true" />
      </aside>

      <Sheet v-model:open="navOpen">
        <SheetContent side="left" class="w-72 overflow-y-auto p-6">
          <SheetTitle class="sr-only">Navigation</SheetTitle>
          <DocsNav :current="notFound ? undefined : page?.url" />
          <router-link to="/docs/changelog" class="mt-5 block border-t pt-4 text-[13px] text-muted-foreground hover:text-foreground">Changelog</router-link>
          <button type="button" class="mt-2 block text-[13px] text-muted-foreground hover:text-foreground" @click="report">Report a bug</button>
        </SheetContent>
      </Sheet>

      <!-- Page -->
      <RulePeek />
      <main ref="content" class="min-w-0 flex-1 py-10 lg:px-10 xl:px-14">
        <article class="mx-auto max-w-3xl">
          <header v-if="page" class="mb-8">
            <div class="mb-3 flex flex-wrap items-center gap-2">
              <IconTile v-if="headerIcon" :name="headerIcon" :accent="accent" />
              <nav v-if="crumbs.length" aria-label="Breadcrumb" class="docs-group-label text-sm font-semibold" data-test-id="docs-group">
                <template v-for="(c, i) in crumbs" :key="c.label"
                  ><span v-if="i" class="mx-1.5 font-normal text-muted-foreground" aria-hidden="true">/</span
                  ><router-link v-if="c.url" :to="c.url" class="hover:underline">{{ c.label }}</router-link
                  ><span v-else>{{ c.label }}</span></template
                >
              </nav>
              <!-- One line of text that wraps between words, so no separator starts a line -->
              <span v-if="page.frontmatter.badges?.length" class="text-xs text-muted-foreground">{{ page.frontmatter.badges.join(" · ") }}</span>
              <span v-if="page.frontmatter.minutes && page.url !== '/docs'" class="text-xs text-muted-foreground tabular-nums" data-test-id="docs-minutes"
                >{{ page.frontmatter.minutes }} min read</span
              >
              <PagePlatforms v-if="!notFound && page.section !== 'Platforms'" :path="page.path" class="ml-auto" />
            </div>
            <div class="flex items-start justify-between gap-4">
              <h1 class="text-3xl font-semibold tracking-tight text-balance sm:text-4xl" data-test-id="docs-title">{{ page.frontmatter.title }}</h1>
              <PageActions v-if="!notFound" :page="page" class="mt-2" />
            </div>
            <p v-if="page.frontmatter.description" class="mt-3 text-lg text-muted-foreground text-pretty">{{ page.frontmatter.description }}</p>
          </header>

          <DocsToc v-if="!notFound" :container="content" inline class="xl:hidden" />

          <router-view />

          <LastUpdated v-if="page && !notFound" :path="page.path" />

          <PageFeedback v-if="page && !notFound" :path="page.url" />

          <nav v-if="prev || next" class="mt-16 grid gap-3 border-t pt-8 sm:grid-cols-2" aria-label="Previous and next page">
            <router-link v-if="prev" :to="prev.url" class="group rounded-xl border p-4 transition-colors hover:border-primary/40">
              <span class="flex items-center gap-1 text-xs text-muted-foreground"
                ><ArrowLeft class="size-3" /> {{ prev.group && prev.group !== prev.frontmatter.title ? prev.group : "Previous" }}</span
              >
              <span class="mt-1 block font-medium group-hover:text-primary">{{ prev.frontmatter.title }}</span>
            </router-link>
            <router-link v-if="next" :to="next.url" class="group rounded-xl border p-4 text-right transition-colors hover:border-primary/40 sm:col-start-2">
              <span class="flex items-center justify-end gap-1 text-xs text-muted-foreground"
                >{{ next.group && next.group !== next.frontmatter.title ? next.group : "Next" }} <ArrowRight class="size-3"
              /></span>
              <span class="mt-1 block font-medium group-hover:text-primary">{{ next.frontmatter.title }}</span>
            </router-link>
          </nav>
        </article>
      </main>

      <!-- On this page -->
      <aside v-if="!notFound" class="sticky top-14 hidden h-[calc(100vh-3.5rem)] w-56 shrink-0 overflow-y-auto py-10 xl:block">
        <DocsToc :container="content" />
      </aside>
    </div>

    <DocsSearch v-model:open="searchOpen" />
    <DocsPageEnhancements />
  </div>
</template>
