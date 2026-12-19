<script setup lang="ts">
/** The docs shell: header with search, nav, the page, "on this page" and prev / next. */
import { computed, ref, useTemplateRef, watch } from "vue";
import { useRoute } from "vue-router";
import { ArrowLeft, ArrowRight, ArrowUpRight, Menu, Moon, Search, Sun } from "lucide-vue-next";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import "@/assets/docs.css";
import DocsSearch from "@/components/docs/DocsSearch.vue";
import DocsToc from "@/components/docs/DocsToc.vue";
import IconTile from "@/components/docs/IconTile.vue";
import { NAV_PAGES, ORDER, pageFor } from "@/docs/nav";
import { useAppColorMode } from "@/composables/useAppColorMode";

const route = useRoute();
const page = computed(() => pageFor(route.path));
const index = computed(() => ORDER.findIndex((p) => p.url === page.value?.url));
const prev = computed(() => (index.value > 0 ? ORDER[index.value - 1] : undefined));
const next = computed(() => (index.value >= 0 ? ORDER[index.value + 1] : undefined));

// SIEM tracks wear their brand: logo in the header, colour in the label and glow
const accent = computed(() => page.value?.navGroup?.accent);
const headerIcon = computed(() => (page.value?.navGroup?.brand ? page.value.navGroup.icon : page.value?.frontmatter.icon));

const searchOpen = ref(false);
const navOpen = ref(false);
watch(() => route.path, () => (navOpen.value = false));

const { colorMode, isDark } = useAppColorMode();
const toggleTheme = () => (colorMode.value = isDark.value ? "light" : "dark");

const content = useTemplateRef<HTMLElement>("content");
const isMac = typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform);
</script>

<template>
  <div class="docs relative min-h-screen bg-background text-foreground" data-test-id="docs" :style="accent ? { '--docs-accent': accent } : undefined">
    <!-- Backdrop: dotted grid and a soft glow behind the page header -->
    <div aria-hidden="true" class="docs-backdrop pointer-events-none absolute inset-x-0 top-0 h-[28rem]"></div>

    <header class="sticky top-0 z-40 border-b bg-background/75 backdrop-blur-xl supports-[backdrop-filter]:bg-background/60">
      <div class="mx-auto flex h-14 max-w-[90rem] items-center gap-3 px-4 lg:px-6">
        <button type="button" class="lg:hidden -ml-1 rounded-md p-1.5 hover:bg-accent" aria-label="Open navigation" @click="navOpen = true">
          <Menu class="size-5" />
        </button>
        <router-link to="/docs" class="flex shrink-0 items-center gap-2.5 font-semibold">
          <img src="/images/logomark_light.png" class="h-5 dark:hidden" alt="" />
          <img src="/images/logomark_dark.png" class="hidden h-5 dark:block" alt="" />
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
          <kbd class="ml-auto hidden rounded border bg-background px-1.5 font-mono text-[10px] sm:inline">{{ isMac ? "⌘" : "Ctrl " }}K</kbd>
        </button>

        <div class="flex items-center gap-1 md:ml-auto">
          <button type="button" class="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground" aria-label="Toggle theme" @click="toggleTheme">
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
      <aside class="sticky top-14 hidden h-[calc(100vh-3.5rem)] w-60 shrink-0 overflow-y-auto py-8 pr-6 lg:block" data-test-id="docs-nav">
        <nav class="space-y-6 text-sm">
          <div v-for="group in NAV_PAGES" :key="group.title">
            <div v-if="group.section" class="mb-4 border-t pt-5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">{{ group.section }}</div>
            <div class="mb-2 flex items-center gap-2 text-xs font-semibold text-foreground"><IconTile :name="group.icon" size="sm" />{{ group.title }}</div>
            <ul class="ml-2.5 space-y-0.5 border-l">
              <li v-for="p in group.items" :key="p.url">
                <router-link
                  :to="p.url"
                  class="-ml-px block border-l py-1 pl-3 transition-colors"
                  :class="p.url === page?.url ? 'border-primary font-medium text-primary' : 'border-transparent text-muted-foreground hover:border-foreground/30 hover:text-foreground'"
                  >{{ p.frontmatter.title }}</router-link
                >
              </li>
            </ul>
          </div>
        </nav>
      </aside>

      <Sheet v-model:open="navOpen">
        <SheetContent side="left" class="w-72 overflow-y-auto p-6">
          <SheetTitle class="sr-only">Navigation</SheetTitle>
          <nav class="space-y-6 text-sm">
            <div v-for="group in NAV_PAGES" :key="group.title">
              <div v-if="group.section" class="mb-4 border-t pt-5 text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">{{ group.section }}</div>
              <div class="mb-2 flex items-center gap-2 text-xs font-semibold"><IconTile :name="group.icon" size="sm" />{{ group.title }}</div>
              <ul class="ml-2.5 space-y-0.5 border-l">
                <li v-for="p in group.items" :key="p.url">
                  <router-link
                    :to="p.url"
                    class="-ml-px block border-l py-1 pl-3"
                    :class="p.url === page?.url ? 'border-primary font-medium text-primary' : 'border-transparent text-muted-foreground'"
                    >{{ p.frontmatter.title }}</router-link
                  >
                </li>
              </ul>
            </div>
          </nav>
        </SheetContent>
      </Sheet>

      <!-- Page -->
      <main ref="content" class="min-w-0 flex-1 py-10 lg:px-10 xl:px-14">
        <article class="mx-auto max-w-3xl">
          <header v-if="page" class="mb-8">
            <div class="mb-3 flex flex-wrap items-center gap-2">
              <IconTile v-if="headerIcon" :name="headerIcon" :accent="accent" />
              <span v-if="page.group" class="docs-group-label text-sm font-semibold" data-test-id="docs-group">{{ page.group }}</span>
              <!-- One line of text that wraps between words, so no separator starts a line -->
              <span v-if="page.frontmatter.badges?.length" class="text-xs text-muted-foreground">{{ page.frontmatter.badges.join(" · ") }}</span>
            </div>
            <h1 class="text-3xl font-semibold tracking-tight text-balance sm:text-4xl" data-test-id="docs-title">{{ page.frontmatter.title }}</h1>
            <p v-if="page.frontmatter.description" class="mt-3 text-lg text-muted-foreground text-pretty">{{ page.frontmatter.description }}</p>
          </header>

          <DocsToc :container="content" inline class="xl:hidden" />

          <router-view />

          <nav v-if="prev || next" class="mt-16 grid gap-3 border-t pt-8 sm:grid-cols-2" aria-label="Previous and next page">
            <router-link
              v-if="prev"
              :to="prev.url"
              class="group rounded-xl border p-4 transition-colors hover:border-primary/40"
            >
              <span class="flex items-center gap-1 text-xs text-muted-foreground"><ArrowLeft class="size-3" /> {{ prev.group && prev.group !== prev.frontmatter.title ? prev.group : "Previous" }}</span>
              <span class="mt-1 block font-medium group-hover:text-primary">{{ prev.frontmatter.title }}</span>
            </router-link>
            <router-link
              v-if="next"
              :to="next.url"
              class="group rounded-xl border p-4 text-right transition-colors hover:border-primary/40 sm:col-start-2"
            >
              <span class="flex items-center justify-end gap-1 text-xs text-muted-foreground">{{ next.group && next.group !== next.frontmatter.title ? next.group : "Next" }} <ArrowRight class="size-3" /></span>
              <span class="mt-1 block font-medium group-hover:text-primary">{{ next.frontmatter.title }}</span>
            </router-link>
          </nav>
        </article>
      </main>

      <!-- On this page -->
      <aside class="sticky top-14 hidden h-[calc(100vh-3.5rem)] w-56 shrink-0 overflow-y-auto py-10 xl:block">
        <DocsToc :container="content" />
      </aside>
    </div>

    <DocsSearch v-model:open="searchOpen" />
  </div>
</template>
