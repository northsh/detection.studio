<script setup lang="ts">
/**
 * Docs keyboard shortcuts (keys in src/lib/useDocsKeys.ts), the `?` dialog
 * that lists them, and a hint shown only to mouse and trackpad users.
 */
import { ref } from "vue";
import { useRoute, useRouter } from "vue-router";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { pageFor } from "@/docs/nav";
import { DOCS_SHORTCUTS, headingStep, useDocsKeys, type DocsKeyAction } from "@/lib/useDocsKeys";

const props = defineProps<{
  container: HTMLElement | null;
  prev?: string;
  next?: string;
}>();
const emit = defineEmits<{ search: [] }>();

const route = useRoute();
const router = useRouter();
const helpOpen = ref(false);

/** Where a heading sits after a hash jump: the `top` in main.ts's scrollBehavior */
const HEADING_LINE = 72;
let lastJump: { id: string; at: number } | null = null;

function jumpSection(dir: 1 | -1) {
  const ids = (pageFor(route.path)?.frontmatter.toc ?? []).map((h) => h.id);
  const els = ids.map((id) => props.container?.querySelector<HTMLElement>(`[id="${CSS.escape(id)}"]`) ?? null);
  const present = ids.map((id, i) => ({ id, el: els[i] })).filter((h): h is { id: string; el: HTMLElement } => !!h.el);
  if (!present.length) return;

  // Repeated presses step from the last jump while its smooth scroll runs, or
  // while that heading is still where the jump left it (the last headings on
  // a page may never reach the line, so position alone would repeat them)
  const lastIdx = lastJump ? present.findIndex((h) => h.id === lastJump!.id) : -1;
  const lastTop = lastIdx >= 0 ? present[lastIdx].el.getBoundingClientRect().top : -1;
  const atBottom = window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 2;
  const settled = Math.abs(lastTop - HEADING_LINE) < 8 || (atBottom && lastTop >= 0 && lastTop < window.innerHeight);
  const fromLast = lastIdx >= 0 && (Date.now() - lastJump!.at < 1000 || settled);
  const target = fromLast
    ? lastIdx + dir
    : headingStep(
        present.map((h) => h.el.getBoundingClientRect().top),
        dir,
        HEADING_LINE,
      );
  if (target < 0 || target >= present.length) return;

  const id = present[target].id;
  lastJump = { id, at: Date.now() };
  // The router's scrollBehavior scrolls to the hash and keeps it in the URL
  router.replace({ hash: `#${id}` });
}

function run(action: DocsKeyAction) {
  switch (action) {
    case "search":
      return emit("search");
    case "prev":
      return props.prev && router.push(props.prev);
    case "next":
      return props.next && router.push(props.next);
    case "section-next":
      return jumpSection(1);
    case "section-prev":
      return jumpSection(-1);
    case "home":
      return route.path !== "/docs" && router.push("/docs");
    case "help":
      helpOpen.value = true;
  }
}

useDocsKeys({ onAction: run });
</script>

<template>
  <button
    type="button"
    class="hidden text-xs text-muted-foreground hover:text-foreground pointer-fine:inline"
    data-test-id="docs-shortcuts-hint"
    @click="helpOpen = true"
  >
    Press <kbd class="rounded border bg-muted/40 px-1 font-mono text-[10px]">?</kbd> for keyboard shortcuts
  </button>

  <Dialog v-model:open="helpOpen">
    <DialogContent class="sm:max-w-sm">
      <DialogHeader>
        <DialogTitle>Keyboard shortcuts</DialogTitle>
        <DialogDescription>They pause while a search box, field or code editor has focus.</DialogDescription>
      </DialogHeader>
      <dl class="grid grid-cols-[1fr_auto] gap-x-6 gap-y-2 text-sm">
        <template v-for="s in DOCS_SHORTCUTS" :key="s.label">
          <dt class="text-muted-foreground">{{ s.label }}</dt>
          <dd class="flex items-center gap-1">
            <template v-for="(k, i) in s.keys" :key="k">
              <span v-if="i > 0" class="text-xs text-muted-foreground">then</span>
              <kbd class="min-w-5 rounded border bg-muted/40 px-1.5 text-center font-mono text-xs">{{ k }}</kbd>
            </template>
          </dd>
        </template>
      </dl>
    </DialogContent>
  </Dialog>
</template>
