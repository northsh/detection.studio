<script setup lang="ts">
/**
 * Behaviour for the rendered docs markdown, by event delegation, so the
 * prerendered HTML stays plain:
 *
 * - `.heading-anchor` links (added in src/docs/markdown.ts) copy the section's
 *   URL and move to it.
 * - `[data-zoom]` elements (markdown images and Screenshot) open the image in
 *   a lightbox. Escape or a click outside closes it.
 *
 * Mount it once in the docs layout.
 */
import { onBeforeUnmount, onMounted, ref } from "vue";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";

const zoom = ref<{ src: string; alt: string } | null>(null);
const copied = ref(false);
let timer: ReturnType<typeof setTimeout> | undefined;

async function copySectionLink(link: HTMLAnchorElement, event: Event) {
  const id = decodeURIComponent(link.hash.slice(1));
  const target = document.getElementById(id);
  if (!target) return;
  event.preventDefault();
  const url = `${location.origin}${location.pathname}${location.search}#${encodeURIComponent(id)}`;
  // Keep the router's history state, so back and forward still work
  history.replaceState(history.state, "", url);
  target.scrollIntoView({ behavior: "smooth", block: "start" });
  try {
    await navigator.clipboard.writeText(url);
    copied.value = true;
    clearTimeout(timer);
    timer = setTimeout(() => (copied.value = false), 1500);
  } catch {
    // The URL is in the address bar either way
  }
}

function openZoom(el: HTMLElement) {
  const img = el instanceof HTMLImageElement ? el : el.querySelector("img");
  const src = el.dataset.zoomSrc || img?.currentSrc || img?.src;
  if (!src) return;
  zoom.value = { src, alt: el.dataset.zoomAlt || img?.alt || "" };
}

function onClick(event: MouseEvent) {
  if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey) return;
  const el = event.target as Element | null;
  const anchor = el?.closest<HTMLAnchorElement>(".docs-prose a.heading-anchor");
  if (anchor) return void copySectionLink(anchor, event);
  const zoomable = el?.closest<HTMLElement>(".docs-prose [data-zoom]");
  if (zoomable) {
    event.preventDefault();
    openZoom(zoomable);
  }
}

// Markdown images are role="button" with tabindex; buttons handle keys themselves
function onKeydown(event: KeyboardEvent) {
  if (event.key !== "Enter" && event.key !== " ") return;
  const el = event.target as HTMLElement | null;
  if (!(el instanceof HTMLImageElement) || !el.matches(".docs-prose img[data-zoom]")) return;
  event.preventDefault();
  openZoom(el);
}

onMounted(() => {
  document.addEventListener("click", onClick);
  document.addEventListener("keydown", onKeydown);
});
onBeforeUnmount(() => {
  document.removeEventListener("click", onClick);
  document.removeEventListener("keydown", onKeydown);
  clearTimeout(timer);
});
</script>

<template>
  <Dialog :open="!!zoom" @update:open="(open) => !open && (zoom = null)">
    <DialogContent class="w-auto max-w-[calc(100vw-2rem)] p-2 sm:max-w-[calc(100vw-4rem)]">
      <DialogTitle class="sr-only">{{ zoom?.alt || "Image" }}</DialogTitle>
      <img
        v-if="zoom"
        :src="zoom.src"
        :alt="zoom.alt"
        class="block max-h-[calc(100vh-4rem)] w-auto max-w-full rounded-md object-contain"
      />
    </DialogContent>
  </Dialog>
  <div
    role="status"
    aria-live="polite"
    class="pointer-events-none fixed bottom-4 left-1/2 z-50 -translate-x-1/2 rounded-md border bg-background px-3 py-1.5 text-xs font-medium shadow-sm transition-opacity"
    :class="copied ? 'opacity-100' : 'opacity-0'"
  >
    {{ copied ? "Link copied" : "" }}
  </div>
</template>
