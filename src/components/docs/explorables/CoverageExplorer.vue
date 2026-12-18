<script setup lang="ts">
/**
 * The Prologue's opening carousel: one slide per idea, each with its own frame
 * of the coverage picture. It advances on its own, with a progress bar in the
 * active indicator, until the reader pauses it. Swiping or tapping an
 * indicator moves to that slide. Reduced motion starts it paused.
 */
import { onBeforeUnmount, onMounted, ref, watch } from "vue";
import { Pause, Play } from "lucide-vue-next";
import CoverageScene from "./CoverageScene.vue";
import { STORY } from "@/lib/explorables/coverage";

const DURATION = 7000;
const index = ref(0);
const progress = ref(0);
const playing = ref(true);
const visible = ref(false);
const track = ref<HTMLElement | null>(null);

let frame = 0;
let last = 0;
let observer: IntersectionObserver | null = null;
let settle: ReturnType<typeof setTimeout> | undefined;
let programmatic = false;

function tick(now: number) {
  const dt = last ? now - last : 0;
  last = now;
  if (playing.value && visible.value) {
    progress.value += dt / DURATION;
    if (progress.value >= 1) go(index.value + 1);
  }
  frame = requestAnimationFrame(tick);
}

function scrollTo(i: number) {
  const el = track.value;
  const slide = el?.children[i] as HTMLElement | undefined;
  if (!el || !slide) return;
  programmatic = true;
  el.scrollTo({ left: slide.offsetLeft - el.offsetLeft, behavior: "smooth" });
}

function go(i: number) {
  index.value = (i + STORY.length) % STORY.length;
  progress.value = 0;
  scrollTo(index.value);
}

/** After a swipe settles, follow the slide nearest the left edge */
function onScroll() {
  clearTimeout(settle);
  settle = setTimeout(() => {
    const el = track.value;
    if (!el) return;
    if (programmatic) {
      programmatic = false;
      return;
    }
    const slides = [...el.children] as HTMLElement[];
    const nearest = slides.reduce(
      (best, s, i) => (Math.abs(s.offsetLeft - el.offsetLeft - el.scrollLeft) < Math.abs(slides[best].offsetLeft - el.offsetLeft - el.scrollLeft) ? i : best),
      0,
    );
    if (nearest !== index.value) {
      index.value = nearest;
      progress.value = 0;
    }
  }, 120);
}

function toggle() {
  if (!playing.value && progress.value >= 1) progress.value = 0;
  playing.value = !playing.value;
}

onMounted(() => {
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) playing.value = false;
  observer = new IntersectionObserver(([entry]) => (visible.value = entry.isIntersecting), { threshold: 0.4 });
  if (track.value) observer.observe(track.value);
  frame = requestAnimationFrame(tick);
});
onBeforeUnmount(() => {
  cancelAnimationFrame(frame);
  observer?.disconnect();
  clearTimeout(settle);
});
watch(playing, () => (last = 0));
</script>

<template>
  <section class="not-prose my-8" aria-roledescription="carousel" aria-label="Where detection happens" data-test-id="coverage-explorer">
    <div ref="track" class="coverage-track flex snap-x snap-mandatory gap-3 overflow-x-auto pe-[10%] sm:pe-[22%]" @scroll.passive="onScroll">
      <article
        v-for="(s, i) in STORY"
        :key="s.focus"
        class="flex w-[90%] shrink-0 snap-start flex-col rounded-2xl border bg-card p-5 sm:w-[78%] sm:p-6"
        aria-roledescription="slide"
        :aria-label="`${i + 1} of ${STORY.length}`"
        :aria-hidden="i !== index"
      >
        <h3 class="text-lg font-semibold leading-snug sm:text-xl">{{ s.title }}</h3>
        <p class="mt-1.5 max-w-prose text-sm leading-relaxed text-muted-foreground">{{ s.text }}</p>
        <div class="-mx-2 mt-auto pt-4 sm:mx-0 sm:pt-5">
          <CoverageScene :focus="s.focus" />
        </div>
      </article>
    </div>

    <div class="mt-4 flex items-center justify-center gap-2">
      <div class="flex items-center gap-2 rounded-full bg-muted px-3.5 py-2.5">
        <button
          v-for="(s, i) in STORY"
          :key="s.focus"
          type="button"
          class="relative h-2 overflow-hidden rounded-full bg-foreground/20 transition-all duration-500 hover:bg-foreground/35"
          :class="i === index ? 'w-8' : 'w-2'"
          :aria-label="`Slide ${i + 1}: ${s.title}`"
          :aria-current="i === index ? 'true' : undefined"
          @click="go(i)"
        >
          <span v-if="i === index" class="absolute inset-y-0 left-0 rounded-full bg-foreground/70" :style="{ width: `${Math.min(progress, 1) * 100}%` }"></span>
        </button>
      </div>
      <button
        type="button"
        class="grid size-9 place-items-center rounded-full bg-muted text-foreground/80 hover:text-foreground"
        :aria-label="playing ? 'Pause' : 'Play'"
        data-test-id="coverage-play"
        @click="toggle"
      >
        <Pause v-if="playing" class="size-4" fill="currentColor" />
        <Play v-else class="size-4" fill="currentColor" />
      </button>
    </div>
    <p class="sr-only" aria-live="polite">{{ STORY[index].title }}</p>
  </section>
</template>

<style scoped>
.coverage-track {
  scrollbar-width: none;
}
.coverage-track::-webkit-scrollbar {
  display: none;
}
</style>
