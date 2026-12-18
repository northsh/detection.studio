<script setup lang="ts">
/**
 * The Prologue's opening picture. One drawing animates from idea to idea:
 * the organisation's hosts and services, the part the SIEM receives, the
 * slices rules match, and an attack path through them. It plays on its own,
 * with a progress bar in the active indicator, until the reader pauses it.
 * Tapping an indicator or swiping the picture moves between ideas. Reduced
 * motion starts it paused.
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
const root = ref<HTMLElement | null>(null);

let frame = 0;
let last = 0;
let observer: IntersectionObserver | null = null;

function tick(now: number) {
  const dt = last ? now - last : 0;
  last = now;
  if (playing.value && visible.value) {
    progress.value += dt / DURATION;
    if (progress.value >= 1) go(index.value + 1);
  }
  frame = requestAnimationFrame(tick);
}

function go(i: number) {
  index.value = (i + STORY.length) % STORY.length;
  progress.value = 0;
}

function toggle() {
  playing.value = !playing.value;
}

/** A horizontal swipe on the picture steps forward or back */
let startX = 0;
let startY = 0;
function onTouchStart(e: TouchEvent) {
  startX = e.touches[0].clientX;
  startY = e.touches[0].clientY;
}
function onTouchEnd(e: TouchEvent) {
  const dx = e.changedTouches[0].clientX - startX;
  const dy = e.changedTouches[0].clientY - startY;
  if (Math.abs(dx) > 40 && Math.abs(dx) > Math.abs(dy)) go(index.value + (dx < 0 ? 1 : -1));
}

onMounted(() => {
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) playing.value = false;
  observer = new IntersectionObserver(([entry]) => (visible.value = entry.isIntersecting), { threshold: 0.4 });
  if (root.value) observer.observe(root.value);
  frame = requestAnimationFrame(tick);
});
onBeforeUnmount(() => {
  cancelAnimationFrame(frame);
  observer?.disconnect();
});
watch(playing, () => (last = 0));
</script>

<template>
  <section ref="root" class="not-prose my-8" aria-roledescription="carousel" aria-label="Where detection happens" data-test-id="coverage-explorer">
    <div class="rounded-2xl border bg-card p-5 sm:p-7" @touchstart.passive="onTouchStart" @touchend.passive="onTouchEnd">
      <div class="relative min-h-[8.5rem] sm:min-h-[6.5rem]">
        <Transition name="story" mode="out-in">
          <div :key="index" aria-live="polite">
            <h3 class="text-lg font-semibold leading-snug sm:text-xl">{{ STORY[index].title }}</h3>
            <p class="mt-1.5 max-w-prose text-sm leading-relaxed text-muted-foreground">{{ STORY[index].text }}</p>
          </div>
        </Transition>
      </div>
      <div class="-mx-2 mt-4 sm:mx-0 sm:mt-5">
        <CoverageScene :focus="STORY[index].focus" />
      </div>
    </div>

    <div class="mt-4 flex items-center justify-center gap-2">
      <div class="flex items-center gap-2 rounded-full bg-muted px-3.5 py-2.5">
        <button
          v-for="(s, i) in STORY"
          :key="s.focus"
          type="button"
          class="relative h-2 overflow-hidden rounded-full bg-foreground/20 transition-all duration-500 hover:bg-foreground/35"
          :class="i === index ? 'w-8' : 'w-2'"
          :aria-label="`${i + 1} of ${STORY.length}: ${s.title}`"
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
  </section>
</template>

<style scoped>
.story-enter-active,
.story-leave-active {
  transition:
    opacity 350ms ease,
    transform 350ms ease;
}
.story-enter-from {
  opacity: 0;
  transform: translateY(6px);
}
.story-leave-to {
  opacity: 0;
  transform: translateY(-6px);
}
</style>
