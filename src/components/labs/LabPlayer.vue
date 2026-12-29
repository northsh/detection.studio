<script setup lang="ts">
/** A clip with a scrub bar that marks its moments, playback speeds, and a switch that jumps over still stretches. */
import { computed, onBeforeUnmount, ref, useTemplateRef, watch } from "vue";
import { useEventListener, useRafFn } from "@vueuse/core";
import { Maximize, Pause, Play, RotateCcw } from "lucide-vue-next";
import { Checkbox } from "@/components/ui/checkbox";
import { Button } from "@/components/ui/button";
import { clock, filmUrl, posterUrl, skipIdleTo, type LabsClip } from "@/lib/labs";

const props = defineProps<{ test: string; name: string; clip: LabsClip }>();
const time = defineModel<number>("time", { default: 0 });

const video = useTemplateRef<HTMLVideoElement>("video");
const frame = useTemplateRef<HTMLElement>("frame");
const bar = useTemplateRef<HTMLElement>("bar");
const playing = ref(false);
const ended = ref(false);
const failed = ref(false);
const speed = ref(1);
const skipIdle = ref(true);
const skipped = ref(0);
const SPEEDS = [1, 2, 4];
const total = computed(() => props.clip.seconds);
const percent = (seconds: number) => `${Math.min(100, (seconds / total.value) * 100)}%`;
let notice: ReturnType<typeof setTimeout> | undefined;

// timeupdate fires four times a second, too few for a smooth bar
const { pause: stopClock, resume: startClock } = useRafFn(
  () => {
    const v = video.value;
    if (!v) return;
    const to = skipIdle.value && !scrubbing ? skipIdleTo(v.currentTime, props.clip.idle) : null;
    if (to !== null) {
      skipped.value = Math.round(to - v.currentTime);
      v.currentTime = to;
      clearTimeout(notice);
      notice = setTimeout(() => (skipped.value = 0), 1800);
    }
    time.value = v.currentTime;
  },
  { immediate: false },
);

async function toggle() {
  const v = video.value;
  if (!v) return;
  if (!v.paused) return v.pause();
  v.playbackRate = speed.value;
  // The browser rejects play() when something pauses it at once; the button shows the state either way
  await v.play().catch(() => {});
}

function seek(seconds: number) {
  const v = video.value;
  if (!v) return;
  v.currentTime = Math.min(total.value, Math.max(0, seconds));
  time.value = v.currentTime;
  ended.value = false;
}
defineExpose({ seek });

function setSpeed(value: number) {
  speed.value = value;
  if (video.value) video.value.playbackRate = value;
}

function fullscreen() {
  if (document.fullscreenElement) return document.exitFullscreen();
  // Safari on iPhone only shows the video itself full screen
  const v = video.value as (HTMLVideoElement & { webkitEnterFullscreen?: () => void }) | null;
  if (frame.value?.requestFullscreen) return frame.value.requestFullscreen();
  v?.webkitEnterFullscreen?.();
}

let scrubbing = false;
function scrub(e: PointerEvent) {
  const box = bar.value!.getBoundingClientRect();
  seek(((e.clientX - box.left) / box.width) * total.value);
}
function startScrub(e: PointerEvent) {
  scrubbing = true;
  bar.value!.setPointerCapture(e.pointerId);
  scrub(e);
}

function onKey(e: KeyboardEvent) {
  const step = { ArrowLeft: -2, ArrowRight: 2 }[e.key];
  if (step) seek(time.value + step);
  else if (e.key === "Home") seek(0);
  else if (e.key === "End") seek(total.value);
  else return;
  e.preventDefault();
}

// Space plays and pauses, as long as no control has the focus
useEventListener("keydown", (e: KeyboardEvent) => {
  const el = document.activeElement;
  if (e.key !== " " || (el && el !== document.body && el !== video.value)) return;
  e.preventDefault();
  toggle();
});

watch(
  () => props.test,
  () => {
    time.value = 0;
    playing.value = ended.value = failed.value = false;
    skipped.value = 0;
  },
);
onBeforeUnmount(() => clearTimeout(notice));
</script>

<template>
  <div ref="frame" class="flex min-h-0 flex-col overflow-hidden rounded-lg border bg-card" data-test-id="lab-player">
    <div class="relative min-h-0 flex-1 bg-black">
      <!-- The key makes a fresh element per test, so no frame of the last clip shows -->
      <video
        :key="test"
        ref="video"
        class="mx-auto block aspect-[4/3] max-h-[62vh] w-full object-contain [:fullscreen_&]:h-full [:fullscreen_&]:max-h-none"
        :src="filmUrl(clip.file)"
        :poster="posterUrl(clip.file)"
        :aria-label="`Screen recording of ${name}`"
        muted
        playsinline
        preload="metadata"
        @click="toggle"
        @play="
          playing = true;
          ended = false;
          startClock();
        "
        @pause="
          playing = false;
          stopClock();
        "
        @ended="ended = true"
        @timeupdate="time = ($event.target as HTMLVideoElement).currentTime"
        @error="failed = true"
      />
      <button
        v-if="!playing && time === 0 && !failed"
        type="button"
        class="absolute inset-0 m-auto flex size-16 items-center justify-center rounded-full bg-black/70 text-white transition-transform hover:scale-105 focus-visible:ring-3 focus-visible:ring-ring"
        aria-label="Play the clip"
        @click="toggle"
      >
        <Play class="size-7 translate-x-0.5 fill-current" />
      </button>
      <p v-if="skipped" class="absolute left-3 top-3 rounded bg-black/75 px-2 py-1 text-xs text-white" role="status">
        Skipped {{ skipped }} s without movement
      </p>
      <p v-if="failed" class="absolute inset-0 flex items-center justify-center bg-black/80 p-6 text-center text-sm text-white">The clip did not load.</p>
    </div>

    <div class="border-t bg-card px-3 pb-2 pt-3 text-foreground">
      <div
        ref="bar"
        class="relative h-5 cursor-pointer touch-none rounded-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
        role="slider"
        tabindex="0"
        aria-label="Position in the clip"
        :aria-valuemin="0"
        :aria-valuemax="total"
        :aria-valuenow="Math.round(time * 10) / 10"
        :aria-valuetext="`${clock(time)} of ${clock(total)}`"
        @pointerdown="startScrub"
        @pointermove="scrubbing && scrub($event)"
        @pointerup="scrubbing = false"
        @pointercancel="scrubbing = false"
        @keydown="onKey"
      >
        <div class="absolute inset-x-0 top-2 h-1 rounded-full bg-foreground/15" />
        <div
          v-for="[from, to] in clip.idle"
          :key="from"
          class="absolute top-2 h-1 bg-[repeating-linear-gradient(90deg,var(--card)_0_3px,transparent_3px_6px)]"
          :style="{ left: percent(from), width: percent(to - from) }"
        />
        <div class="absolute left-0 top-2 h-1 rounded-full bg-primary" :style="{ width: percent(time) }" />
        <span
          v-for="m in clip.moments"
          :key="m.at"
          class="absolute top-1 h-3 w-0.5 -translate-x-1/2 rounded-full"
          :class="m.at <= time ? 'bg-primary' : 'bg-foreground/50'"
          :style="{ left: percent(m.at) }"
          :title="`${clock(m.at)} ${m.text}`"
        />
        <span
          class="pointer-events-none absolute top-0.5 size-4 -translate-x-1/2 rounded-full border-2 border-card bg-primary"
          :style="{ left: percent(time) }"
        />
      </div>
      <div class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
        <Button variant="ghost" size="icon-sm" :aria-label="playing ? 'Pause' : ended ? 'Play again' : 'Play'" @click="toggle">
          <Pause v-if="playing" class="fill-current" />
          <RotateCcw v-else-if="ended" />
          <Play v-else class="fill-current" />
        </Button>
        <span class="text-xs tabular-nums text-muted-foreground"
          ><span class="text-foreground">{{ clock(time) }}</span> / {{ clock(total) }}</span
        >
        <div class="ml-auto flex items-center gap-3">
          <label v-if="clip.idle.length" class="flex items-center gap-1.5 text-xs text-muted-foreground">
            <Checkbox v-model="skipIdle" /> Skip idle time
          </label>
          <div class="flex" role="group" aria-label="Playback speed">
            <button
              v-for="s in SPEEDS"
              :key="s"
              type="button"
              class="rounded px-2 py-1 text-xs tabular-nums"
              :class="speed === s ? 'bg-accent font-semibold text-foreground' : 'text-muted-foreground hover:text-foreground'"
              :aria-pressed="speed === s"
              @click="setSpeed(s)"
            >
              {{ s }}x
            </button>
          </div>
          <Button variant="ghost" size="icon-sm" aria-label="Full screen" @click="fullscreen"><Maximize /></Button>
        </div>
      </div>
    </div>
  </div>
</template>
