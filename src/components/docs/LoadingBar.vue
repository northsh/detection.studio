<script setup lang="ts">
/**
 * A thin bar along the top edge while a docs navigation is slow.
 * It shows only after 120 ms, creeps towards 85 %, then fills and fades on afterEach or error.
 */
import { onBeforeUnmount, onMounted, ref } from "vue";
import { useRouter } from "vue-router";

const SHOW_AFTER_MS = 120;

const router = useRouter();
const visible = ref(false);
const progress = ref(0);
const finishing = ref(false);
let showTimer: ReturnType<typeof setTimeout> | undefined;
let hideTimer: ReturnType<typeof setTimeout> | undefined;

function start() {
  clearTimeout(showTimer);
  clearTimeout(hideTimer);
  if (visible.value) return;
  showTimer = setTimeout(() => {
    finishing.value = false;
    progress.value = 0;
    visible.value = true;
    // Two frames so the bar paints at 0 before the creep transition starts
    requestAnimationFrame(() => requestAnimationFrame(() => (progress.value = 0.85)));
  }, SHOW_AFTER_MS);
}

function done() {
  clearTimeout(showTimer);
  if (!visible.value) return;
  finishing.value = true;
  progress.value = 1;
  hideTimer = setTimeout(() => (visible.value = false), 400);
}

const removers: (() => void)[] = [];
onMounted(() => {
  removers.push(
    router.beforeEach((to, from) => {
      if (to.path !== from.path) start();
    }),
    router.afterEach(done),
    router.onError(done),
  );
});
onBeforeUnmount(() => {
  removers.forEach((remove) => remove());
  clearTimeout(showTimer);
  clearTimeout(hideTimer);
});
</script>

<template>
  <div
    v-if="visible"
    aria-hidden="true"
    class="pointer-events-none fixed inset-x-0 top-0 z-50 h-0.5 origin-left bg-primary motion-reduce:transition-none"
    :class="
      finishing ? 'opacity-0 [transition:transform_200ms_ease-out,opacity_200ms_ease-out_200ms]' : '[transition:transform_6s_cubic-bezier(0.1,0.7,0.2,1)]'
    "
    :style="{ transform: `scaleX(${progress})` }"
    data-test-id="docs-loading-bar"
  ></div>
</template>
