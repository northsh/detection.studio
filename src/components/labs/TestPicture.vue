<script setup lang="ts">
/** A picture of a test's film with its length, or its tactic's icon when it has none */
import { computed, ref } from "vue";
import { Play } from "lucide-vue-next";
import RuleGroupIcon from "@/components/sigma/RuleGroupIcon.vue";
import { clock, posterUrl, tacticColor, type LabsTest } from "@/lib/labs";

const props = defineProps<{ test: LabsTest; large?: boolean }>();
/** A new film can be in the store before its picture is */
const missing = ref<string>();
const pictured = computed(() => props.test.film && missing.value !== props.test.film);
</script>

<template>
  <span
    class="relative flex shrink-0 items-center justify-center overflow-hidden bg-muted"
    :style="pictured ? undefined : { backgroundColor: `color-mix(in oklab, ${tacticColor(test.tactics[0])} 12%, var(--card))` }"
  >
    <RuleGroupIcon
      v-if="!pictured"
      :icon="{ kind: 'tactic', name: test.tactics[0] ?? '' }"
      :class="large && 'size-9!'"
      :style="{ color: tacticColor(test.tactics[0]) }"
    />
    <template v-if="test.film && test.seconds">
      <img
        v-if="pictured"
        :src="posterUrl(test.film, !large)"
        alt=""
        loading="lazy"
        decoding="async"
        class="absolute inset-0 size-full object-cover"
        @error="missing = test.film"
      />
      <span v-if="pictured" class="absolute inset-0 flex items-center justify-center" :class="large ? 'bg-black/10' : 'bg-black/25'"
        ><Play class="fill-white text-white drop-shadow" :class="large ? 'size-7' : 'size-4'"
      /></span>
      <span class="absolute right-0 bottom-0 rounded-tl bg-black/80 px-1 text-[10px] leading-4 text-white tabular-nums">{{ clock(test.seconds) }}</span>
    </template>
  </span>
</template>
