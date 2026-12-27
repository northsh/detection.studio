<script setup lang="ts">
/** A pane of the workbench: a title bar with its own icon and colour, and the pane in use is lit */
import { computed, type Component } from "vue";
import { PhCornersIn, PhCornersOut, PhX } from "@phosphor-icons/vue";
import { usePhone } from "@/composables/usePhone";
import { maximise, workbench, type PaneId } from "@/composables/useWorkbench";

const props = defineProps<{
  id: PaneId;
  title: string;
  icon: Component;
  /** Offers to fill the window with this pane */
  canMaximise?: boolean;
  closable?: boolean;
}>();
const emit = defineEmits<{ close: [] }>();

const isPhone = usePhone();
/** On a phone these are tabs of the Studio: the tab carries the name, and closing them means nothing */
const TABBED: PaneId[] = ["editor", "output", "data", "problems", "inspector"];
const asTab = computed(() => isPhone.value && TABBED.includes(props.id));
</script>

<template>
  <section
    class="pane"
    :data-pane="id"
    :data-active="workbench.active === id ? '' : undefined"
    :data-maximised="workbench.maximised === id ? '' : undefined"
    :aria-label="title"
    @pointerdown.capture="workbench.active = id"
    @focusin="workbench.active = id"
  >
    <header v-if="!asTab || $slots.bar || $slots.actions" class="pane-bar" @dblclick.self="canMaximise && maximise(id)">
      <component :is="icon" weight="duotone" class="pane-icon" aria-hidden="true" />
      <h2 :class="asTab && 'sr-only'" @dblclick="canMaximise && maximise(id)">{{ title }}</h2>
      <slot name="bar" />
      <div class="ml-auto flex shrink-0 items-center">
        <slot name="actions" />
        <button
          v-if="canMaximise && !isPhone"
          type="button"
          class="pane-button"
          :title="workbench.maximised === id ? 'Restore' : 'Fill the window'"
          :aria-label="workbench.maximised === id ? `Restore ${title}` : `Fill the window with ${title}`"
          @click="maximise(id)"
        >
          <PhCornersIn v-if="workbench.maximised === id" /><PhCornersOut v-else />
        </button>
        <button v-if="closable && !asTab" type="button" class="pane-button" title="Close" :aria-label="`Close ${title}`" @click="emit('close')">
          <PhX />
        </button>
      </div>
    </header>
    <div class="flex min-h-0 min-w-0 flex-1 flex-col"><slot /></div>
  </section>
</template>
