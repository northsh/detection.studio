<script setup lang="ts">
/**
 * A term with a short note that opens on hover, focus or tap. In markdown:
 * <Term note="A separate product.">Splunk Enterprise Security</Term>. The note
 * is also in the page for screen readers, so it can't hold anything vital only
 * to people with a mouse.
 */
import { ref, useId } from "vue";
import { HoverCardContent, HoverCardPortal, HoverCardRoot, HoverCardTrigger } from "reka-ui";

defineProps<{ note: string }>();
const open = ref(false);
const id = useId();
</script>

<template>
  <HoverCardRoot v-model:open="open" :open-delay="150" :close-delay="100">
    <HoverCardTrigger as-child>
      <button
        type="button"
        class="cursor-help rounded-sm underline decoration-muted-foreground decoration-dotted underline-offset-4 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
        :aria-describedby="id"
        @click="open = !open"
      >
        <slot />
      </button>
    </HoverCardTrigger>
    <span :id="id" class="sr-only">{{ note }}</span>
    <HoverCardPortal>
      <HoverCardContent
        :side-offset="6"
        :collision-padding="12"
        class="z-50 w-72 max-w-[calc(100vw-1.5rem)] rounded-lg border bg-popover p-3 text-sm text-pretty text-popover-foreground shadow-md outline-hidden data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:animate-in data-[state=open]:fade-in-0"
      >
        {{ note }}
      </HoverCardContent>
    </HoverCardPortal>
  </HoverCardRoot>
</template>
