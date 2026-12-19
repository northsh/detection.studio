<script setup lang="ts">
/**
 * "Was this page helpful?" at the end of a docs page. A vote goes to Sentry
 * as user feedback tagged with the page path; Sentry loads on the click.
 */
import { ref, watch } from "vue";

const props = defineProps<{ path: string }>();

const sent = ref<"yes" | "no" | null>(null);

// A new page asks again
watch(
  () => props.path,
  () => (sent.value = null),
);

async function vote(answer: "yes" | "no") {
  sent.value = answer;
  try {
    const { sendPageVote } = await import("@/lib/sentryFeedback");
    sendPageVote(props.path, answer);
  } catch {
    // Feedback is best effort: a blocked Sentry request is not the reader's problem
  }
}
</script>

<template>
  <div class="not-prose mt-12 flex flex-wrap items-center gap-3 border-t pt-6 text-sm text-muted-foreground">
    <template v-if="!sent">
      <span id="page-feedback-label">Was this page helpful?</span>
      <div class="flex gap-2" role="group" aria-labelledby="page-feedback-label">
        <button
          type="button"
          class="rounded-md border px-3 py-1 font-medium text-foreground hover:bg-accent focus-visible:outline-2 focus-visible:outline-ring"
          @click="vote('yes')"
        >
          Yes
        </button>
        <button
          type="button"
          class="rounded-md border px-3 py-1 font-medium text-foreground hover:bg-accent focus-visible:outline-2 focus-visible:outline-ring"
          @click="vote('no')"
        >
          No
        </button>
      </div>
    </template>
    <p v-else role="status">
      Thanks for the feedback.
      <template v-if="sent === 'no'">
        To say what was missing, open an issue on
        <a
          class="underline underline-offset-2 hover:text-foreground"
          href="https://github.com/northsh/detection.studio/issues/new"
          target="_blank"
          rel="noopener"
          >GitHub</a
        >.
      </template>
    </p>
  </div>
</template>
