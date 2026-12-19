/**
 * Sentry integrations the first paint does not need. main.ts imports this
 * module dynamically once the page is idle, so Replay and Feedback (about
 * 170 KB minified) stay out of the entry chunk.
 */
import { addIntegration, feedbackIntegration, replayIntegration } from "@sentry/vue";

export function addDeferredIntegrations() {
  addIntegration(
    replayIntegration({
      maskAllText: false,
      blockAllMedia: false,
    }),
  );
  addIntegration(
    feedbackIntegration({
      colorScheme: "dark",
    }),
  );
}
