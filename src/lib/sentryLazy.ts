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
      // On a phone the floating button covers the Studio's panes and the docs text
      autoInject: !window.matchMedia("(max-width: 639px)").matches,
    }),
  );
}
