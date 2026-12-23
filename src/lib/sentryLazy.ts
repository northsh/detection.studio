/**
 * Sentry integrations the first paint does not need. main.ts imports this
 * module dynamically once the page is idle, so Replay and Feedback (about
 * 170 KB minified) stay out of the entry chunk.
 */
import { addIntegration, feedbackIntegration, getFeedback, replayIntegration } from "@sentry/vue";

let added = false;

export function addDeferredIntegrations() {
  if (added) return;
  added = true;
  addIntegration(
    replayIntegration({
      maskAllText: false,
      blockAllMedia: false,
    }),
  );
  addIntegration(
    feedbackIntegration({
      colorScheme: "dark",
      // The floating button covered the Studio's panes; the sidebars open the form instead
      autoInject: false,
    }),
  );
}

export async function openFeedback() {
  // The sidebar can be clicked before the idle callback has run
  addDeferredIntegrations();
  const form = await getFeedback()?.createForm({
    onFormClose: () => form?.removeFromDom(),
    onFormSubmitted: () => form?.removeFromDom(),
  });
  form?.appendToDom();
  form?.open();
}
