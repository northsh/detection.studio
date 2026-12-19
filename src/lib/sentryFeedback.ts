/**
 * Sends a docs page vote to Sentry. A named import keeps the bundler's tree
 * shaking: `import("@sentry/vue")` would keep every export, Replay included.
 */
import { captureFeedback } from "@sentry/vue";

export function sendPageVote(path: string, answer: "yes" | "no") {
  captureFeedback({
    message: `Docs page ${answer === "yes" ? "helpful" : "not helpful"}: ${path}`,
    url: window.location.href,
    source: "docs-page-vote",
    tags: { docs_page: path, helpful: answer },
  });
}
