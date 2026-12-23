/** Opens Sentry's feedback form, which stays out of the entry chunk until it is needed */
export async function reportBug() {
  const { openFeedback } = await import("@/lib/sentryLazy");
  await openFeedback();
}
