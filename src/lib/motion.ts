/**
 * A short settle when content changes in place (a converted query that the
 * editor updates without remounting): it fades up from a lower opacity.
 * Skipped under reduced motion and where the Web Animations API is missing.
 */
export function settle(el: Element | null | undefined, duration = 220): void {
  if (!el || typeof (el as HTMLElement).animate !== "function") return;
  if (typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  (el as HTMLElement).animate([{ opacity: 0.4 }, { opacity: 1 }], { duration, easing: "cubic-bezier(0.2, 0, 0, 1)" });
}
