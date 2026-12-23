/**
 * A green glow around the edges of the window, for a solved exercise. The
 * styles are `.solved-glow` in docs.css. One at a time.
 */
export function celebrate(): void {
  if (document.querySelector(".solved-glow")) return;
  const glow = document.createElement("div");
  glow.className = "solved-glow";
  glow.setAttribute("aria-hidden", "true");
  glow.addEventListener("animationend", (event) => event.target === glow && glow.remove());
  document.body.append(glow);
}
