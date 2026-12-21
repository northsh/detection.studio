import type { Directive } from "vue";

type Box = Pick<HTMLElement, "scrollLeft" | "scrollTop" | "scrollWidth" | "scrollHeight" | "clientWidth" | "clientHeight">;

/** The edges of a scroll box with content hidden past them. */
export function hiddenEdges(box: Box): string[] {
  const maxX = box.scrollWidth - box.clientWidth;
  const maxY = box.scrollHeight - box.clientHeight;
  const edges: string[] = [];
  if (maxX > 1 && box.scrollLeft > 1) edges.push("start");
  if (maxX > 1 && box.scrollLeft < maxX - 1) edges.push("end");
  if (maxY > 1 && box.scrollTop < maxY - 1) edges.push("bottom");
  return edges;
}

const cleanups = new WeakMap<HTMLElement, () => void>();

/**
 * `v-edge-fade`: sets `data-fade` on the element to the edges with hidden
 * content ("start end bottom"), for a CSS mask to fade. It reads the element
 * itself, or the code editor inside it when that is what scrolls.
 */
export const vEdgeFade: Directive<HTMLElement> = {
  mounted(el) {
    const update = () => {
      const boxes = [el, ...el.querySelectorAll<HTMLElement>(".prism-code-editor")];
      const edges = new Set(boxes.flatMap(hiddenEdges));
      const value = [...edges].join(" ");
      if (el.dataset.fade !== value) el.dataset.fade = value;
    };
    // The editor's content grows without the pane changing size: watch its boxes too
    const resize = new ResizeObserver(update);
    const watchBoxes = () => {
      resize.disconnect();
      resize.observe(el);
      for (const child of el.querySelectorAll(".prism-code-editor, .prism-code-editor > *")) resize.observe(child);
    };
    let frame = 0;
    const mutate = new MutationObserver(() => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        watchBoxes();
        update();
      });
    });
    mutate.observe(el, { childList: true, subtree: true, characterData: true });
    el.addEventListener("scroll", update, { capture: true, passive: true });
    watchBoxes();
    update();
    void document.fonts?.ready.then(update);
    cleanups.set(el, () => {
      cancelAnimationFrame(frame);
      resize.disconnect();
      mutate.disconnect();
      el.removeEventListener("scroll", update, { capture: true });
    });
  },
  unmounted(el) {
    cleanups.get(el)?.();
    cleanups.delete(el);
  },
};
