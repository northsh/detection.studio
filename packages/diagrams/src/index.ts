/** Path diagrams for the docs: a layout engine, its invariant checks and the Vue renderer. */
import type { App } from "vue";
import Flow from "./Flow.vue";
import { ICONS, type IconResolver } from "./icons";

export * from "./core";
export { Flow };
export { ETL_GLYPHS, ICONS, KIND_ICONS, type DiagramIcon, type IconResolver } from "./icons";

/** Registers <Flow> and the site's icon set */
export function createDiagrams(options: { icon: IconResolver }) {
  return {
    install(app: App) {
      app.provide(ICONS, options.icon);
      app.component("Flow", Flow);
    },
  };
}
