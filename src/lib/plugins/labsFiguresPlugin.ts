/** `virtual:labs-figures`: what the Labs diagrams in the docs draw, worked out from public/labs (src/docs/labsFigures.ts) */
import type { Plugin } from "vite";
import { labsFigures } from "../../docs/labsFigures.ts";

const ID = "virtual:labs-figures";

export function labsFiguresPlugin(): Plugin {
  return {
    name: "labs-figures",
    resolveId: (id) => (id === ID ? `\0${ID}` : undefined),
    load(id) {
      if (id !== `\0${ID}`) return;
      const { order, tactics, volumes } = labsFigures();
      return `export default ${JSON.stringify({ order, tactics, volumes })};`;
    },
  };
}
