/**
 * Renders docs social preview images without a build, to check the design.
 *   bun scripts/og-samples.ts <out dir> [page path ...]   (default: three sample pages)
 *   bun scripts/og-samples.ts <out dir> --all              (every page, timed)
 */
import { mkdirSync, readFileSync, writeFileSync } from "fs";
import { dirname, join } from "path";
import { collectCards, readNav, renderAllOgImages, renderOgImage } from "../src/lib/plugins/docsOgPlugin.ts";

const [outDir = "og-samples", ...args] = process.argv.slice(2);
const pagesDir = "src/docs/pages";
const navFile = "src/docs/nav.ts";
const write = (file: string, png: Buffer) => {
  mkdirSync(dirname(join(outDir, file)), { recursive: true });
  writeFileSync(join(outDir, file), png);
};

const started = performance.now();
if (args[0] === "--all") {
  const files = await renderAllOgImages(pagesDir, navFile);
  for (const [file, png] of files) write(file, png);
  console.log(`${files.length} images in ${Math.round(performance.now() - started)} ms`);
} else {
  const wanted = args.length ? args : ["", "deeper/kubernetes-exec", "splunk"];
  const cards = collectCards(pagesDir, readNav(readFileSync(navFile, "utf8")));
  for (const path of wanted) {
    const card = cards.find((c) => c.path === path);
    if (!card) throw new Error(`No page at ${path}`);
    const name = `${path.replace(/\//g, "_") || "index"}.png`;
    write(name, await renderOgImage(card));
    console.log(join(outDir, name), card.title.length, "chars");
  }
  console.log(`${wanted.length} images in ${Math.round(performance.now() - started)} ms`);
}
