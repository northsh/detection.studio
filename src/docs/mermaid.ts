/**
 * ```mermaid fences as drawings: rendered to SVG when a page is compiled, so a reader downloads no
 * diagram library. Colours and type come from `.docs-mermaid` in src/assets/docs.css. The markdown copies
 * of the docs keep the fence.
 */
import { createHash } from "node:crypto";
import { renderMermaidSVG } from "beautiful-mermaid";

const escape = (text: string) => text.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

export function renderMermaid(source: string, title: string): string {
  if (!title) throw new Error(`A mermaid fence needs a title, as in \`\`\`mermaid [Title]: ${source.slice(0, 60)}`);
  const id = `mm-${createHash("sha256").update(source).digest("hex").slice(0, 8)}`;
  const svg = renderMermaidSVG(source, { padding: 8, nodeSpacing: 28, layerSpacing: 44 })
    // Its stylesheet loads a web font, and Vue refuses <style> in a template
    .replace(/<style>[\s\S]*?<\/style>/, "")
    .replace(/(<svg[^>]*?) style="[^"]*"/, `$1 role="img" aria-label="${escape(title)}"`)
    // Marker names repeat in every drawing of a page
    .replace(/<marker id="/g, `<marker id="${id}-`)
    .replace(/url\(#/g, `url(#${id}-`);
  const caption = `<figcaption>${escape(title)}</figcaption>`;
  return `<figure class="docs-mermaid not-prose" v-pre>${caption}<div class="docs-mermaid-scroll" tabindex="0" role="group" aria-label="${escape(title)}">${svg}</div></figure>\n`;
}
