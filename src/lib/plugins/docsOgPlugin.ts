/**
 * Social preview images for the docs: one 1200x630 PNG per page under
 * src/docs/pages, written at build time to images/og/docs/<page path>.png
 * (see src/lib/ogImage.ts for the URL). Rendered in Node with satori (layout
 * to SVG) and resvg (SVG to PNG), from fonts in node_modules, so the build
 * makes no network requests. In dev the same paths are rendered on request.
 */
import { readdirSync, readFileSync } from "fs";
import { createRequire } from "module";
import { join, relative, sep } from "path";
import type { Plugin } from "vite";
import satori from "satori";
import { Resvg } from "@resvg/resvg-js";
import { parse as parseYaml } from "yaml";
import { OG_IMAGE_DIR, ogImageFile } from "../ogImage.ts";

export interface OgCard {
  /** Page path as routed under /docs ("" is the docs home) */
  path: string;
  title: string;
  description: string;
  /** Section and group from src/docs/nav.ts, e.g. "Digging deeper / Execution" */
  label: string;
  /** The group's accent colour, as a hex colour */
  accent: string;
}

interface NavGroupLite {
  section?: string;
  title: string;
  accent?: string;
  pages: string[];
  /** Pages listed straight under the section heading */
  flat?: boolean;
  /** The group's parent article */
  page?: string;
}

const WIDTH = 1200;
const HEIGHT = 630;
// The dark theme in src/assets/index.css, converted from OKLCH
const BG = "#06060f";
const FG = "#f7f8fe";
const MUTED = "#9b9db1";
const DIM = "#707289";
const BORDER = "#1a1b2e";
const PRIMARY = "#9598f5";

/**
 * NAV from src/docs/nav.ts, read as text: nav.ts imports Vite virtual modules,
 * so Node cannot import it. The array literal is plain JavaScript.
 */
export function readNav(navSource: string): NavGroupLite[] {
  const start = navSource.search(/export const NAV\b[^=]*=\s*\[/);
  if (start < 0) throw new Error("docs-og: NAV not found in nav.ts");
  const open = navSource.indexOf("[", navSource.indexOf("=", start));
  const end = navSource.indexOf("\n];", open);
  if (end < 0) throw new Error("docs-og: end of NAV not found in nav.ts");
  return new Function(`return ${navSource.slice(open, end + 2)}`)() as NavGroupLite[];
}

/** "deeper/encoded.md" → "deeper/encoded"; "splunk/index.md" → "splunk"; "index.md" → "". */
export const pagePathForFile = (file: string) =>
  file
    .split(sep)
    .join("/")
    .replace(/\.md$/, "")
    .replace(/(^|\/)index$/, "");

const plain = (s: string) =>
  s
    .replace(/`([^`]*)`/g, "$1")
    .replace(/\*\*|__/g, "")
    .replace(/\s+/g, " ")
    .trim();

/** Mixes a hex colour toward white until it reads on the background (contrast 4.5 or more). */
export function readableAccent(hex: string): string {
  const rgb = (h: string) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16));
  const lum = (c: number[]) => {
    const [r, g, b] = c.map((v) => {
      const x = v / 255;
      return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const bg = lum(rgb(BG));
  let c = rgb(/^#[0-9a-f]{6}$/i.test(hex) ? hex : PRIMARY);
  for (let i = 0; i < 20 && (lum(c) + 0.05) / (bg + 0.05) < 4.5; i++) c = c.map((v) => Math.round(v + (255 - v) * 0.1));
  return `#${c.map((v) => v.toString(16).padStart(2, "0")).join("")}`;
}

/** One card per markdown page, with its nav section, group and accent. */
export function collectCards(pagesDir: string, nav: NavGroupLite[]): OgCard[] {
  let section: string | undefined;
  const where = new Map<string, { label: string; accent: string }>();
  for (const group of nav) {
    section = group.section ?? section;
    const label = group.flat ? (section ?? group.title) : section && section !== group.title ? `${section} / ${group.title}` : group.title;
    const accent = readableAccent(group.accent ?? PRIMARY);
    for (const page of group.page !== undefined ? [group.page, ...group.pages] : group.pages) where.set(page, { label, accent });
  }
  const cards: OgCard[] = [];
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".md")) {
        const path = pagePathForFile(relative(pagesDir, full));
        const fm = readFileSync(full, "utf8").match(/^---\r?\n([\s\S]*?)\r?\n---/);
        const data = (fm ? parseYaml(fm[1]) : {}) as { title?: string; description?: string };
        const place = where.get(path) ?? { label: "Docs", accent: PRIMARY };
        cards.push({ path, title: plain(data.title ?? path), description: plain(data.description ?? ""), ...place });
      }
    }
  };
  walk(pagesDir);
  return cards.sort((a, b) => a.path.localeCompare(b.path));
}

type Font = { name: string; data: Buffer; weight: 400 | 500 | 600; style: "normal" };
let fontCache: Font[] | undefined;

/** DM Sans (latin and latin-ext) from @fontsource/dm-sans: woff, which satori reads. */
export function loadFonts(): Font[] {
  if (fontCache) return fontCache;
  const require = createRequire(import.meta.url);
  const dir = join(require.resolve("@fontsource/dm-sans/package.json"), "..", "files");
  fontCache = (["latin", "latin-ext"] as const).flatMap((subset) =>
    ([400, 500, 600] as const).map((weight) => ({
      name: "DM Sans",
      data: readFileSync(join(dir, `dm-sans-${subset}-${weight}-normal.woff`)),
      weight,
      style: "normal" as const,
    })),
  );
  return fontCache;
}

type Node = { type: string; props: Record<string, unknown> & { style?: Record<string, unknown> } };
const h = (type: string, style: Record<string, unknown>, children?: unknown): Node => ({
  type,
  props: { style, children },
});

/** Title size steps down with length so titles up to about 70 characters fit on two or three lines. */
const INNER = WIDTH - 160;
const titleSize = (title: string) => (title.length <= 28 ? 80 : title.length <= 48 ? 68 : 58);

export function cardTree(card: OgCard): Node {
  return h(
    "div",
    {
      width: WIDTH,
      height: HEIGHT,
      display: "flex",
      flexDirection: "column",
      backgroundColor: BG,
      padding: "72px 80px 0",
      fontFamily: "DM Sans",
      color: FG,
    },
    [
      h("div", { display: "flex", width: INNER, fontSize: 28, fontWeight: 500, color: card.accent }, card.label === card.title ? "Docs" : card.label),
      h(
        "div",
        {
          display: "block",
          width: INNER,
          marginTop: 28,
          fontSize: titleSize(card.title),
          fontWeight: 600,
          lineHeight: 1.08,
          letterSpacing: "-0.02em",
          lineClamp: 3,
        },
        card.title,
      ),
      card.description
        ? h("div", { display: "block", width: INNER, marginTop: 28, fontSize: 30, lineHeight: 1.4, color: MUTED, lineClamp: 3 }, card.description)
        : h("div", { display: "flex" }),
      // Pinned to the bottom: a flex spacer pushes it past the edge in satori
      h(
        "div",
        {
          display: "flex",
          position: "absolute",
          left: 80,
          bottom: 56,
          width: INNER,
          paddingTop: 28,
          borderTop: `1px solid ${BORDER}`,
          fontSize: 30,
          fontWeight: 600,
          letterSpacing: "-0.01em",
        },
        [h("span", { color: FG }, "detection"), h("span", { color: DIM }, ".studio")],
      ),
    ],
  );
}

export async function renderOgImage(card: OgCard, fonts = loadFonts()): Promise<Buffer> {
  // satori's types want a ReactNode; a plain { type, props } tree is what it walks
  const svg = await satori(cardTree(card) as unknown as Parameters<typeof satori>[0], {
    width: WIDTH,
    height: HEIGHT,
    fonts,
  });
  return new Resvg(svg, { fitTo: { mode: "width", value: WIDTH } }).render().asPng();
}

/** Renders every page's card, a few at a time. Returns the files as [output path, PNG]. */
export async function renderAllOgImages(pagesDir: string, navFile: string, concurrency = 8) {
  const cards = collectCards(pagesDir, readNav(readFileSync(navFile, "utf8")));
  const fonts = loadFonts();
  const out: [string, Buffer][] = [];
  let next = 0;
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (next < cards.length) {
        const card = cards[next++];
        out.push([ogImageFile(card.path), await renderOgImage(card, fonts)]);
      }
    }),
  );
  return out;
}

/** Vite plugin: emits the PNGs into the client build, and renders them on request in dev. */
export default function docsOgPlugin(opts: { pagesDir: string; navFile: string }): Plugin {
  let ssr = false;
  return {
    name: "docs-og-images",
    configResolved(config) {
      ssr = !!config.build.ssr;
    },
    async generateBundle() {
      if (ssr) return;
      const started = performance.now();
      const files = await renderAllOgImages(opts.pagesDir, opts.navFile);
      for (const [fileName, source] of files) this.emitFile({ type: "asset", fileName, source });
      this.info(`${files.length} social preview images in ${Math.round(performance.now() - started)} ms`);
    },
    configureServer(server) {
      const prefix = `/${OG_IMAGE_DIR}/`;
      server.middlewares.use(async (req, res, next) => {
        const url = (req.url ?? "").split("?")[0].replace(server.config.base.replace(/\/$/, ""), "");
        if (!url.startsWith(prefix) || !url.endsWith(".png")) return next();
        const path = url.slice(prefix.length, -4).replace(/^index$/, "");
        const card = collectCards(opts.pagesDir, readNav(readFileSync(opts.navFile, "utf8"))).find((c) => c.path === path);
        if (!card) return next();
        res.setHeader("Content-Type", "image/png");
        res.end(await renderOgImage(card));
      });
    },
  };
}
