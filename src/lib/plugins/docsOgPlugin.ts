/**
 * Social preview images for the docs: one 1200x630 PNG per page under
 * src/docs/pages, written at build time to images/og/docs/<page path>.png
 * (see src/lib/ogImage.ts for the URL). Rendered in Node with satori (layout
 * to SVG) and resvg (SVG to PNG), from fonts in node_modules, so the build
 * makes no network requests. In dev the same paths are rendered on request.
 *
 * Rendered cards are cached by content: a PNG is reused while the card's text,
 * this file, the fonts and the logo are unchanged. CI keeps the cache folder
 * between runs (actions/cache in .github/workflows/deploy.yml).
 */
import { createHash } from "crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "fs";
import { fileURLToPath } from "url";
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
  /** ATT&CK technique IDs from the page's `attack:` frontmatter */
  attack?: string[];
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
        const data = (fm ? parseYaml(fm[1]) : {}) as { title?: string; description?: string; attack?: unknown };
        const place = where.get(path) ?? { label: "Docs", accent: PRIMARY };
        const attack = Array.isArray(data.attack) ? data.attack.map(String) : [];
        cards.push({ path, title: plain(data.title ?? path), description: plain(data.description ?? ""), ...place, ...(attack.length ? { attack } : {}) });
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
const PAD = 80;
const INNER = WIDTH - 2 * PAD;
const titleSize = (title: string) => (title.length <= 28 ? 84 : title.length <= 48 ? 70 : 58);

let logoCache: string | undefined;
/** The logomark as a data URL, from public/images */
function logo(): string {
  logoCache ??= `data:image/png;base64,${readFileSync(fileURLToPath(new URL("../../../public/images/logomark_dark.png", import.meta.url))).toString("base64")}`;
  return logoCache;
}

/**
 * The card's depth, as one SVG: a dot grid that fades in toward the right edge,
 * and a wash of the section's colour from the top right corner.
 */
export function backdrop(accent: string): string {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${WIDTH}" height="${HEIGHT}" viewBox="0 0 ${WIDTH} ${HEIGHT}">
<defs>
<pattern id="d" width="28" height="28" patternUnits="userSpaceOnUse"><circle cx="14" cy="14" r="1.6" fill="#34375a"/></pattern>
<linearGradient id="f" x1="0" x2="1" y1="0" y2="0"><stop offset="0.35" stop-color="#fff" stop-opacity="0"/><stop offset="1" stop-color="#fff" stop-opacity="1"/></linearGradient>
<mask id="m"><rect width="${WIDTH}" height="${HEIGHT}" fill="url(#f)"/></mask>
<radialGradient id="g" cx="${WIDTH}" cy="0" r="760" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="${accent}" stop-opacity="0.22"/><stop offset="0.55" stop-color="${accent}" stop-opacity="0.06"/><stop offset="1" stop-color="${accent}" stop-opacity="0"/></radialGradient>
</defs>
<rect width="${WIDTH}" height="${HEIGHT}" fill="${BG}"/>
<rect width="${WIDTH}" height="${HEIGHT}" fill="url(#g)"/>
<rect width="${WIDTH}" height="${HEIGHT}" fill="url(#d)" mask="url(#m)"/>
</svg>`;
  return `data:image/svg+xml;base64,${Buffer.from(svg).toString("base64")}`;
}

const img = (src: string, size: number): Node => ({ type: "img", props: { src, width: size, height: size, style: { width: size, height: size } } });

export function cardTree(card: OgCard): Node {
  const url = `detection.studio/docs${card.path ? `/${card.path}` : ""}`;
  return h(
    "div",
    {
      width: WIDTH,
      height: HEIGHT,
      display: "flex",
      flexDirection: "column",
      backgroundColor: BG,
      padding: `64px ${PAD}px 0`,
      fontFamily: "DM Sans",
      color: FG,
    },
    [
      // Positioned elements paint above in-flow ones, so the text below is positioned too
      {
        type: "img",
        props: { src: backdrop(card.accent), width: WIDTH, height: HEIGHT, style: { position: "absolute", left: 0, top: 0, width: WIDTH, height: HEIGHT } },
      },
      // The section's colour along the top edge
      h("div", { display: "flex", position: "absolute", left: 0, top: 0, width: WIDTH, height: 6, backgroundColor: card.accent }),
      // Brand, then where the page sits in the handbook
      h("div", { display: "flex", position: "relative", alignItems: "center", width: INNER, fontSize: 26, fontWeight: 500 }, [
        img(logo(), 40),
        h("span", { marginLeft: 16, color: FG, fontWeight: 600, letterSpacing: "-0.01em" }, "detection"),
        h("span", { color: DIM, fontWeight: 600, letterSpacing: "-0.01em" }, ".studio"),
        h("span", { marginLeft: 20, paddingLeft: 20, borderLeft: `2px solid ${BORDER}`, color: MUTED }, "Handbook"),
        h(
          "span",
          { marginLeft: "auto", color: card.accent, fontWeight: 500, maxWidth: 520, overflow: "hidden", whiteSpace: "nowrap", textOverflow: "ellipsis" },
          card.label === card.title ? "Docs" : card.label,
        ),
      ]),
      h(
        "div",
        {
          display: "block",
          position: "relative",
          width: INNER - 40,
          marginTop: 64,
          fontSize: titleSize(card.title),
          fontWeight: 600,
          lineHeight: 1.06,
          letterSpacing: "-0.025em",
          lineClamp: 3,
        },
        card.title,
      ),
      card.description
        ? h(
            "div",
            { display: "block", position: "relative", width: INNER - 120, marginTop: 28, fontSize: 30, lineHeight: 1.4, color: MUTED, lineClamp: 3 },
            card.description,
          )
        : h("div", { display: "flex" }),
      // Pinned to the bottom: a flex spacer pushes it past the edge in satori
      h(
        "div",
        {
          display: "flex",
          alignItems: "center",
          position: "absolute",
          left: PAD,
          bottom: 52,
          width: INNER,
          paddingTop: 24,
          borderTop: `1px solid ${BORDER}`,
          fontSize: 24,
          color: DIM,
        },
        [
          h("span", { display: "flex" }, url),
          card.attack?.length
            ? h(
                "span",
                { display: "flex", marginLeft: "auto", color: MUTED, fontWeight: 500, letterSpacing: "0.02em" },
                `ATT&CK ${card.attack.slice(0, 3).join(", ")}`,
              )
            : h("span", { display: "flex" }),
        ],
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

let designCache: string | undefined;
/** Everything besides the card's text that changes the picture: this file, the fonts and the logo. */
function design(): string {
  if (designCache) return designCache;
  const hash = createHash("sha256").update(readFileSync(fileURLToPath(import.meta.url)));
  for (const font of loadFonts()) hash.update(font.data);
  designCache = hash.update(logo()).digest("hex");
  return designCache;
}

/** The cache file name for a card: a hash of its content and the design. */
export const cacheKey = (card: OgCard) => createHash("sha256").update(design()).update(JSON.stringify(card)).digest("hex").slice(0, 24) + ".png";

/**
 * Renders every page's card, a few at a time, reusing cached PNGs from cacheDir.
 * Returns the files as [output path, PNG] and how many were rendered afresh.
 * Cache files no card uses any more are deleted, so the folder stays the site's size.
 */
export async function renderAllOgImages(pagesDir: string, navFile: string, cacheDir?: string, concurrency = 8) {
  const cards = collectCards(pagesDir, readNav(readFileSync(navFile, "utf8")));
  const fonts = loadFonts();
  if (cacheDir) mkdirSync(cacheDir, { recursive: true });
  const out: [string, Buffer][] = [];
  const used = new Set<string>();
  let rendered = 0;
  let next = 0;
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      while (next < cards.length) {
        const card = cards[next++];
        const key = cacheKey(card);
        used.add(key);
        const cached = cacheDir && join(cacheDir, key);
        let png: Buffer;
        if (cached && existsSync(cached)) png = readFileSync(cached);
        else {
          png = await renderOgImage(card, fonts);
          rendered++;
          if (cached) writeFileSync(cached, png);
        }
        out.push([ogImageFile(card.path), png]);
      }
    }),
  );
  if (cacheDir) for (const file of readdirSync(cacheDir)) if (!used.has(file)) rmSync(join(cacheDir, file), { force: true });
  return { files: out, rendered };
}

/** Vite plugin: emits the PNGs into the client build, and renders them on request in dev. */
export default function docsOgPlugin(opts: { pagesDir: string; navFile: string; cacheDir?: string }): Plugin {
  let ssr = false;
  return {
    name: "docs-og-images",
    configResolved(config) {
      ssr = !!config.build.ssr;
    },
    async generateBundle() {
      if (ssr) return;
      const started = performance.now();
      const { files, rendered } = await renderAllOgImages(opts.pagesDir, opts.navFile, opts.cacheDir);
      for (const [fileName, source] of files) this.emitFile({ type: "asset", fileName, source });
      this.info(
        `${files.length} social preview images (${rendered} rendered, ${files.length - rendered} cached) in ${Math.round(performance.now() - started)} ms`,
      );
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
