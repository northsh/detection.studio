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
import { extractLiveBlocks } from "../docsExamples.ts";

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
  /** Platform logos (keys of LOGOS): the page's own vendor, or the targets its live examples convert to */
  logos?: string[];
}

/** Logo files in src/images, with the colour that replaces currentColor on the dark card */
export const LOGOS: Record<string, { file: string; color: string; name: string }> = {
  splunk: { file: "splunk.svg", color: "#74B036", name: "Splunk" },
  elastic: { file: "elasticsearch.svg", color: "#23BBB1", name: "Elastic" },
  kql: { file: "kql.svg", color: "#f7f8fe", name: "Microsoft" },
  microsoft: { file: "microsoft.svg", color: "#f7f8fe", name: "Microsoft" },
  grafana: { file: "grafana.svg", color: "#F49D2A", name: "Grafana Loki" },
  sqlite: { file: "sqlite.svg", color: "#f7f8fe", name: "SQLite" },
  crowdstrike: { file: "crowdstrike.svg", color: "#f7f8fe", name: "CrowdStrike" },
  secops: { file: "secops.svg", color: "#f7f8fe", name: "Google SecOps" },
  google: { file: "google.svg", color: "#f7f8fe", name: "Google" },
  okta: { file: "okta.svg", color: "#f7f8fe", name: "Okta" },
  aws: { file: "aws.svg", color: "#f7f8fe", name: "AWS" },
  github: { file: "github.svg", color: "#f7f8fe", name: "GitHub" },
  cloudflare: { file: "cloudflare-icon.svg", color: "#F38020", name: "Cloudflare" },
};

/** A page's frontmatter icon (src/docs/icons.ts) → its logo */
const ICON_LOGO: Record<string, string> = {
  splunk: "splunk",
  elastic: "elastic",
  defender: "kql",
  microsoft: "microsoft",
  loki: "grafana",
  sqlite: "sqlite",
  crowdstrike: "crowdstrike",
  secops: "secops",
  google: "google",
  okta: "okta",
  aws: "aws",
  github: "github",
  cloudflare: "cloudflare",
};

/** A live block's target ("kusto@microsoft_xdr") → its platform's logo */
const TARGET_LOGO: Record<string, string> = {
  splunk: "splunk",
  esql: "elastic",
  lucene: "elastic",
  eql: "elastic",
  kusto: "kql",
  loki: "grafana",
  sqlite: "sqlite",
  log_scale: "crowdstrike",
  secops: "secops",
  cloudflare: "cloudflare",
  athena: "aws",
};

/** The page's logos: its own vendor's, else the platforms its live examples convert to, in first-seen order */
export function logosFor(markdown: string, icon: string | undefined): string[] {
  if (icon && ICON_LOGO[icon]) return [ICON_LOGO[icon]];
  const seen: string[] = [];
  for (const block of extractLiveBlocks(markdown))
    for (const target of block.targets) {
      const logo = TARGET_LOGO[target.split("@")[0]];
      if (logo && !seen.includes(logo)) seen.push(logo);
    }
  return seen;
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
        const markdown = readFileSync(full, "utf8");
        const fm = markdown.match(/^---\r?\n([\s\S]*?)\r?\n---/);
        const data = (fm ? parseYaml(fm[1]) : {}) as { title?: string; description?: string; attack?: unknown; icon?: string };
        const place = where.get(path) ?? { label: "Docs", accent: PRIMARY };
        const attack = Array.isArray(data.attack) ? data.attack.map(String) : [];
        const logos = logosFor(markdown, data.icon);
        cards.push({
          path,
          title: plain(data.title ?? path),
          description: plain(data.description ?? ""),
          ...place,
          ...(attack.length ? { attack } : {}),
          ...(logos.length ? { logos } : {}),
        });
      }
    }
  };
  walk(pagesDir);
  return cards.sort((a, b) => a.path.localeCompare(b.path));
}

type Font = { name: string; data: Buffer; weight: 400 | 500 | 600; style: "normal" };
let fontCache: Font[] | undefined;

/**
 * Geist for the card and Geist Mono for its labels, from @fontsource (woff, which
 * satori reads). Geist has no latin-ext subset, so DM Sans's fills those glyphs.
 */
export function loadFonts(): Font[] {
  if (fontCache) return fontCache;
  const require = createRequire(import.meta.url);
  const files = (pkg: string) => join(require.resolve(`${pkg}/package.json`), "..", "files");
  const font = (name: string, dir: string, prefix: string, weight: 400 | 500 | 600): Font => ({
    name,
    data: readFileSync(join(dir, `${prefix}-${weight}-normal.woff`)),
    weight,
    style: "normal",
  });
  const sans = files("@fontsource/geist-sans");
  const mono = files("@fontsource/geist-mono");
  const dm = files("@fontsource/dm-sans");
  fontCache = [
    ...([400, 500, 600] as const).map((w) => font("Geist", sans, "geist-sans-latin", w)),
    ...([400, 500] as const).map((w) => font("Geist Mono", mono, "geist-mono-latin", w)),
    ...([400, 500, 600] as const).map((w) => font("DM Sans", dm, "dm-sans-latin-ext", w)),
  ];
  return fontCache;
}

type Node = { type: string; props: Record<string, unknown> & { style?: Record<string, unknown> } };
const h = (type: string, style: Record<string, unknown>, children?: unknown): Node => ({
  type,
  props: { style, children },
});

const PAD = 80;
const INNER = WIDTH - 2 * PAD;
/** The logo column on the right, when the page has logos */
const SIDE = 248;
/** Title size steps down with length so titles up to about 70 characters fit on two or three lines. */
const titleSize = (title: string, narrow: boolean) => {
  const steps = narrow ? [76, 64, 54] : [84, 70, 58];
  return title.length <= (narrow ? 22 : 28) ? steps[0] : title.length <= (narrow ? 40 : 48) ? steps[1] : steps[2];
};
const SANS = "Geist, DM Sans";
const MONO = "Geist Mono, DM Sans";
const TILE = "#0d0e1d";
const TILE_BORDER = "#25273f";

const asset = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)));
const dataUrl = (type: string, data: Buffer | string) => `data:${type};base64,${Buffer.from(data).toString("base64")}`;

let brandCache: string | undefined;
/** The detection.studio logomark as a data URL, from public/images */
function brand(): string {
  brandCache ??= dataUrl("image/png", asset("../../../public/images/logomark_dark.png"));
  return brandCache;
}

const logoCache = new Map<string, string>();
/** A platform logo from src/images, coloured for the dark card */
function logoUrl(key: string): string {
  let url = logoCache.get(key);
  if (!url) {
    const { file, color } = LOGOS[key];
    url = dataUrl(
      "image/svg+xml",
      asset(`../../images/${file}`)
        .toString("utf8")
        .replace(/currentColor/g, color),
    );
    logoCache.set(key, url);
  }
  return url;
}

/**
 * The card's depth, as one SVG: a dot grid that fades in toward the right edge,
 * and a wash of the section's colour rising from the bottom right corner.
 */
export function backdrop(accent: string): string {
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${WIDTH}" height="${HEIGHT}" viewBox="0 0 ${WIDTH} ${HEIGHT}">
<defs>
<pattern id="d" width="28" height="28" patternUnits="userSpaceOnUse"><circle cx="14" cy="14" r="1.6" fill="#34375a"/></pattern>
<linearGradient id="f" x1="0" x2="1" y1="0" y2="0"><stop offset="0.3" stop-color="#fff" stop-opacity="0"/><stop offset="1" stop-color="#fff" stop-opacity="1"/></linearGradient>
<mask id="m"><rect width="${WIDTH}" height="${HEIGHT}" fill="url(#f)"/></mask>
<radialGradient id="g" cx="${WIDTH}" cy="${HEIGHT}" r="820" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="${accent}" stop-opacity="0.26"/><stop offset="0.5" stop-color="${accent}" stop-opacity="0.07"/><stop offset="1" stop-color="${accent}" stop-opacity="0"/></radialGradient>
</defs>
<rect width="${WIDTH}" height="${HEIGHT}" fill="${BG}"/>
<rect width="${WIDTH}" height="${HEIGHT}" fill="url(#g)"/>
<rect width="${WIDTH}" height="${HEIGHT}" fill="url(#d)" mask="url(#m)"/>
</svg>`;
  return dataUrl("image/svg+xml", svg);
}

const img = (src: string, size: number, style: Record<string, unknown> = {}): Node => ({
  type: "img",
  props: { src, width: size, height: size, style: { width: size, height: size, ...style } },
});

/** One logo, large, for a platform's own page; up to four in a grid for a page's targets. */
function logoColumn(logos: string[]): Node {
  const one = logos.length === 1;
  const shown = logos.slice(0, 4);
  // Two per row, with room to spare: satori wraps a row that fills the width exactly
  const tile = one ? SIDE : (SIDE - 24) / 2;
  return h(
    "div",
    { display: "flex", flexWrap: "wrap", gap: 16, position: "absolute", right: PAD, top: one ? 168 : 176, width: SIDE },
    shown.map((key) =>
      h(
        "div",
        {
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          width: tile,
          height: tile,
          borderRadius: one ? 36 : 24,
          backgroundColor: TILE,
          border: `1px solid ${TILE_BORDER}`,
        },
        img(logoUrl(key), one ? 124 : 56),
      ),
    ),
  );
}

export function cardTree(card: OgCard): Node {
  const url = `detection.studio/docs${card.path ? `/${card.path}` : ""}`;
  const logos = card.logos ?? [];
  const text = logos.length ? INNER - SIDE - 56 : INNER - 40;
  return h(
    "div",
    {
      width: WIDTH,
      height: HEIGHT,
      display: "flex",
      flexDirection: "column",
      backgroundColor: BG,
      padding: `60px ${PAD}px 0`,
      fontFamily: SANS,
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
      h("div", { display: "flex", position: "relative", alignItems: "center", width: INNER, fontSize: 26 }, [
        img(brand(), 38),
        h("span", { marginLeft: 14, color: FG, fontWeight: 600, letterSpacing: "-0.02em" }, "detection"),
        h("span", { color: DIM, fontWeight: 600, letterSpacing: "-0.02em" }, ".studio"),
        h("span", { marginLeft: 18, paddingLeft: 18, borderLeft: `2px solid ${BORDER}`, color: MUTED, fontWeight: 500 }, "Handbook"),
        h(
          "span",
          {
            marginLeft: "auto",
            fontFamily: MONO,
            fontSize: 19,
            fontWeight: 500,
            letterSpacing: "0.08em",
            textTransform: "uppercase",
            color: card.accent,
            maxWidth: 560,
            overflow: "hidden",
            whiteSpace: "nowrap",
            textOverflow: "ellipsis",
          },
          card.label === card.title ? "Docs" : card.label,
        ),
      ]),
      h(
        "div",
        {
          display: "block",
          position: "relative",
          width: text,
          marginTop: 72,
          fontSize: titleSize(card.title, logos.length > 0),
          fontWeight: 600,
          lineHeight: 1.04,
          letterSpacing: "-0.04em",
          lineClamp: 3,
        },
        card.title,
      ),
      card.description
        ? h(
            "div",
            { display: "block", position: "relative", width: text, marginTop: 26, fontSize: 28, lineHeight: 1.42, color: MUTED, lineClamp: 3 },
            card.description,
          )
        : h("div", { display: "flex" }),
      logos.length ? logoColumn(logos) : h("div", { display: "flex" }),
      // Pinned to the bottom: a flex spacer pushes it past the edge in satori
      h(
        "div",
        {
          display: "flex",
          alignItems: "center",
          position: "absolute",
          left: PAD,
          bottom: 50,
          width: INNER,
          paddingTop: 22,
          borderTop: `1px solid ${BORDER}`,
          fontFamily: MONO,
          fontSize: 21,
          color: DIM,
        },
        [
          h("span", { display: "flex" }, url),
          card.attack?.length
            ? h("span", { display: "flex", marginLeft: "auto", color: MUTED, fontWeight: 500 }, `ATT&CK ${card.attack.slice(0, 3).join(" · ")}`)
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
  hash.update(brand());
  for (const key of Object.keys(LOGOS)) hash.update(logoUrl(key));
  designCache = hash.digest("hex");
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
