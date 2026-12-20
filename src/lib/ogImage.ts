/**
 * Social preview images for the docs. The build (src/lib/plugins/docsOgPlugin.ts)
 * writes one 1200x630 PNG per page at images/og/docs/<page path>.png; the docs home
 * (path "") is images/og/docs/index.png. Browser-safe: no Node imports.
 */
import { absoluteUrl, SITE_ORIGIN } from "./sitemap.ts";

export const OG_IMAGE_DIR = "images/og/docs";

/** "deeper/encoded" → "images/og/docs/deeper/encoded.png"; "" → "images/og/docs/index.png". */
export function ogImageFile(pagePath: string): string {
  const clean = pagePath.replace(/^\/docs(\/|$)/, "").replace(/^\/|\/$/g, "");
  return `${OG_IMAGE_DIR}/${clean || "index"}.png`;
}

/** Absolute og:image URL for a docs page path (DocPage.path, or its /docs URL). Production origin, like og:url. */
export function ogImageUrl(pagePath: string, origin = SITE_ORIGIN, base = "/"): string {
  return absoluteUrl(`/${ogImageFile(pagePath)}`, origin, base);
}
