/**
 * Per-page title, description, canonical link and social cards for the docs.
 * Each page has its own social image, rendered at build by docsOgPlugin.
 */
import { computed, type MaybeRefOrGetter, toValue } from "vue";
import { useHead, type ReactiveHead } from "@unhead/vue";
import type { DocPage } from "@/docs/nav";
import { absoluteUrl } from "@/lib/sitemap";
import { ogImageUrl } from "@/lib/ogImage";

/** Canonical and og:url always name production, so PR previews point at the live page. */
export function docsHeadFor(page: DocPage | undefined): ReactiveHead {
  if (!page) return {};
  const title = page.url === "/docs" ? "Detection Studio docs" : `${page.frontmatter.title} · Detection Studio docs`;
  const description = page.frontmatter.description ?? "";
  const url = absoluteUrl(page.url);
  return {
    title,
    link: [{ rel: "canonical" as const, href: url }],
    meta: [
      ...(description
        ? [
            { name: "description", content: description },
            { property: "og:description", content: description },
          ]
        : []),
      { property: "og:title", content: title },
      { property: "og:url", content: url },
      { property: "og:type", content: "article" },
      { property: "og:site_name", content: "Detection Studio" },
      { property: "og:image", content: ogImageUrl(page.path) },
      { name: "twitter:image", content: ogImageUrl(page.path) },
      { name: "twitter:card", content: "summary_large_image" },
      { name: "twitter:title", content: title },
      ...(description ? [{ name: "twitter:description", content: description }] : []),
    ],
  };
}

export function useDocsHead(page: MaybeRefOrGetter<DocPage | undefined>) {
  useHead(computed(() => docsHeadFor(toValue(page))));
}
