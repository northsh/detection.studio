/**
 * Per-page title, description, canonical link and social cards for the docs.
 * Each page has its own social image, rendered at build by docsOgPlugin.
 */
import { computed, type MaybeRefOrGetter, toValue } from "vue";
import { useHead, type ReactiveHead } from "@unhead/vue";
import type { DocPage } from "@/docs/nav";
import dates from "virtual:docs-git";
import { absoluteUrl } from "@/lib/sitemap";
import { ogImageUrl } from "@/lib/ogImage";

export interface Crumb {
  label: string;
  /** Path of the page it links to; a section heading has none */
  url?: string;
}

/** The page as schema.org data: an article with its dates, and the breadcrumbs shown in its header. */
export function docsJsonLd(page: DocPage, crumbs: Crumb[] = []) {
  const url = absoluteUrl(page.url);
  const { created, updated } = dates[page.path] ?? {};
  const publisher = { "@type": "Organization", name: "north.sh", url: "https://north.sh" };
  const linked = [{ label: "Docs", url: "/docs" }, ...crumbs, { label: page.frontmatter.title, url: page.url }].filter(
    (c, i, all) => c.url && all.findIndex((o) => o.url === c.url) === i,
  );
  return {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "TechArticle",
        headline: page.frontmatter.title,
        ...(page.frontmatter.description ? { description: page.frontmatter.description } : {}),
        url,
        mainEntityOfPage: url,
        image: ogImageUrl(page.path),
        inLanguage: "en",
        ...(created ? { datePublished: created } : {}),
        ...(updated ? { dateModified: updated } : {}),
        author: publisher,
        publisher,
      },
      {
        "@type": "BreadcrumbList",
        itemListElement: linked.map((c, i) => ({ "@type": "ListItem", position: i + 1, name: c.label, item: absoluteUrl(c.url!) })),
      },
    ],
  };
}

/** Canonical and og:url always name production, so PR previews point at the live page. */
export function docsHeadFor(page: DocPage | undefined, crumbs: Crumb[] = []): ReactiveHead {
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
      { property: "og:image:width", content: "1200" },
      { property: "og:image:height", content: "630" },
      { property: "og:image:alt", content: page.frontmatter.title },
      { name: "twitter:image", content: ogImageUrl(page.path) },
      { name: "twitter:card", content: "summary_large_image" },
      { name: "twitter:title", content: title },
      ...(description ? [{ name: "twitter:description", content: description }] : []),
    ],
    script: [{ key: "docs-json-ld", type: "application/ld+json", innerHTML: JSON.stringify(docsJsonLd(page, crumbs)).replace(/</g, "\\u003c") }],
  };
}

export function useDocsHead(page: MaybeRefOrGetter<DocPage | undefined>, crumbs: MaybeRefOrGetter<Crumb[]> = []) {
  useHead(computed(() => docsHeadFor(toValue(page), toValue(crumbs))));
}
