/**
 * The h2 and h3 of the docs page on screen. The build puts them on each page's
 * component (tocScript in src/docs/markdown.ts), so a reader downloads the
 * headings of the pages they open and not of the whole handbook.
 */
import type { RouteLocationNormalizedLoaded } from "vue-router";

export interface PageHeading {
  id: string;
  text: string;
  level: number;
}

export function pageHeadings(route: Pick<RouteLocationNormalizedLoaded, "matched">): PageHeading[] {
  const component = route.matched.at(-1)?.components?.default as { docsToc?: PageHeading[] } | undefined;
  return component?.docsToc ?? [];
}
