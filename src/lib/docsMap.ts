/**
 * The docs map on the home page: every nav section with its groups and pages,
 * built from the nav itself, so the home page and the sidebar list the same pages.
 */
export interface MapGroup<P> {
  title: string;
  section?: string;
  items: P[];
}

export interface MapSection<P> {
  title: string;
  groups: MapGroup<P>[];
}

/** Groups before the first `section` sit under `first`; the home page group itself is left out. */
export function docsMapSections<P extends { path: string }>(groups: MapGroup<P>[], first = "Start here"): MapSection<P>[] {
  const sections: MapSection<P>[] = [];
  for (const group of groups) {
    const items = group.items.filter((p) => p.path !== "");
    if (!items.length) continue;
    if (group.section || !sections.length) sections.push({ title: group.section ?? first, groups: [] });
    sections[sections.length - 1].groups.push({ ...group, items });
  }
  return sections;
}
