/** The site's parts, listed in the same order and with the same icons at the top of the docs and Studio sidebars */
export const SITE_LINKS = [
  { to: "/docs", label: "Documentation", icon: "book" },
  { to: "/", label: "Studio", icon: "studio" },
  { to: "/browser", label: "Rule browser", icon: "browser" },
  { to: "/lab", label: "Lab", icon: "test" },
] as const;
