/** The site's parts, listed in the same order and with the same icons at the top of the docs and Studio sidebars */
export const SITE_LINKS = [
  { to: "/", label: "Studio", icon: "studio" },
  { to: "/docs", label: "Detection Handbook", icon: "handbook" },
  { to: "/browser", label: "Rule browser", icon: "browser" },
  { to: "/labs", label: "Labs", icon: "labs" },
] as const;
