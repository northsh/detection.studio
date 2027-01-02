/// <reference types="vite/client" />
/// <reference types="vite-svg-loader" />

declare module "*.vue" {
  import type { DefineComponent } from "vue";
  const component: DefineComponent<{}, {}, any>;
  export default component;
}

interface ImportMetaEnv {
  readonly VITE_APP_TITLE: string;
  // more env variables...
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}

declare module "virtual:docs-frontmatter" {
  const data: Record<string, unknown>;
  export default data;
}

declare module "virtual:docs-examples" {
  const catalog: import("@/lib/docsExamples").ExampleCatalog;
  export default catalog;
}

declare module "virtual:docs-git" {
  /** Each docs page's first and latest commit dates, keyed by docs path (src/lib/plugins/docsGitPlugin.ts) */
  const dates: Record<string, import("@/lib/plugins/docsGitPlugin").PageDates>;
  export default dates;
}

declare module "virtual:labs-figures" {
  /** What the Labs diagrams in the docs draw (src/docs/labsFigures.ts) */
  const figures: Pick<import("@/docs/labsFigures").LabsFigures, "order" | "tactics" | "volumes">;
  export default figures;
}

declare module "virtual:app-releases" {
  /** The app's release notes from public/changelogs, newest first */
  const releases: import("@/lib/plugins/docsGitPlugin").AppRelease[];
  export default releases;
}

/** A short hash of the lab guest saved state, set in vite.config.ts. Empty when the guest was not built. */
declare const __LAB_VM_REV__: string;
/** The commit the build was made from, set in vite.config.ts. See `versioned` in src/lib/versioned.ts. */
declare const __BUILD_REV__: string;
/** Pyodide release the converter runs on */
declare const __PYODIDE_VERSION__: string;
