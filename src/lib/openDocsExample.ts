/**
 * Opens docs examples in the Studio. The catalog of every page's examples
 * (virtual:docs-examples, built from the markdown) loads on first use, so the
 * Studio's own bundle does not carry it.
 */
import { ref } from "vue";
import type { ExampleCatalog } from "@/lib/docsExamples";
import { exampleSeed, pickExample, type DocsExample } from "@/lib/docsExamples";
import { useWorkspaceStore, type Workspace } from "@/stores/WorkspaceStore";

let catalog: Promise<ExampleCatalog> | undefined;

export function loadExampleCatalog(): Promise<ExampleCatalog> {
  catalog ??= import("virtual:docs-examples").then((m) => m.default);
  return catalog;
}

/** Whether the technique picker dialog is open (it lives in the sidebar, opened from several places) */
export const examplePickerOpen = ref(false);

/** A new workspace holding one example from a docs page. */
export function openExample(path: string, example: DocsExample): Workspace {
  return useWorkspaceStore().workspaceFromExample(exampleSeed(example, path));
}

/**
 * Opens the example a link names (?example=deeper/dcsync&section=...), or
 * returns null when the page has none.
 */
export async function openExampleLink(path: string, section?: string | null): Promise<Workspace | null> {
  const page = path.replace(/^\/?(docs\/)?/, "").replace(/\/$/, "");
  const example = pickExample((await loadExampleCatalog())[page] ?? [], section);
  return example ? openExample(page, example) : null;
}
