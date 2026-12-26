/** Problems in the files of the workspace on screen, checked again shortly after an edit or a look at the folder */
import { computed, inject, onScopeDispose, provide, ref, shallowRef, watch, type InjectionKey } from "vue";
import type { Problem, ProblemFile } from "@/lib/problems/check";
import { folderOf, openEntry } from "@/lib/folder/session";
import { revealLine } from "@/lib/reveal";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

export function useProblems() {
  const store = useWorkspaceStore();

  /** Every Sigma file, unsaved edits in place of the text on disk. null while a folder is not read yet. */
  const files = computed<ProblemFile[] | null>(() => {
    const workspace = store.currentWorkspace;
    if (!workspace) return null;
    const own = workspace.fileStore().files.map((f) => ({ key: f.path ?? f.id, path: f.path ?? `${f.name}.yml`, type: f.type, text: f.content }));
    if (!workspace.folder) return own;
    const session = folderOf(workspace);
    // With half of the folder, a correlation would seem to name rules that do not exist
    if (session?.status !== "ready") return null;
    const loaded = new Set(own.map((f) => f.key));
    for (const e of session.entries.values()) if (e.type && !loaded.has(e.path)) own.push({ key: e.path, path: e.path, type: e.type, text: e.text });
    return own;
  });

  const problems = shallowRef<Problem[]>([]);
  /** How many files `problems` is about, or null before the first check */
  const checked = ref<number | null>(null);

  let checker: Promise<ReturnType<(typeof import("@/lib/problems/check"))["createChecker"]>> | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let turn = 0;
  async function check() {
    const list = files.value;
    const mine = ++turn;
    if (!list) return;
    try {
      const run = await (checker ??= import("@/lib/problems/check").then((m) => m.createChecker()));
      if (mine !== turn) return;
      const found = await run(list);
      if (!found || mine !== turn) return;
      // Nothing refers to the one rule somebody is trying out, so a missing id only counts in a folder
      problems.value = store.currentWorkspace?.folder ? found : found.filter((p) => p.code !== "missing-id");
      checked.value = list.length;
    } catch (e) {
      // The chunk did not load: try again after the next edit
      checker = undefined;
      console.error(e);
    }
  }
  watch(
    files,
    () => {
      clearTimeout(timer);
      timer = setTimeout(check, 300);
    },
    { immediate: true },
  );
  watch(
    () => store.currentWorkspace?.id,
    () => {
      turn++;
      problems.value = [];
      checked.value = null;
    },
  );
  onScopeDispose(() => clearTimeout(timer));

  function goTo(problem: Problem) {
    const workspace = store.currentWorkspace;
    const fs = workspace.fileStore();
    const find = () => fs.files.find((f) => (f.path ?? f.id) === problem.key);
    if (!find()) openEntry(workspace, problem.path);
    const file = find();
    if (file) revealLine(file.id, problem.line);
  }

  return { problems, checked, goTo };
}

const KEY: InjectionKey<ReturnType<typeof useProblems>> = Symbol("problems");
/** One check for the page: the status bar counts what the pane lists */
export function provideProblems() {
  const all = useProblems();
  provide(KEY, all);
  return all;
}
export const injectProblems = () => inject(KEY)!;
