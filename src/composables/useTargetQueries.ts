/**
 * The active rule converted for several targets at once, again after every
 * edit. A pySigma stack holds one version of pySigma, so targets on another
 * stack than the selected one get a converter of their own: sharing one would
 * reinstall pySigma for every column.
 */
import { onScopeDispose, reactive, watch } from "vue";
import type { SigmaConverter } from "@northsh/pysigma-node";
import { offlineProblem } from "@/lib/offline";
import { getConverter, newConverter } from "@/lib/sigmaEngine";
import type { ConversionInput } from "@/types/SigmaStore";
import { SIGMA_TARGETS } from "@/types/SIEMs";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

export interface TargetQuery {
  /** The last query, kept while a newer one is made */
  query: string;
  error: string;
  state: "waiting" | "running" | "done";
}

const stackOf = (target: string) => SIGMA_TARGETS.get(target)?.stack ?? "default";

/** Targets by the converter they run on, in their given order */
export function byStack(targets: string[], stack: (target: string) => string = stackOf): Map<string, string[]> {
  const groups = new Map<string, string[]>();
  for (const target of targets) groups.set(stack(target), [...(groups.get(stack(target)) ?? []), target]);
  return groups;
}

export function useTargetQueries(targets: () => string[]) {
  const store = useWorkspaceStore();
  const results = reactive(new Map<string, TargetQuery>());
  /** What each result was made from, so that adding a column leaves the others alone */
  const made = new Map<string, string>();
  const own = new Map<string, SigmaConverter>();
  let turn = 0;

  function converterFor(target: string): SigmaConverter | null {
    const selected = store.currentWorkspace.sigmaStore().selected_siem;
    if (stackOf(target) === stackOf(selected)) return getConverter(selected);
    let converter = own.get(stackOf(target));
    if (!converter) own.set(stackOf(target), (converter = newConverter(target)));
    return converter;
  }

  async function convert(input: ConversionInput): Promise<Pick<TargetQuery, "query" | "error">> {
    const converter = converterFor(input.target);
    if (!converter) return { query: "", error: "" };
    try {
      const { rule, target, pipelines, pipelineYamls, filterYaml, format, options } = input;
      const result = await converter.convert(rule, target, pipelines, pipelineYamls, filterYaml, format, "", options);
      if (!result.error) return { query: result.query ?? "", error: "" };
      return { query: "", error: offlineProblem(target, converter.getStatus().installedBackends, result.error) ?? result.error };
    } catch (e) {
      return { query: "", error: e instanceof Error ? e.message : String(e) };
    }
  }

  async function run(inputs: ConversionInput[]) {
    const mine = ++turn;
    const changed = inputs.filter((i) => made.get(i.target) !== JSON.stringify(i));
    for (const { target } of changed) results.set(target, { query: "", error: "", ...results.get(target), state: "waiting" });
    const byTarget = new Map(changed.map((i) => [i.target, i]));
    await Promise.all(
      [...byStack([...byTarget.keys()]).values()].map(async (group) => {
        for (const target of group) {
          if (mine !== turn) return;
          results.get(target)!.state = "running";
          const input = byTarget.get(target)!;
          const result = await convert(input);
          if (mine !== turn) return;
          results.set(target, { ...result, state: "done" });
          // A failure may have been the connection's, so it is tried again with the next change
          if (result.error) made.delete(target);
          else made.set(target, JSON.stringify(input));
        }
      }),
    );
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  watch(
    () => {
      const sigma = store.currentWorkspace.sigmaStore();
      return targets().map((t) => sigma.conversionFor(t));
    },
    (inputs, before) => {
      clearTimeout(timer);
      if (!inputs[0]?.rule) return results.clear();
      timer = setTimeout(() => run(inputs), before ? 300 : 0);
    },
    { immediate: true, deep: true },
  );

  onScopeDispose(() => {
    clearTimeout(timer);
    turn++;
    for (const converter of own.values()) converter.dispose();
  });

  return { results, converterFor };
}
