/** What the Inspector knows about the active rule: SigmaHQ, Labs and the handbook beside it */
import { computed, onScopeDispose, ref, shallowRef, watch } from "vue";
import * as yaml from "js-yaml";
import { loadCorpus, type ParsedRule, type RuleComparison } from "@/lib/insights/corpus";
import { runOnRecordings, techniquesOf, type RecordedTest } from "@/lib/insights/recordings";
import { evaluatorReady, getEvaluator } from "@/lib/sigmaEngine";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

/** The first detection rule of a file, or why there is none */
export function readRule(text: string): { rule?: ParsedRule & Record<string, unknown>; problem?: string } {
  if (!text.trim()) return {};
  try {
    const docs = yaml.loadAll(text).filter((d): d is Record<string, unknown> => !!d && typeof d === "object" && !Array.isArray(d));
    const rule = docs.find((d) => d.detection) ?? docs[0];
    return rule ? { rule } : { problem: "The file holds no rule." };
  } catch (e) {
    return { problem: e instanceof Error ? e.message.split("\n")[0] : String(e) };
  }
}

/** The same rule reading a field by another name. Only keys change, never values */
export function replaceField(text: string, from: string, to: string): string {
  const name = from.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return text.replace(new RegExp(`^(\\s*(?:- +)*["']?)${name}(?=["']?\\s*:|\\|)`, "gm"), (_, lead) => lead + to);
}

export function useInspector() {
  const store = useWorkspaceStore();
  const file = computed(() => store.currentWorkspace.fileStore().getFile(store.currentWorkspace.sigmaStore().active_sigma_rule_file_id));
  const text = computed(() => file.value?.content ?? "");

  /** Half-typed YAML keeps the last rule that could be read on screen */
  const rule = shallowRef<(ParsedRule & Record<string, unknown>) | null>(null);
  const problem = ref("");
  const comparison = shallowRef<RuleComparison | null>(null);
  const comparisonError = ref("");
  const recorded = shallowRef<{ techniques: string[]; tests: RecordedTest[]; error?: string } | null>(null);
  const running = ref(false);
  let turn = 0;
  let ran = "";

  async function look() {
    const mine = ++turn;
    const read = readRule(text.value);
    problem.value = read.problem ?? "";
    if (!read.rule) {
      if (!text.value.trim()) rule.value = comparison.value = recorded.value = null;
      return;
    }
    rule.value = read.rule;
    try {
      const corpus = await loadCorpus();
      if (mine !== turn) return;
      comparison.value = read.rule.detection ? corpus.compare(read.rule) : null;
      comparisonError.value = "";
    } catch (e) {
      if (mine === turn) comparisonError.value = e instanceof Error ? e.message : String(e);
    }
    if (!read.rule.detection || !techniquesOf(read.rule.tags).length) {
      recorded.value = null;
      return;
    }
    const filters = store.currentWorkspace
      .fileStore()
      .files.filter((f) => f.type === "filter" && !f.off)
      .map((f) => f.content);
    const key = JSON.stringify([text.value, filters]);
    if (key === ran || !evaluatorReady.value) return;
    running.value = true;
    try {
      const content = text.value;
      const result = await runOnRecordings(read.rule.tags, (events) => getEvaluator().evaluate(content, events, [], filters));
      if (mine !== turn) return;
      recorded.value = result;
      ran = key;
    } catch (e) {
      if (mine === turn) recorded.value = { techniques: [], tests: [], error: e instanceof Error ? e.message : String(e) };
    } finally {
      if (mine === turn) running.value = false;
    }
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  watch(
    [
      text,
      evaluatorReady,
      () =>
        store.currentWorkspace
          .fileStore()
          .files.map((f) => (f.type === "filter" ? `${f.off}${f.content}` : ""))
          .join("\0"),
    ],
    (_, before) => {
      clearTimeout(timer);
      timer = setTimeout(look, before.length ? 400 : 0);
    },
    { immediate: true },
  );
  watch(
    () => file.value?.id,
    () => {
      rule.value = comparison.value = recorded.value = null;
      ran = "";
    },
  );
  onScopeDispose(() => {
    clearTimeout(timer);
    turn++;
  });

  return { file, text, rule, problem, comparison, comparisonError, recorded, running };
}
