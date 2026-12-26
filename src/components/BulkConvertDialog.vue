<script lang="ts" setup>
import { computed, ref, shallowRef, watch } from "vue";
import { useVirtualizer } from "@tanstack/vue-virtual";
import { CircleAlert, CircleCheck, Copy, Download, FileArchive, Play, Square } from "lucide-vue-next";
import { toast } from "vue-sonner";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Progress } from "@/components/ui/progress";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { supportedSiems } from "@/types/SIEMs";
import { countedPaths, ruleIndex, stem } from "@/lib/folder/files";
import { folderOf } from "@/lib/folder/session";
import { combinedFile, download, firstLine, queryKind, ruleTitle, safeName, zipQueries, type BulkResult } from "@/lib/bulkExport";

/**
 * Convert every rule in the workspace with the current SIEM, output format,
 * pipelines, filters and backend options, then download the queries. In a
 * folder workspace that is every rule on disk, or those under `dir`, with
 * unsaved edits in place of the saved text.
 */
const open = defineModel<boolean>("open", { default: false });
const props = defineProps<{ dir?: string | null }>();

const workspace = useWorkspaceStore();
const fs = computed(() => workspace.currentWorkspace?.fileStore());
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

interface Rule {
  id: string;
  name: string;
  path: string;
  type: "sigma" | "correlation";
  content: string;
  title?: string;
}
const isRule = (type: string | null): type is Rule["type"] => type === "sigma" || type === "correlation";

/** Every rule of the workspace. Those outside `dir` are not converted, but a correlation inside it may count them. */
const all = computed<Rule[]>(() => {
  if (!open.value) return [];
  const own = (fs.value?.files ?? []).flatMap((f) =>
    isRule(f.type) ? [{ id: f.id, name: f.name, path: f.path ?? "", type: f.type, content: f.content, title: ruleTitle(f.content) }] : [],
  );
  const session = folderOf(workspace.currentWorkspace);
  if (!session) return own;
  const edited = new Set(own.map((r) => r.path));
  for (const e of session.entries.values())
    if (isRule(e.type) && !edited.has(e.path)) own.push({ id: e.path, name: stem(e.path), path: e.path, type: e.type, content: e.text, title: e.title });
  return own.sort((a, b) => a.path.localeCompare(b.path));
});
const rules = computed(() => (props.dir ? all.value.filter((r) => r.path.startsWith(`${props.dir}/`)) : all.value));
const siemName = computed(() => supportedSiems.find((s) => s.id === sigma.value?.selected_siem)?.name ?? sigma.value?.selected_siem ?? "");
const format = computed(() => sigma.value?.selected_format ?? "default");
const pipelineCount = computed(() => (sigma.value?.selected_pipelines.length ?? 0) + (sigma.value?.pipeline_files.length ?? 0));
const optionCount = computed(() => Object.keys(sigma.value?.selected_backend_options ?? {}).length);

const selected = ref<Set<string>>(new Set());
// Replaced as a whole, a few times a second at most: a folder can hold thousands of rules
const results = shallowRef<Map<string, BulkResult>>(new Map());
const running = ref(false);
const done = ref(0);
const total = ref(0);
const stopping = ref(false);

// Fresh selection each time the dialog opens. Closing it ends a run.
watch(open, (isOpen) => {
  if (!isOpen) {
    stopping.value = true;
    return;
  }
  selected.value = new Set(rules.value.map((r) => r.id));
  results.value = new Map();
  done.value = 0;
  total.value = 0;
});

const allSelected = computed(() => rules.value.length > 0 && rules.value.every((r) => selected.value.has(r.id)));
function toggleAll(checked: boolean) {
  selected.value = new Set(checked ? rules.value.map((r) => r.id) : []);
}
function toggle(id: string, checked: boolean) {
  const next = new Set(selected.value);
  if (checked) next.add(id);
  else next.delete(id);
  selected.value = next;
}

/** A correlation rule needs the rules it refers to in the same document. */
function documentFor(rule: Rule): string {
  if (rule.type !== "correlation") return rule.content;
  if (!workspace.currentWorkspace?.folder) {
    const others = all.value.filter((r) => r.type === "sigma").map((r) => r.content);
    return [...others, rule.content].join("\n---\n");
  }
  // A folder holds too many rules to pass them all, so only the counted ones go along
  const counted = countedPaths(rule.path, rule.content, index.value, (p) => byPath.value.get(p)?.content);
  return [...counted.map((p) => byPath.value.get(p)!.content), rule.content].join("\n---\n");
}
const byPath = computed(() => new Map(all.value.filter((r) => r.path).map((r) => [r.path, r])));
const index = computed(() => ruleIndex([...byPath.value.values()].map((r) => ({ path: r.path, type: r.type, text: r.content }))));

async function run() {
  if (!sigma.value || running.value) return;
  running.value = true;
  stopping.value = false;
  const found = new Map<string, BulkResult>();
  results.value = found;
  let shownAt = 0;
  const queue = rules.value.filter((r) => selected.value.has(r.id));
  total.value = queue.length;
  done.value = 0;
  for (const file of queue) {
    if (stopping.value) break;
    const outcome = await sigma.value.convertWithCurrentSettings(documentFor(file));
    found.set(file.id, { name: file.name, title: file.title, ...outcome });
    if (performance.now() - shownAt < 250) continue;
    shownAt = performance.now();
    done.value = found.size;
    results.value = new Map(found);
    // Let the page draw, and the Stop button answer
    await new Promise((r) => setTimeout(r));
  }
  done.value = found.size;
  results.value = found.size ? new Map(found) : found;
  running.value = false;
}

/** Only the rows on screen are drawn */
const scroller = ref<HTMLElement | null>(null);
const rows = useVirtualizer(
  computed(() => ({
    count: rules.value.length,
    getScrollElement: () => scroller.value,
    estimateSize: () => 28,
    overscan: 8,
    getItemKey: (i) => rules.value[i].id,
  })),
);
const measureRow = (el: unknown) => el && rows.value.measureElement(el as HTMLElement);

const finished = computed(() => [...results.value.values()]);
const succeeded = computed(() => finished.value.filter((r) => r.error === undefined));
const failed = computed(() => finished.value.filter((r) => r.error !== undefined));
const kind = computed(() => queryKind(sigma.value?.selected_siem ?? "", format.value, succeeded.value[0]?.query ?? ""));
const baseName = computed(() => safeName(`${sigma.value?.selected_siem ?? "queries"}_${format.value}`));

function downloadCombined() {
  download(combinedFile(finished.value, kind.value), `${baseName.value}.${kind.value.extension}`);
}
async function downloadZip() {
  const blob = await zipQueries(finished.value, kind.value, { siemName: siemName.value, format: format.value });
  download(blob, `${baseName.value}.zip`);
}
async function copyAll() {
  await navigator.clipboard.writeText(combinedFile(finished.value, kind.value));
  toast("Queries copied to clipboard");
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent class="sm:max-w-xl" :data-sentry-mask="workspace.currentWorkspace?.folder ? '' : undefined" data-test-id="bulk-convert">
      <DialogHeader>
        <DialogTitle>{{ dir ? `Convert the rules in ${dir}` : "Convert all rules" }}</DialogTitle>
        <DialogDescription>
          To <strong>{{ siemName }}</strong>
          <template v-if="format !== 'default'">
            as <code class="text-xs">{{ format }}</code></template
          >, with {{ pipelineCount }} pipeline{{ pipelineCount === 1 ? "" : "s"
          }}<template v-if="optionCount"> and {{ optionCount }} backend option{{ optionCount === 1 ? "" : "s" }}</template
          >. Filters in the workspace apply too.
        </DialogDescription>
      </DialogHeader>

      <div class="rounded-md border">
        <label class="flex items-center gap-2 border-b px-3 py-2 text-sm font-medium">
          <Checkbox :model-value="allSelected" :disabled="running" @update:model-value="(v) => toggleAll(v === true)" />
          {{ selected.size }} of {{ rules.length }} rules
        </label>
        <div ref="scroller" class="max-h-64 overflow-y-auto py-1">
          <ul class="relative" :style="{ height: `${rows.getTotalSize()}px` }">
            <li
              v-for="{ row, rule } in rows.getVirtualItems().flatMap((row) => (rules[row.index] ? [{ row, rule: rules[row.index] }] : []))"
              :key="rule.id"
              :ref="measureRow"
              :data-index="row.index"
              :data-rule="rule.name"
              class="absolute inset-x-0 top-0 px-3 py-1 text-sm"
              :style="{ transform: `translateY(${row.start}px)` }"
            >
              <label class="flex items-start gap-2">
                <Checkbox class="mt-0.5" :model-value="selected.has(rule.id)" :disabled="running" @update:model-value="(v) => toggle(rule.id, v === true)" />
                <span class="flex-1 min-w-0">
                  <span class="block truncate">{{ rule.title ?? rule.name }}</span>
                  <span v-if="results.get(rule.id)?.error" class="block text-xs text-red-700 dark:text-red-400 break-words">{{
                    firstLine(results.get(rule.id)!.error!)
                  }}</span>
                </span>
                <CircleCheck v-if="results.get(rule.id) && !results.get(rule.id)!.error" class="size-4 shrink-0 text-green-600" data-status="ok" />
                <CircleAlert v-else-if="results.get(rule.id)?.error" class="size-4 shrink-0 text-red-600" data-status="error" />
              </label>
            </li>
          </ul>
        </div>
      </div>

      <div v-if="total" class="space-y-1">
        <Progress :model-value="(done / total) * 100" class="h-1.5" />
        <p class="text-xs text-muted-foreground" data-test-id="bulk-summary">
          <template v-if="running">Converted {{ done }} of {{ total }}…</template>
          <template v-else
            >{{ succeeded.length }} converted<template v-if="failed.length">, {{ failed.length }} failed</template
            ><template v-if="done < total">, {{ total - done }} not run</template>.</template
          >
        </p>
      </div>

      <DialogFooter class="gap-2 sm:justify-between">
        <Button v-if="running" variant="outline" @click="stopping = true"><Square class="size-4" />Stop</Button>
        <Button v-else :disabled="selected.size === 0" data-test-id="bulk-run" @click="run">
          <Play class="size-4" />
          {{ finished.length ? "Convert again" : "Convert" }}
        </Button>
        <div v-if="succeeded.length && !running" class="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" @click="copyAll"><Copy class="size-4" />Copy</Button>
          <Button variant="outline" size="sm" data-test-id="bulk-download-file" @click="downloadCombined">
            <Download class="size-4" />.{{ kind.extension }}
          </Button>
          <Button variant="outline" size="sm" data-test-id="bulk-download-zip" @click="downloadZip"> <FileArchive class="size-4" />.zip </Button>
        </div>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
