<script lang="ts" setup>
import { computed, ref, watch } from "vue";
import { CircleAlert, CircleCheck, Copy, Download, FileArchive, Loader2, Play } from "lucide-vue-next";
import { toast } from "vue-sonner";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Progress } from "@/components/ui/progress";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { supportedSiems } from "@/types/SIEMs";
import type { FileItem } from "@/types/types";
import {
  combinedFile,
  download,
  firstLine,
  queryKind,
  ruleTitle,
  safeName,
  zipQueries,
  type BulkResult,
} from "@/lib/bulkExport";

/**
 * Convert every rule in the workspace with the current SIEM, output format,
 * pipelines, filters and backend options, then download the queries.
 */
const open = defineModel<boolean>("open", { default: false });

const workspace = useWorkspaceStore();
const fs = computed(() => workspace.currentWorkspace?.fileStore());
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

const rules = computed<FileItem[]>(() =>
  (fs.value?.files ?? []).filter((f) => f.type === "sigma" || f.type === "correlation"),
);
const siemName = computed(() => supportedSiems.find((s) => s.id === sigma.value?.selected_siem)?.name ?? sigma.value?.selected_siem ?? "");
const format = computed(() => sigma.value?.selected_format ?? "default");
const pipelineCount = computed(
  () => (sigma.value?.selected_pipelines.length ?? 0) + (sigma.value?.pipeline_files.length ?? 0),
);
const optionCount = computed(() => Object.keys(sigma.value?.selected_backend_options ?? {}).length);

const selected = ref<Set<string>>(new Set());
const results = ref<Map<string, BulkResult>>(new Map());
const running = ref(false);
const done = ref(0);
const total = ref(0);

// Fresh selection each time the dialog opens
watch(open, (isOpen) => {
  if (!isOpen) return;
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
function documentFor(file: FileItem): string {
  if (file.type !== "correlation") return file.content;
  const others = (fs.value?.files ?? []).filter((f) => f.type === "sigma").map((f) => f.content);
  return [...others, file.content].join("\n---\n");
}

async function run() {
  if (!sigma.value || running.value) return;
  running.value = true;
  results.value = new Map();
  const queue = rules.value.filter((r) => selected.value.has(r.id));
  total.value = queue.length;
  done.value = 0;
  for (const file of queue) {
    const outcome = await sigma.value.convertWithCurrentSettings(documentFor(file));
    const next = new Map(results.value);
    next.set(file.id, { name: file.name, title: ruleTitle(file.content), ...outcome });
    results.value = next;
    done.value++;
  }
  running.value = false;
}

const finished = computed(() => [...results.value.values()]);
const succeeded = computed(() => finished.value.filter((r) => r.error === undefined));
const failed = computed(() => finished.value.filter((r) => r.error !== undefined));
const kind = computed(() =>
  queryKind(sigma.value?.selected_siem ?? "", format.value, succeeded.value[0]?.query ?? ""),
);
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
    <DialogContent class="sm:max-w-xl" data-test-id="bulk-convert">
      <DialogHeader>
        <DialogTitle>Convert all rules</DialogTitle>
        <DialogDescription>
          To <strong>{{ siemName }}</strong>
          <template v-if="format !== 'default'"> as <code class="text-xs">{{ format }}</code></template>,
          with {{ pipelineCount }} pipeline{{ pipelineCount === 1 ? "" : "s" }}<template v-if="optionCount"> and {{ optionCount }} backend option{{ optionCount === 1 ? "" : "s" }}</template>.
          Filters in the workspace apply too.
        </DialogDescription>
      </DialogHeader>

      <div class="rounded-md border">
        <label class="flex items-center gap-2 border-b px-3 py-2 text-sm font-medium">
          <Checkbox :model-value="allSelected" :disabled="running" @update:model-value="(v) => toggleAll(v === true)" />
          {{ selected.size }} of {{ rules.length }} rules
        </label>
        <ul class="max-h-64 overflow-y-auto py-1">
          <li v-for="rule in rules" :key="rule.id" :data-rule="rule.name" class="px-3 py-1 text-sm">
            <label class="flex items-start gap-2">
              <Checkbox
                class="mt-0.5"
                :model-value="selected.has(rule.id)"
                :disabled="running"
                @update:model-value="(v) => toggle(rule.id, v === true)"
              />
              <span class="flex-1 min-w-0">
                <span class="block truncate">{{ ruleTitle(rule.content) ?? rule.name }}</span>
                <span
                  v-if="results.get(rule.id)?.error"
                  class="block text-xs text-red-700 dark:text-red-400 break-words"
                >{{ firstLine(results.get(rule.id)!.error!) }}</span>
              </span>
              <CircleCheck v-if="results.get(rule.id) && !results.get(rule.id)!.error" class="size-4 shrink-0 text-green-600" data-status="ok" />
              <CircleAlert v-else-if="results.get(rule.id)?.error" class="size-4 shrink-0 text-red-600" data-status="error" />
            </label>
          </li>
        </ul>
      </div>

      <div v-if="total" class="space-y-1">
        <Progress :model-value="(done / total) * 100" class="h-1.5" />
        <p class="text-xs text-muted-foreground" data-test-id="bulk-summary">
          <template v-if="running">Converting {{ done + 1 }} of {{ total }}…</template>
          <template v-else>{{ succeeded.length }} converted<template v-if="failed.length">, {{ failed.length }} failed</template>.</template>
        </p>
      </div>

      <DialogFooter class="gap-2 sm:justify-between">
        <Button :disabled="running || selected.size === 0" data-test-id="bulk-run" @click="run">
          <Loader2 v-if="running" class="size-4 animate-spin" />
          <Play v-else class="size-4" />
          {{ finished.length ? "Convert again" : "Convert" }}
        </Button>
        <div v-if="succeeded.length && !running" class="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" @click="copyAll"><Copy class="size-4" />Copy</Button>
          <Button variant="outline" size="sm" data-test-id="bulk-download-file" @click="downloadCombined">
            <Download class="size-4" />.{{ kind.extension }}
          </Button>
          <Button variant="outline" size="sm" data-test-id="bulk-download-zip" @click="downloadZip">
            <FileArchive class="size-4" />.zip
          </Button>
        </div>
      </DialogFooter>
    </DialogContent>
  </Dialog>
</template>
