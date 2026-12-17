<script lang="ts" setup>
import { computed } from "vue";
import { SlidersHorizontal, RotateCcw } from "lucide-vue-next";
import type { BackendOption } from "@northsh/pysigma-node";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";

const workspace = useWorkspaceStore();
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

const description = computed(() => sigma.value?.backend_description ?? null);

const formats = computed(() =>
  Object.entries(description.value?.formats ?? {}).map(([name, text]) => ({ name, text })),
);

const format = computed({
  get: () => sigma.value?.selected_format ?? "default",
  set: (value: string) => {
    if (sigma.value) sigma.value.selected_format = value;
  },
});

const options = computed<BackendOption[]>(() => description.value?.options ?? []);
const values = computed(() => sigma.value?.selected_backend_options ?? {});
const changedCount = computed(() => Object.keys(values.value).length);

function label(name: string): string {
  return name.replace(/_/g, " ");
}

function placeholder(option: BackendOption): string {
  if (option.default === null || option.default === undefined) return "";
  return Array.isArray(option.default) ? option.default.join(", ") : String(option.default);
}

function current(option: BackendOption): unknown {
  return option.name in values.value ? values.value[option.name] : option.default;
}

function textValue(option: BackendOption): string {
  if (!(option.name in values.value)) return "";
  const value = values.value[option.name];
  return Array.isArray(value) ? value.join(", ") : String(value ?? "");
}

function setOption(option: BackendOption, raw: unknown) {
  if (!sigma.value) return;
  const next = { ...values.value };
  let value: unknown = raw;
  if (option.type === "number") {
    value = raw === "" ? undefined : Number(raw);
    if (typeof value === "number" && Number.isNaN(value)) value = undefined;
  } else if (option.type === "string[]") {
    const items = String(raw).split(",").map((s) => s.trim()).filter(Boolean);
    value = items.length ? items : undefined;
  } else if (option.type === "string") {
    value = raw === "" ? undefined : String(raw);
  }
  // Only keep values that differ from the backend's default
  if (value === undefined || JSON.stringify(value) === JSON.stringify(option.default)) {
    delete next[option.name];
  } else {
    next[option.name] = value;
  }
  sigma.value.selected_backend_options = next;
}

function resetOptions() {
  if (sigma.value) sigma.value.selected_backend_options = {};
}
</script>

<template>
  <div v-if="description" class="ml-auto flex items-center gap-1.5">
    <Select v-if="formats.length > 1" v-model="format">
      <SelectTrigger
        size="sm"
        class="h-6! text-xs px-2 py-0 bg-background/60 max-w-44"
        data-test-id="output-format"
        aria-label="Output format"
      >
        <SelectValue placeholder="Format"><span class="font-mono">{{ format }}</span></SelectValue>
      </SelectTrigger>
      <SelectContent align="end" class="max-w-80">
        <SelectItem
          v-for="f in formats"
          :key="f.name"
          :value="f.name"
          :data-format="f.name"
          :text-value="f.name"
        >
          <div class="flex flex-col">
            <span class="font-mono text-xs">{{ f.name }}</span>
            <span class="text-[11px] text-muted-foreground leading-snug whitespace-normal">{{ f.text }}</span>
          </div>
        </SelectItem>
      </SelectContent>
    </Select>

    <Popover v-if="options.length">
      <PopoverTrigger as-child>
        <Button
          variant="ghost"
          size="icon"
          class="size-6 relative"
          data-test-id="backend-options"
          aria-label="Backend options"
          title="Backend options"
        >
          <SlidersHorizontal class="size-3.5" />
          <span
            v-if="changedCount"
            class="absolute -top-0.5 -right-0.5 size-3.5 rounded-full bg-primary text-primary-foreground text-[9px] leading-3.5 text-center"
          >{{ changedCount }}</span>
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" class="w-80 p-3" data-test-id="backend-options-panel">
        <div class="flex items-center justify-between mb-2">
          <div>
            <p class="text-sm font-medium">Backend options</p>
            <p class="text-xs text-muted-foreground">Passed to the backend when converting. Empty fields use the default.</p>
          </div>
          <Button
            v-if="changedCount"
            variant="ghost"
            size="icon"
            class="size-6 shrink-0"
            title="Reset to defaults"
            @click="resetOptions"
          >
            <RotateCcw class="size-3.5" />
          </Button>
        </div>
        <div class="space-y-2.5 max-h-80 overflow-y-auto pr-1">
          <div v-for="option in options" :key="option.name" class="space-y-1" :data-option="option.name">
            <div v-if="option.type === 'boolean'" class="flex items-center gap-2">
              <Checkbox
                :id="`opt-${option.name}`"
                :model-value="current(option) === true"
                @update:model-value="(v) => setOption(option, v === true)"
              />
              <Label :for="`opt-${option.name}`" class="text-xs capitalize">{{ label(option.name) }}</Label>
            </div>
            <template v-else>
              <Label :for="`opt-${option.name}`" class="text-xs capitalize">
                {{ label(option.name) }}
                <span v-if="option.type === 'string[]'" class="text-muted-foreground font-normal normal-case">(comma separated)</span>
              </Label>
              <Input
                :id="`opt-${option.name}`"
                :type="option.type === 'number' ? 'number' : 'text'"
                class="h-7 text-xs font-mono"
                :model-value="textValue(option)"
                :placeholder="placeholder(option)"
                @change="(e: Event) => setOption(option, (e.target as HTMLInputElement).value)"
              />
            </template>
          </div>
        </div>
      </PopoverContent>
    </Popover>
  </div>
</template>
