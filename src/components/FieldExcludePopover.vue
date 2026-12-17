<script lang="ts" setup>
import { computed, ref, watch } from "vue";
import { FilterX } from "lucide-vue-next";
import { toast } from "vue-sonner";
import { Popover, PopoverAnchor, PopoverContent } from "@/components/ui/popover";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { EXCLUDE_MODIFIERS, sampleValues, type ExcludeModifier } from "@/lib/fieldFilter";
import { ruleFieldFor } from "@/lib/outputFields";

/**
 * Opened by clicking a field in the SIEM output: excludes events where that
 * field has a given value, by adding it to the rule's exclusions filter.
 */
const open = defineModel<boolean>("open", { default: false });
const props = defineProps<{
  /** The field name as shown in the output. */
  output: string;
  /** Where the field is, relative to the positioned parent, to place the popover. */
  anchor: { left: number; top: number; width: number; height: number } | null;
}>();

const workspace = useWorkspaceStore();
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());
const data = computed(() => workspace.currentWorkspace?.dataStore());

const mapping = computed(() => ruleFieldFor(props.output, sigma.value?.siem_fields ?? []));
const field = computed(() => mapping.value?.field ?? props.output);

const modifier = ref<ExcludeModifier>("equals");
const value = ref("");
watch(open, (isOpen) => {
  if (isOpen) {
    modifier.value = "equals";
    value.value = "";
  }
});

// Values seen in the sample data, under the rule's name or the output's
const suggestions = computed(() => {
  const events = data.value?.current_data_frame;
  const seen = sampleValues(events, field.value);
  return seen.length ? seen : sampleValues(events, props.output);
});

const anchorStyle = computed(() =>
  props.anchor
    ? {
        left: `${props.anchor.left}px`,
        top: `${props.anchor.top}px`,
        width: `${props.anchor.width}px`,
        height: `${props.anchor.height}px`,
      }
    : { display: "none" },
);

function add() {
  if (!sigma.value || value.value === "") return;
  const result = sigma.value.addExclusion({ field: field.value, modifier: modifier.value, value: value.value });
  if (!result.success) {
    toast.error("Could not add the exclusion", { description: result.error });
    return;
  }
  open.value = false;
  toast(`Excluding events where ${field.value} ${EXCLUDE_MODIFIERS.find((m) => m.id === modifier.value)?.label} ${value.value}`, {
    description: `Added to ${result.fileName}. Edit or delete that filter to change it.`,
  });
}
</script>

<template>
  <Popover v-model:open="open">
    <PopoverAnchor as-child>
      <div class="pointer-events-none absolute" :style="anchorStyle" aria-hidden="true" />
    </PopoverAnchor>
    <PopoverContent
      class="w-80 p-3"
      align="start"
      data-test-id="field-exclude"
      @focus-outside="(e: Event) => e.preventDefault()"
    >
      <div class="mb-2 flex items-start gap-2">
        <FilterX class="mt-0.5 size-4 shrink-0 text-muted-foreground" />
        <div class="min-w-0">
          <p class="text-sm font-medium">Exclude events by <code class="font-mono">{{ field }}</code></p>
          <p v-if="field !== output" class="text-xs text-muted-foreground">
            Shown as <code class="font-mono">{{ output }}</code> in the query
          </p>
        </div>
      </div>
      <form class="space-y-2" @submit.prevent="add">
        <div class="flex gap-2">
          <Select v-model="modifier">
            <SelectTrigger size="sm" class="h-8 w-32 shrink-0 text-xs" aria-label="How to match">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem v-for="m in EXCLUDE_MODIFIERS" :key="m.id" :value="m.id">{{ m.label }}</SelectItem>
            </SelectContent>
          </Select>
          <Input
            v-model="value"
            class="h-8 text-xs font-mono"
            placeholder="value"
            list="field-exclude-values"
            aria-label="Value to exclude"
            autofocus
          />
          <datalist id="field-exclude-values">
            <option v-for="s in suggestions" :key="s" :value="s" />
          </datalist>
        </div>
        <p class="text-xs text-muted-foreground">
          Adds a Sigma filter so matching events no longer trigger this rule.
        </p>
        <Button type="submit" size="sm" class="w-full" :disabled="value === ''" data-test-id="field-exclude-add">
          Add exclusion
        </Button>
      </form>
    </PopoverContent>
  </Popover>
</template>
