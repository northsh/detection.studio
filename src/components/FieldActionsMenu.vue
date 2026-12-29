<script lang="ts" setup>
import { computed } from "vue";
import { Copy, Eraser, FilterX, PencilLine, TextCursorInput } from "lucide-vue-next";
import { toast } from "vue-sonner";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useWorkspaceStore } from "@/stores/WorkspaceStore.ts";
import { sampleValues } from "@/lib/fieldFilter";
import { ruleFieldFor } from "@/lib/outputFields";
import { reveal } from "@/lib/reveal";
import type { QueryHint } from "@/lib/queryHints";
import HintItems from "@/components/workbench/HintItems.vue";

/**
 * Quick actions for a field clicked in the SIEM output. Actions that need a
 * value write a sensible one and open the file with it selected, so typing
 * replaces it: no dialog in between.
 */
const open = defineModel<boolean>("open", { default: false });
const props = defineProps<{
  /** The field name as shown in the output. */
  output: string;
  /** The hint on the same spot. Without a field, the menu holds the hint alone. */
  hint?: QueryHint;
  /** Where the field is, relative to the positioned parent, to place the menu. */
  anchor: { left: number; top: number; width: number; height: number } | null;
}>();

/** Value written when there is no sample value to start from. */
const PLACEHOLDER = "CHANGE_ME";

const workspace = useWorkspaceStore();
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());
const data = computed(() => workspace.currentWorkspace?.dataStore());

const mapping = computed(() => ruleFieldFor(props.output, sigma.value?.siem_fields ?? []));
const field = computed(() => mapping.value?.field ?? props.output);

// Values seen in the sample data, under the rule's name or the output's
const suggestions = computed(() => {
  const events = data.value?.current_data_frame;
  const seen = sampleValues(events, field.value, 8);
  return seen.length ? seen : sampleValues(events, props.output, 8);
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

function failed(title: string, error?: string) {
  toast.error(title, { description: error });
}

/** A store action's result, or its error as a failed result. */
function attempt<T extends { success: boolean; error?: string }>(action: () => T): T | { success: false; error: string } {
  try {
    return action();
  } catch (e) {
    return { success: false, error: e instanceof Error ? e.message : String(e) };
  }
}

/** Exclude one value; without one, write a placeholder and select it. */
function exclude(value?: string) {
  if (!sigma.value) return;
  // Throws when the exclusions file has a YAML error, rather than overwrite it
  const result = attempt(() => sigma.value!.addExclusion({ field: field.value, modifier: "equals", value: value ?? PLACEHOLDER }));
  if (!result.success) return failed("Could not add the exclusion", result.error);
  if (value === undefined) {
    reveal(result.fileId!, field.value);
    toast(`Type the ${field.value} value to exclude`, {
      description: `In ${result.fileName}. Add |contains, |startswith or |re to the key to match differently.`,
    });
  } else {
    toast(`Excluding events where ${field.value} is ${value}`, { description: `Added to ${result.fileName}.` });
  }
}

function rename() {
  if (!sigma.value) return;
  const result = sigma.value.renameField(field.value, props.output);
  reveal(result.fileId, result.key);
  toast(result.kind === "existing" ? `${field.value} is renamed in ${result.fileName}` : `Type the new name for ${field.value}`, {
    description:
      result.kind === "existing" ? `In ${result.fileName}.` : `${result.kind === "create" ? "New pipeline" : "In"} ${result.fileName}, for ${result.scope}.`,
  });
}

function remove() {
  if (!sigma.value) return;
  // Both names, so the step matches before or after a field mapping
  const result = attempt(() => sigma.value!.removeField([field.value, props.output, ...(mapping.value?.outputs ?? [])]));
  if (!result.success) return failed("Could not remove the field", result.error);
  toast(`Removed ${field.value} from the query`, {
    description: `Added to ${result.fileName}. Delete that pipeline to bring it back.`,
  });
}

async function copy() {
  try {
    await navigator.clipboard.writeText(props.output);
    toast(`Copied ${props.output}`);
  } catch {
    failed("Could not copy to the clipboard");
  }
}
</script>

<template>
  <DropdownMenu v-model:open="open" :modal="false">
    <DropdownMenuTrigger as-child>
      <div class="pointer-events-none absolute" :style="anchorStyle" aria-hidden="true" />
    </DropdownMenuTrigger>
    <DropdownMenuContent class="w-72" align="start" :collision-padding="8" data-test-id="field-actions">
      <HintItems v-if="hint" :hint="hint" />
      <template v-if="output">
        <DropdownMenuSeparator v-if="hint" />
        <DropdownMenuLabel class="py-1">
          <span class="block truncate font-mono text-sm">{{ field }}</span>
          <span v-if="field !== output" class="block truncate text-xs font-normal text-muted-foreground">
            Shown as <code class="font-mono">{{ output }}</code>
          </span>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />

        <DropdownMenuSub v-if="suggestions.length">
          <DropdownMenuSubTrigger data-action="exclude">
            <FilterX class="size-4 text-muted-foreground" />
            Exclude a value
          </DropdownMenuSubTrigger>
          <DropdownMenuSubContent class="max-w-80">
            <DropdownMenuLabel class="text-xs font-normal text-muted-foreground">From your sample data</DropdownMenuLabel>
            <DropdownMenuItem v-for="v in suggestions" :key="v" data-action="exclude-value" @select="exclude(v)">
              <span class="truncate font-mono text-xs">{{ v }}</span>
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem data-action="exclude-other" @select="exclude()">
              <TextCursorInput class="size-4 text-muted-foreground" />
              Another value…
            </DropdownMenuItem>
          </DropdownMenuSubContent>
        </DropdownMenuSub>
        <DropdownMenuItem v-else data-action="exclude-other" @select="exclude()">
          <FilterX class="size-4 text-muted-foreground" />
          Exclude a value…
        </DropdownMenuItem>

        <DropdownMenuItem data-action="rename" @select="rename">
          <PencilLine class="size-4 text-muted-foreground" />
          Rename field…
        </DropdownMenuItem>
        <DropdownMenuItem data-action="remove" @select="remove">
          <Eraser class="size-4 text-muted-foreground" />
          Remove from query
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem data-action="copy" @select="copy">
          <Copy class="size-4 text-muted-foreground" />
          Copy field name
        </DropdownMenuItem>
      </template>
    </DropdownMenuContent>
  </DropdownMenu>
</template>
