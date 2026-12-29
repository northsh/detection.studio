<script setup lang="ts">
/** A configuration of Sysmon or auditd, in the version that a run used. */
import { computed, ref } from "vue";
import { ArrowUpRight, Check, Copy, Download } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import PrismEditor from "@/components/PrismEditor.vue";
import type { LabsConfiguration } from "@/lib/labs";

const props = defineProps<{ digest: string; configuration: LabsConfiguration }>();
const open = defineModel<boolean>("open", { default: false });
const copied = ref(false);
const text = computed(() => props.configuration.text ?? "");
const xml = computed(() => props.configuration.file.endsWith(".xml"));

async function copy() {
  await navigator.clipboard.writeText(text.value);
  copied.value = true;
  setTimeout(() => (copied.value = false), 1500);
}

function download() {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text.value], { type: "text/plain" }));
  link.download = props.configuration.file;
  link.click();
  URL.revokeObjectURL(link.href);
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent class="flex max-h-[85dvh] flex-col gap-3 sm:max-w-3xl">
      <DialogHeader>
        <DialogTitle>{{ configuration.file }}</DialogTitle>
        <DialogDescription>{{ configuration.earlier ? "Earlier version" : "Current version" }}, SHA-256 {{ digest }}</DialogDescription>
      </DialogHeader>
      <div class="min-h-0 flex-1 overflow-auto rounded-md border text-xs">
        <PrismEditor :model-value="text" :language="xml ? 'xml' : 'ini'" :read-only="true" :word-wrap="true" />
      </div>
      <div class="flex gap-2">
        <Button size="sm" variant="outline" @click="copy"><Check v-if="copied" /><Copy v-else />{{ copied ? "Copied" : "Copy" }}</Button>
        <Button size="sm" variant="outline" @click="download"><Download />Download</Button>
        <Button v-if="configuration.url" as-child size="sm" variant="outline"
          ><a :href="configuration.url" target="_blank" rel="noopener">Source<ArrowUpRight /></a
        ></Button>
      </div>
    </DialogContent>
  </Dialog>
</template>
