<script lang="ts" setup>
/** Import a technique's Linux tests from the Atomic Red Team repository. */
import { ref } from "vue";
import { CircleAlert } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { useStudioLab } from "@/composables/useStudioLab";

const open = defineModel<boolean>("open", { default: false });
const lab = useStudioLab();
const emit = defineEmits<{ imported: [file: { name: string; content: string }] }>();

const technique = ref("");
const busy = ref(false);
const problem = ref("");
const skipped = ref<{ name: string; reason: string }[] | null>(null);

/** Techniques whose tests run in the guest as it is: no network, busybox and bash. */
const SUGGESTED = [
  { id: "T1053.003", name: "Cron" },
  { id: "T1136.001", name: "Local account" },
  { id: "T1003.008", name: "/etc/passwd and /etc/shadow" },
  { id: "T1070.003", name: "Clear command history" },
  { id: "T1548.001", name: "Setuid and setgid" },
  { id: "T1082", name: "System information discovery" },
];

async function load(id = technique.value) {
  technique.value = id;
  busy.value = true;
  problem.value = "";
  skipped.value = null;
  try {
    const { skipped: left, ...file } = await lab.fetchAtomic(id);
    emit("imported", file);
    skipped.value = left;
    if (!left.length) open.value = false;
  } catch (e) {
    problem.value = e instanceof Error ? e.message : String(e);
  }
  busy.value = false;
}
</script>

<template>
  <Dialog v-model:open="open">
    <DialogContent class="sm:max-w-lg">
      <DialogHeader>
        <DialogTitle>Import an Atomic Red Team technique</DialogTitle>
        <DialogDescription>
          The technique's file comes from the redcanaryco/atomic-red-team repository. Its Linux tests with a sh or bash executor become one test file, one step
          each, with the default arguments. Each step should fire a rule in the workspace.
        </DialogDescription>
      </DialogHeader>

      <form class="flex gap-2" @submit.prevent="load()">
        <Input v-model="technique" placeholder="T1053.003" aria-label="Technique ID" class="font-mono" data-test-id="lab-atomic-id" />
        <Button type="submit" :disabled="busy || !technique.trim()">{{ busy ? "Fetching" : "Import" }}</Button>
      </form>

      <p v-if="problem" class="flex items-start gap-2 text-sm text-destructive"><CircleAlert class="mt-0.5 size-4 shrink-0" /> {{ problem }}</p>

      <div v-if="skipped?.length" class="text-sm">
        <p class="font-medium">Imported. {{ skipped.length }} {{ skipped.length === 1 ? "test was" : "tests were" }} left out:</p>
        <ul class="mt-1 max-h-40 space-y-0.5 overflow-y-auto text-muted-foreground">
          <li v-for="s in skipped" :key="s.name">{{ s.name }} ({{ s.reason }})</li>
        </ul>
        <Button class="mt-3" size="sm" variant="outline" @click="open = false">Close</Button>
      </div>

      <div v-else>
        <p class="mb-1 text-xs font-medium text-muted-foreground">Techniques that run in this guest</p>
        <div class="grid grid-cols-1 gap-x-4 sm:grid-cols-2">
          <button
            v-for="s in SUGGESTED"
            :key="s.id"
            class="flex items-baseline gap-2 rounded px-1 py-1 text-left text-sm hover:bg-muted"
            :disabled="busy"
            @click="load(s.id)"
          >
            <span class="font-mono text-xs text-muted-foreground">{{ s.id }}</span>
            <span class="truncate">{{ s.name }}</span>
          </button>
        </div>
        <p class="mt-3 text-xs text-muted-foreground">
          The guest has a small Alpine userland. A test that needs a package the guest does not have still runs and logs what it can.
        </p>
      </div>
    </DialogContent>
  </Dialog>
</template>
