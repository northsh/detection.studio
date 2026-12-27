<script setup lang="ts">
import { onMounted, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { forgetAll, historyOn, historyRevision, historySize, setHistory } from "@/lib/history/history";
import { KEEP_DAYS } from "@/lib/history/versions";

// Read in the browser only: the page is prerendered
const size = ref<{ versions: number; bytes: number } | null>(null);
const asking = ref(false);
const measure = async () => (size.value = await historySize().catch(() => null));
onMounted(measure);
watch(historyRevision, measure);

async function clear() {
  asking.value = false;
  await forgetAll();
}
const inWords = (bytes: number) => (bytes < 1e6 ? `${Math.max(1, Math.round(bytes / 1000))} KB` : `${(bytes / 1e6).toFixed(1)} MB`);
</script>

<template>
  <Card class="mt-6" data-test-id="history-settings">
    <CardHeader>
      <CardTitle>File history</CardTitle>
      <CardDescription>Earlier versions of your files, and files you deleted, in this browser</CardDescription>
    </CardHeader>
    <CardContent class="space-y-4 text-sm">
      <label class="flex items-center gap-2">
        <Checkbox :model-value="historyOn" @update:model-value="(v) => setHistory(v === true)" />
        Keep versions for {{ KEEP_DAYS }} days
      </label>
      <template v-if="size?.versions">
        <p class="text-muted-foreground">
          {{ size.versions.toLocaleString("en") }} version{{ size.versions === 1 ? "" : "s" }} stored, {{ inWords(size.bytes) }} of text.
        </p>
        <div v-if="asking" class="flex flex-wrap items-center gap-2">
          <span>Delete the versions of every workspace?</span>
          <Button size="sm" variant="destructive" @click="clear">Delete</Button>
          <Button size="sm" variant="outline" @click="asking = false">Cancel</Button>
        </div>
        <Button v-else size="sm" variant="outline" @click="asking = true">Delete all versions</Button>
      </template>
      <p v-else-if="size" class="text-muted-foreground">Nothing is stored.</p>
    </CardContent>
  </Card>
</template>
