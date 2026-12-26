<script setup lang="ts">
import { computed, onMounted, ref, watch } from "vue";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Progress } from "@/components/ui/progress";
import { SIGMA_TARGETS } from "@/types/SIEMs";
import {
  checkStudioStored,
  downloads,
  downloadTargets,
  offlineOn,
  offlineSupported,
  setOffline,
  stopDownloads,
  storedTargets,
  studioStored,
} from "@/lib/offline";

// Known in the browser only: the page is prerendered
const supported = ref<boolean | null>(null);
const busy = ref(false);
const megabytes = ref<number | null>(null);

const missing = computed(() => SIGMA_TARGETS.size - storedTargets.value.length);
const names = computed(() => {
  const titles = storedTargets.value.map((id) => SIGMA_TARGETS.get(id)?.title ?? id);
  return titles.length > 4 ? `${titles.slice(0, 3).join(", ")} and ${titles.length - 3} more` : new Intl.ListFormat("en").format(titles);
});

async function measure() {
  await checkStudioStored();
  const usage = (await navigator.storage?.estimate?.())?.usage;
  megabytes.value = usage ? Math.round(usage / 1e6) : null;
}
onMounted(async () => {
  supported.value = offlineSupported();
  if (supported.value) await measure();
});
watch(
  () => downloads.running,
  (running) => !running && void measure(),
);

async function toggle(on: boolean) {
  busy.value = true;
  try {
    await setOffline(on);
    await measure();
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <Card class="mt-6" data-test-id="offline-settings">
    <CardHeader>
      <CardTitle>Offline use</CardTitle>
      <CardDescription>Edit, convert and test rules without a connection, in this browser</CardDescription>
    </CardHeader>
    <CardContent>
      <p v-if="supported === false" class="text-sm text-muted-foreground">This browser cannot store the Studio. A private window is one reason.</p>
      <div v-else class="space-y-4 text-sm">
        <label class="flex items-center gap-2">
          <Checkbox :model-value="offlineOn" :disabled="busy || downloads.running" @update:model-value="(v) => toggle(v === true)" />
          Keep the Studio on this computer
        </label>

        <template v-if="offlineOn && supported">
          <p v-if="!studioStored" class="text-muted-foreground">Nothing is stored yet. The Studio is stored the first time you open it.</p>
          <p v-else class="text-muted-foreground">
            The Studio is stored<template v-if="megabytes">, in about {{ megabytes }} MB</template>.
            <template v-if="storedTargets.length">Without a connection it converts to {{ names }}.</template>
            Each target you use is added.
          </p>

          <div v-if="downloads.running" class="space-y-2">
            <Progress :model-value="(downloads.done / downloads.total) * 100" class="h-1.5" />
            <p class="flex items-center justify-between gap-2 text-muted-foreground">
              <span
                >{{ downloads.done }} of {{ downloads.total }}<template v-if="downloads.now">, now {{ downloads.now }}</template></span
              >
              <Button size="sm" variant="outline" @click="stopDownloads">Stop</Button>
            </p>
          </div>
          <template v-else>
            <Button v-if="missing" size="sm" variant="outline" @click="downloadTargets"
              >Download the {{ missing === SIGMA_TARGETS.size ? "" : "other " }}{{ missing }} target{{ missing === 1 ? "" : "s" }}</Button
            >
            <p v-else class="text-muted-foreground">Every target is stored.</p>
            <p v-if="downloads.failed.length" class="text-red-700 dark:text-red-400">Not downloaded: {{ downloads.failed.join(", ") }}</p>
          </template>
        </template>
      </div>
    </CardContent>
  </Card>
</template>
