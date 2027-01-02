<script lang="ts" setup>
import { ref, onMounted, useTemplateRef, watch } from "vue";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import ReleaseNotes from "@/components/ReleaseNotes.vue";
import { Sparkles } from "lucide-vue-next";
import { longDate } from "@/lib/docsDates";
import { useChangelog } from "@/composables/useChangelog";

const props = defineProps<{
  open?: boolean;
  autoShow?: boolean;
}>();

const emit = defineEmits<{
  "update:open": [value: boolean];
}>();

const { manifest, latestRelease, hasNewRelease, loading, error, loadManifest, loadChangelog, dismissRelease } = useChangelog();

const isOpen = ref(false);
const selectedVersion = ref<string | null>(null);
const changelogContent = ref("");
const loadingChangelog = ref(false);

const notes = useTemplateRef<HTMLElement>("notes");

// Sync with parent's open prop
watch(
  () => props.open,
  (value) => {
    if (value !== undefined) {
      isOpen.value = value;
    }
  },
);

watch(isOpen, (value) => {
  emit("update:open", value);

  // Dismiss the latest release when dialog is closed
  if (!value && latestRelease.value) {
    dismissRelease(latestRelease.value.version);
  }
});

// Load changelogs on mount
onMounted(async () => {
  await loadManifest();

  // Auto-show dialog if there's a new release and autoShow is enabled
  if (props.autoShow && hasNewRelease.value) {
    await selectRelease(latestRelease.value!.version);
    isOpen.value = true;
  }
});

// Select a release and load its content
async function selectRelease(version: string) {
  selectedVersion.value = version;
  loadingChangelog.value = true;
  changelogContent.value = "";
  notes.value?.scrollTo({ top: 0 });

  try {
    const content = await loadChangelog(version);
    changelogContent.value = content || "";
  } finally {
    loadingChangelog.value = false;
  }
}

// Open the dialog and load content
async function openDialog() {
  if (!selectedVersion.value && latestRelease.value) {
    await selectRelease(latestRelease.value.version);
  }
  isOpen.value = true;
}

// Close the dialog
function closeDialog() {
  isOpen.value = false;
}

// Expose openDialog method for parent components
defineExpose({
  openDialog,
  hasNewRelease,
});
</script>

<template>
  <Dialog v-model:open="isOpen">
    <!-- A phone gives it the whole screen, clear of the notch and the home bar -->
    <DialogContent
      @open-auto-focus.prevent="notes?.focus()"
      class="flex flex-col gap-0 overflow-hidden p-0 max-sm:h-dvh max-sm:max-w-none max-sm:rounded-none max-sm:border-0 max-sm:pt-[env(safe-area-inset-top)] sm:h-[88dvh] sm:max-w-5xl [&>[data-slot=dialog-close]]:hidden"
    >
      <DialogHeader class="flex h-14 shrink-0 flex-row items-center gap-2 border-b pr-2 pl-4 sm:pl-6">
        <Sparkles class="size-5 text-primary" aria-hidden="true" />
        <DialogTitle class="text-lg font-semibold">What's new</DialogTitle>
        <DialogDescription class="sr-only">Releases of Detection Studio</DialogDescription>
        <Button variant="ghost" class="ml-auto pointer-coarse:h-11" @click="closeDialog">Close</Button>
      </DialogHeader>

      <p v-if="loading" class="py-12 text-center text-muted-foreground">Loading the changelog</p>
      <p v-else-if="error" class="p-6 text-destructive">The changelog did not load: {{ error }}</p>

      <div v-else class="flex min-h-0 flex-1 flex-col md:flex-row">
        <!-- Releases: a strip on small screens, a column from md up -->
        <nav
          class="flex shrink-0 snap-x scroll-px-4 gap-1 overflow-x-auto border-b px-4 py-2 [scrollbar-width:none] sm:px-6 md:w-56 md:flex-col md:overflow-y-auto md:border-r md:border-b-0 md:p-3"
          aria-label="Releases"
        >
          <button
            v-for="release in manifest?.releases"
            :key="release.version"
            type="button"
            class="shrink-0 snap-start rounded-md px-3 py-2 text-left whitespace-nowrap"
            :class="selectedVersion === release.version ? 'bg-accent text-foreground' : 'text-muted-foreground hover:bg-accent/50 hover:text-foreground'"
            :aria-current="selectedVersion === release.version || undefined"
            @click="selectRelease(release.version)"
          >
            <span class="block text-sm font-medium">{{ release.version.replace(/ Release$/, "") }}</span>
            <span class="block text-xs text-muted-foreground max-md:hidden">{{ longDate(release.date) }}</span>
          </button>
        </nav>

        <div
          ref="notes"
          class="min-h-0 flex-1 overflow-y-auto overscroll-contain outline-none px-4 pt-5 pb-[calc(2rem+env(safe-area-inset-bottom))] sm:px-6"
          tabindex="0"
        >
          <p v-if="loadingChangelog" class="py-12 text-center text-muted-foreground">Loading the release notes</p>
          <ReleaseNotes v-else-if="changelogContent" :key="selectedVersion ?? ''" :markdown="changelogContent" class="mx-auto max-w-2xl" />
        </div>
      </div>
    </DialogContent>
  </Dialog>
</template>
