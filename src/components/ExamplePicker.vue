<script setup lang="ts">
/**
 * Start a workspace from a docs example: every live rule in the docs, with the
 * pipelines, filters and test events the page tests it with. Technique pages
 * come first. Open it by setting examplePickerOpen (lib/openDocsExample).
 */
import { computed, ref, watch } from "vue";
import { useRouter } from "vue-router";
import { LoaderCircle } from "lucide-vue-next";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { ORDER } from "@/docs/nav";
import { filterPickerPages, pickerPages, type DocsExample, type PickerPage } from "@/lib/docsExamples";
import { examplePickerOpen, loadExampleCatalog, openExample } from "@/lib/openDocsExample";

const router = useRouter();
const pages = ref<PickerPage[]>([]);
const loading = ref(false);
const error = ref("");
const query = ref("");

watch(examplePickerOpen, async (open) => {
  if (!open || pages.value.length) return;
  loading.value = true;
  try {
    const catalog = await loadExampleCatalog();
    pages.value = pickerPages(
      catalog,
      ORDER.map((p) => ({ path: p.path, title: p.frontmatter.title, group: p.group, attack: p.frontmatter.attack })),
    );
  } catch (e) {
    error.value = "The docs examples did not load. Reload the page and try again.";
    console.error(e);
  } finally {
    loading.value = false;
  }
});

const shown = computed(() => filterPickerPages(pages.value, query.value));
const fileCount = (e: DocsExample) =>
  [
    e.pipelines.length && `${e.pipelines.length} pipeline${e.pipelines.length > 1 ? "s" : ""}`,
    e.filters.length && `${e.filters.length} filter${e.filters.length > 1 ? "s" : ""}`,
    e.events && "test events",
  ]
    .filter(Boolean)
    .join(", ");

function choose(page: PickerPage, example: DocsExample) {
  openExample(page.path, example);
  examplePickerOpen.value = false;
  query.value = "";
  if (router.currentRoute.value.path !== "/") router.push("/");
}
</script>

<template>
  <Dialog v-model:open="examplePickerOpen">
    <DialogContent class="flex max-h-[85vh] flex-col gap-3 sm:max-w-2xl" data-test-id="example-picker">
      <DialogHeader>
        <DialogTitle>Start from a docs example</DialogTitle>
        <DialogDescription>
          Each example opens in a new workspace with the rule, the pipelines and filters its page uses, and the page's test events in the data view.
        </DialogDescription>
      </DialogHeader>
      <Input v-model="query" placeholder="Search by technique, ATT&CK ID or field, e.g. T1003 or CommandLine" aria-label="Search the docs examples" />
      <div class="-mx-6 min-h-0 flex-1 overflow-y-auto border-t px-6">
        <div v-if="loading" class="flex items-center gap-2 py-6 text-sm text-muted-foreground">
          <LoaderCircle class="size-4 animate-spin" /> Loading the docs examples
        </div>
        <p v-else-if="error" class="py-6 text-sm text-destructive">{{ error }}</p>
        <p v-else-if="!shown.length" class="py-6 text-sm text-muted-foreground">Nothing matches “{{ query }}”.</p>
        <section v-for="page in shown" :key="page.path" class="border-b py-3 last:border-b-0">
          <div class="flex items-baseline gap-2">
            <h3 class="text-sm font-semibold">{{ page.title }}</h3>
            <span class="text-xs text-muted-foreground">{{ page.group }}</span>
            <span v-if="page.attack.length" class="ml-auto text-xs text-muted-foreground tabular-nums">{{ page.attack.join(" ") }}</span>
          </div>
          <ul class="mt-1.5">
            <li v-for="(example, i) in page.examples" :key="i">
              <button
                type="button"
                class="flex w-full items-baseline gap-2 rounded-md px-2 py-1.5 text-left text-sm hover:bg-accent"
                data-test-id="example-picker-item"
                @click="choose(page, example)"
              >
                <span class="min-w-0 truncate">{{ example.title }}</span>
                <span v-if="example.section" class="hidden min-w-0 truncate text-xs text-muted-foreground sm:inline">{{ example.section.text }}</span>
                <span class="ml-auto shrink-0 text-xs text-muted-foreground">{{ fileCount(example) }}</span>
              </button>
            </li>
          </ul>
        </section>
      </div>
    </DialogContent>
  </Dialog>
</template>
