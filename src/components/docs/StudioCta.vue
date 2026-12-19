<script setup lang="ts">
/**
 * The call to action for the Studio, with the sigma-cli command for readers who
 * would rather convert on their own machine. In markdown: <StudioCta />, or
 * <StudioCta example="deeper/dcsync#allow-named-accounts" /> to open a page's
 * live example (the first under that heading) in a Studio workspace.
 */
import { computed, ref } from "vue";
import { ArrowRight, Check, Copy } from "lucide-vue-next";
import { Button } from "@/components/ui/button";
import { exampleLink } from "@/lib/docsExamples";

const props = withDefaults(defineProps<{ title?: string; command?: string; example?: string }>(), {
  title: "Write your own rules in the Studio",
  command: "uvx --from sigma-cli --with pysigma-backend-splunk sigma convert -t splunk -p splunk_windows rules/",
  example: "",
});

/** The Studio link: the example's workspace when one is named */
const to = computed(() => {
  if (!props.example) return "/";
  const [path, section] = props.example.replace(/^\/?(docs\/)?/, "").split("#");
  return exampleLink(path, section || undefined);
});

const copied = ref(false);
async function copy() {
  await navigator.clipboard.writeText(props.command);
  copied.value = true;
  setTimeout(() => (copied.value = false), 1500);
}
</script>

<template>
  <aside class="not-prose my-8 overflow-hidden rounded-xl border bg-card" data-test-id="studio-cta">
    <div class="flex flex-col gap-4 p-5 sm:flex-row sm:items-center">
      <div class="min-w-0 flex-1">
        <div class="text-base font-semibold">{{ title }}</div>
        <p class="mt-1 text-sm leading-relaxed text-muted-foreground">
          <slot>
            Paste a rule, pick Splunk, Elastic, Sentinel or Loki, and add your own pipelines, filters and test events. The same pySigma converter as these pages
            runs in your browser through Pyodide.
          </slot>
        </p>
      </div>
      <Button as-child size="lg" class="shrink-0">
        <router-link :to="to">
          {{ example ? "Open this example" : "Open the Studio" }}
          <ArrowRight class="size-4" />
        </router-link>
      </Button>
    </div>
    <div class="border-t bg-muted/40 px-5 py-3">
      <div class="mb-1.5 text-xs text-muted-foreground">
        Or convert a folder of rules with
        <a href="https://github.com/SigmaHQ/sigma-cli" target="_blank" rel="noopener" class="underline underline-offset-2">sigma-cli</a>, using
        <a href="https://docs.astral.sh/uv/" target="_blank" rel="noopener" class="underline underline-offset-2">uv</a>:
      </div>
      <div class="flex items-center gap-2 rounded-md border bg-background">
        <code class="min-w-0 flex-1 overflow-x-auto whitespace-nowrap px-3 py-2 font-mono text-xs">{{ command }}</code>
        <button
          type="button"
          class="shrink-0 px-2.5 text-muted-foreground hover:text-foreground"
          :aria-label="copied ? 'Copied' : 'Copy command'"
          @click="copy"
        >
          <Check v-if="copied" class="size-4" />
          <Copy v-else class="size-4" />
        </button>
      </div>
    </div>
  </aside>
</template>
