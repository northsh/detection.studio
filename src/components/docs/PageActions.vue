<script setup lang="ts">
/**
 * Page header actions: "Copy page" copies the page as markdown (the same text
 * as /docs/<path>.md); the menu opens that copy, hands it to Claude or ChatGPT,
 * or opens the source file on GitHub. The raw markdown loads on demand, so it
 * stays out of the entry chunk.
 */
import { computed, ref } from "vue";
import { Check, ChevronDown, Copy } from "lucide-vue-next";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import type { DocPage } from "@/docs/nav";
import { markdownUrl, pageMarkdown, SITE_ORIGIN, stripFrontmatter } from "@/lib/docsMarkdownExport";

const props = defineProps<{ page: DocPage }>();

const raws = import.meta.glob<string>("../../docs/pages/**/*.md", { query: "?raw", import: "default" });

const REPO = "https://github.com/northsh/detection.studio";

const mdPath = computed(() => markdownUrl(props.page.path));
const mdHref = computed(() => import.meta.env.BASE_URL.replace(/\/$/, "") + mdPath.value);
const absoluteMd = computed(() => SITE_ORIGIN + mdPath.value);
const prompt = computed(() => encodeURIComponent(`Read ${absoluteMd.value} so I can ask questions about it.`));
const claudeHref = computed(() => `https://claude.ai/new?q=${prompt.value}`);
const chatgptHref = computed(() => `https://chatgpt.com/?q=${prompt.value}`);
const editHref = computed(() => `${REPO}/edit/main/src/docs/${props.page.file.replace(/^\.\//, "")}`);

const copied = ref(false);
const failed = ref(false);
let timer: ReturnType<typeof setTimeout> | undefined;

async function copyPage() {
  failed.value = false;
  try {
    const load = raws[props.page.file.replace("./pages/", "../../docs/pages/")];
    if (!load) throw new Error(`No source for ${props.page.file}`);
    const body = stripFrontmatter(await load());
    const fm = props.page.frontmatter;
    await navigator.clipboard.writeText(
      pageMarkdown({ path: props.page.path, title: fm.title, description: fm.description, body }),
    );
    copied.value = true;
    clearTimeout(timer);
    timer = setTimeout(() => (copied.value = false), 2000);
  } catch {
    failed.value = true;
  }
}
</script>

<template>
  <div class="inline-flex shrink-0 items-stretch rounded-md border text-xs font-medium shadow-xs">
    <button
      type="button"
      class="inline-flex items-center gap-1.5 rounded-l-md px-2.5 py-1.5 hover:bg-accent focus-visible:outline-2 focus-visible:outline-ring"
      :aria-label="failed ? 'Copy failed, select to try again' : 'Copy page as Markdown'"
      @click="copyPage"
    >
      <Check v-if="copied" class="size-3.5" aria-hidden="true" />
      <Copy v-else class="size-3.5" aria-hidden="true" />
      <span aria-live="polite">{{ copied ? "Copied" : failed ? "Copy failed" : "Copy page" }}</span>
    </button>
    <DropdownMenu>
      <DropdownMenuTrigger
        class="inline-flex items-center rounded-r-md border-l px-1.5 hover:bg-accent focus-visible:outline-2 focus-visible:outline-ring"
        aria-label="More page actions"
      >
        <ChevronDown class="size-3.5" aria-hidden="true" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" class="min-w-52">
        <DropdownMenuItem as-child>
          <a :href="mdHref" target="_blank" rel="noopener">View as Markdown</a>
        </DropdownMenuItem>
        <DropdownMenuItem as-child>
          <a :href="claudeHref" target="_blank" rel="noopener">Open in Claude</a>
        </DropdownMenuItem>
        <DropdownMenuItem as-child>
          <a :href="chatgptHref" target="_blank" rel="noopener">Open in ChatGPT</a>
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem as-child>
          <a :href="editHref" target="_blank" rel="noopener">Edit on GitHub</a>
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  </div>
</template>
