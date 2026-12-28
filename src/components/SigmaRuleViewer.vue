<script lang="ts" setup>
/** One published rule: its YAML, and beside it where it comes from, what set it off and which rules are like it */
import { fillPlaceholders } from "@/composables/usePlaceholders";
import { placeholdersOf } from "@/lib/placeholders";
import { computed, ref, shallowRef, watch } from "vue";
import { useRouter } from "vue-router";
import { toast } from "vue-sonner";
import { PhBookOpen, PhCopy, PhFileText, PhGithubLogo, PhGitDiff, PhLink, PhMonitorPlay, PhPalette, PhShieldCheck } from "@phosphor-icons/vue";
import { Button } from "@/components/ui/button";
import PrismEditor from "./PrismEditor.vue";
import LevelMark from "@/components/workbench/LevelMark.vue";
import Pane from "@/components/workbench/Pane.vue";
import Rollout from "@/components/workbench/Rollout.vue";
import { readRule } from "@/composables/useInspector";
import { logSections } from "@/docs/logSources";
import { ORDER } from "@/docs/nav";
import { loadCorpus, type SimilarRule } from "@/lib/insights/corpus";
import { techniquesOf } from "@/lib/insights/recordings";
import { attackUrl, loadLabsIndex, replayLink, sentenceCase, type LabsTest } from "@/lib/labs";
import { githubUrl, license, publisher, purpose } from "@/lib/ruleSources";
import { productName, sourceName, tacticsOf } from "@/lib/ruleTree";
import { useSigmaRulesStore, type SigmaRule } from "@/stores/SigmaBrowserStore";

const router = useRouter();
const sigmaRulesStore = useSigmaRulesStore();
const isImporting = ref(false);
const base = import.meta.env.BASE_URL;

const currentRule = computed(() => sigmaRulesStore.currentRule);
const currentRuleContent = computed(() => sigmaRulesStore.currentRuleContent);
const loading = computed(() => sigmaRulesStore.isLoadingIndividualRule);
const yaml = computed(() => (loading.value ? undefined : readRule(currentRuleContent.value).rule));
const strings = (value: unknown) => (Array.isArray(value) ? value : value ? [value] : []).map(String);
const references = computed(() => strings(yaml.value?.references));
const falsePositives = computed(() => strings(yaml.value?.falsepositives).filter((f) => !/^(unknown|none|unlikely)$/i.test(f)));
const logs = computed(() => (yaml.value ? logSections(yaml.value) : []));
/** What the publisher says the log needs, such as an audit policy */
const definition = computed(() => {
  const text = (yaml.value?.logsource as Record<string, unknown> | undefined)?.definition;
  return typeof text === "string" ? text.replace(/^requirements?:\s*/i, "").trim() : "";
});
/** Values the publisher left open, such as %admin_accounts% */
const placeholders = computed(() => [...placeholdersOf(currentRuleContent.value).keys()]);
const techniques = computed(() => techniquesOf(currentRule.value?.tags));
const pages = computed(() =>
  ORDER.filter((p) =>
    (p.frontmatter.attack ?? []).some((a: string) => techniques.value.some((t) => a === t || a.startsWith(`${t}.`) || t.startsWith(`${a}.`))),
  ),
);

function date(text: string): string {
  const d = new Date(`${text}T00:00:00Z`);
  return Number.isNaN(d.getTime()) ? text : d.toLocaleDateString("en", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });
}
function shortUrl(url: string): string {
  try {
    const { hostname, pathname } = new URL(url);
    return hostname.replace("www.", "") + pathname.replace(/\/$/, "");
  } catch {
    return url;
  }
}
const isLink = (text: string) => /^https?:\/\//.test(text);

const recorded = shallowRef<LabsTest[]>([]);
const similar = shallowRef<SimilarRule[] | null>(null);
watch(
  currentRule,
  async (rule) => {
    recorded.value = [];
    if (!rule?.labs) return;
    const index = await loadLabsIndex().catch(() => null);
    if (index && rule === currentRule.value) recorded.value = index.tests.filter((t) => rule.labs!.includes(t.id));
  },
  { immediate: true },
);
watch(
  yaml,
  async (rule) => {
    similar.value = null;
    if (!rule) return;
    const corpus = await loadCorpus().catch(() => null);
    if (corpus && rule === yaml.value) similar.value = corpus.compare(rule).similar;
  },
  { immediate: true },
);

function open(rule: SigmaRule) {
  sigmaRulesStore.setCurrentRule(rule);
  router.replace({ query: { ...router.currentRoute.value.query, ruleId: rule.id || rule.path } });
}

async function copyRule() {
  try {
    await navigator.clipboard.writeText(currentRuleContent.value);
    toast("Rule copied", { description: currentRule.value?.title });
  } catch (err) {
    console.error("Failed to copy rule to clipboard:", err);
    toast.error("The rule was not copied", { description: "The browser refused access to the clipboard." });
  }
}

// Import the rule into the editor
async function importRule() {
  if (!currentRule.value || !currentRuleContent.value) {
    toast.error("Import failed", {
      description: "No rule selected or rule content is empty",
    });
    return;
  }

  isImporting.value = true;

  try {
    // Import functionality using the router and workspace store
    const { useWorkspaceStore } = await import("@/stores/WorkspaceStore");

    const workspaceStore = useWorkspaceStore();

    // Get the current workspace's file store
    const fileStore = workspaceStore.currentWorkspace?.fileStore();

    if (!fileStore) {
      console.error("File store not available");
      toast.error("Import failed", {
        description: "File store not available",
      });
      return;
    }

    // Check if we have a rule title or ID
    if (!currentRule.value.title && !currentRule.value.id) {
      console.warn("Rule missing title and ID");
    }

    // Prepare file name - use rule title or ID, sanitize it for file system
    let fileName = currentRule.value.title || currentRule.value.id || "imported_rule";
    fileName = fileName
      .trim()
      .toLowerCase()
      .replace(/[^\w\s-]/g, "") // Remove special chars
      .replace(/\s+/g, "_"); // Replace spaces with underscores

    // Make sure we have content to import
    if (!currentRuleContent.value.trim()) {
      throw new Error("Rule content is empty");
    }

    // Check for duplicate rule based on ID if available
    let duplicateFile = null;
    const ruleId = currentRule.value?.id;
    if (ruleId) {
      // Look for rules with the same ID in YAML content
      duplicateFile = fileStore.files.find((file) => file.type === "sigma" && file.content.includes(`id: ${ruleId}`));
    }

    // If we found a duplicate, ask before replacing or open the existing one
    if (duplicateFile) {
      // Open the existing file instead of importing a duplicate
      fileStore.openFile(duplicateFile.id);
      const lists = fillPlaceholders(workspaceStore.currentWorkspace, duplicateFile.content);

      // Show a notification that we found an existing rule
      toast.info("Rule already exists", {
        description: `"${currentRule.value.title || "Sigma rule"}" is already in your workspace`,
        action: {
          label: "Viewing",
          onClick: () => {},
        },
        ...lists,
      });

      // Navigate to the studio view
      router.push({ name: "studio" });
      return;
    }

    // Add the rule to the file store (if no duplicate was found)
    const fileId = fileStore.addFile({
      name: fileName,
      content: currentRuleContent.value,
      type: "sigma",
    });

    // Navigate to the studio view if we're not already there
    router.push({ name: "studio" });

    // Set this rule as the active file in the file store
    fileStore.openFile(fileId);
    const lists = fillPlaceholders(workspaceStore.currentWorkspace, currentRuleContent.value);

    // Show success toast with rule details
    toast.success("Rule imported to Studio", {
      description: `"${currentRule.value.title || "Sigma rule"}" is now available in your workspace`,
      action: {
        label: "Dismiss",
        onClick: () => {},
      },
      ...lists,
    });

    console.log("Rule imported successfully:", fileName);
  } catch (err) {
    console.error("Failed to import rule:", err);
    toast.error("Import failed", {
      description: err instanceof Error ? err.message : "An unknown error occurred",
    });
  } finally {
    isImporting.value = false;
  }
}
</script>

<template>
  <Pane id="rule" :title="currentRule ? 'Rule' : 'No rule open'" :icon="PhFileText" data-test-id="rule-viewer">
    <template v-if="currentRule" #bar>
      <LevelMark :level="currentRule.level" />
      <span class="truncate max-md:hidden">{{ currentRule.title }}</span>
    </template>
    <template v-if="currentRule" #actions>
      <button type="button" class="pane-button" :disabled="!currentRuleContent" aria-label="Copy the rule" title="Copy the rule" @click="copyRule">
        <PhCopy />
      </button>
      <a class="pane-button" :href="githubUrl(currentRule)" target="_blank" rel="noopener" title="Open on GitHub" aria-label="Open on GitHub"
        ><PhGithubLogo
      /></a>
      <Button class="ml-1 h-5.5 gap-1.5 rounded-sm px-2 text-xs" size="sm" :disabled="isImporting || !currentRuleContent" @click="importRule"
        ><PhPalette class="size-3.5" />Import to Studio</Button
      >
    </template>

    <p v-if="!currentRule" class="m-auto max-w-72 px-6 text-center text-xs text-muted-foreground">Pick a rule from the list.</p>
    <!-- Beside each other where there is room, one above the other in a phone's drawer -->
    <div v-else class="@container flex min-h-0 flex-1">
      <div class="flex min-h-0 w-full flex-col overflow-y-auto @3xl:flex-row @3xl:overflow-hidden">
        <div class="order-2 min-h-80 min-w-0 flex-1 bg-(--code-tab) transition-opacity @3xl:order-1 @3xl:min-h-0" :class="loading && 'opacity-50'">
          <div v-if="sigmaRulesStore.ruleError" class="p-4 text-sm">
            <p class="text-destructive">The rule did not load: {{ sigmaRulesStore.ruleError }}</p>
            <Button class="mt-3" size="sm" @click="sigmaRulesStore.setCurrentRule(currentRule)">Try again</Button>
          </div>
          <PrismEditor
            v-else
            :model-value="currentRuleContent"
            :insert-spaces="true"
            :line-numbers="true"
            :read-only="true"
            :word-wrap="true"
            class="h-full w-full overflow-auto text-xs"
            language="yaml"
          />
        </div>
        <aside class="order-1 shrink-0 border-b @3xl:order-2 @3xl:w-80 @3xl:overflow-y-auto @3xl:border-b-0 @3xl:border-l" data-test-id="rule-facts">
          <Rollout id="browse-about" title="About" :icon="PhShieldCheck">
            <h1 class="text-sm leading-snug font-semibold">{{ currentRule.title }}</h1>
            <p class="mt-1.5 leading-relaxed whitespace-pre-line text-muted-foreground">{{ currentRule.description.trim() }}</p>
            <dl class="mt-2.5 grid grid-cols-[5rem_minmax(0,1fr)] gap-x-2 gap-y-1">
              <template
                v-for="[name, value] in [
                  ['Published by', publisher(currentRule)],
                  ['Purpose', purpose(currentRule) !== 'Detection' && purpose(currentRule)],
                  ['Severity', sentenceCase(currentRule.level)],
                  ['Status', sentenceCase(currentRule.status)],
                  ['Log source', `${productName(currentRule.logsource?.product)}, ${sourceName(currentRule)}`],
                  ['Changed', currentRule.modified && date(currentRule.modified)],
                  ['Created', currentRule.date !== currentRule.modified && currentRule.date && date(currentRule.date)],
                  ['Author', currentRule.source === 'labs' ? 'AI assistant, not reviewed' : currentRule.author],
                  ['Tested', currentRule.source === 'labs' && (currentRule.fired ? 'Fired on a Labs recording' : 'Not yet')],
                ].filter((r) => r[1])"
                :key="String(name)"
              >
                <dt class="text-muted-foreground">{{ name }}</dt>
                <dd class="min-w-0 break-words">{{ value }}</dd>
              </template>
              <template v-if="logs.length">
                <dt class="text-muted-foreground">Event</dt>
                <dd class="space-x-2">
                  <template v-for="l in logs" :key="l.url">
                    <a
                      v-if="l.url.startsWith('https:')"
                      :href="l.url"
                      target="_blank"
                      rel="noopener"
                      class="underline decoration-border underline-offset-2 hover:decoration-current"
                      >{{ l.label }}</a
                    >
                    <router-link v-else :to="l.url" class="underline decoration-border underline-offset-2 hover:decoration-current">{{ l.label }}</router-link>
                  </template>
                </dd>
              </template>
              <template v-if="definition">
                <dt class="text-muted-foreground">Requires</dt>
                <dd class="min-w-0 break-words whitespace-pre-line">{{ definition }}</dd>
              </template>
              <dt class="text-muted-foreground">License</dt>
              <dd>
                <a
                  :href="license(currentRule, base).url"
                  target="_blank"
                  rel="noopener"
                  class="underline decoration-border underline-offset-2 hover:decoration-current"
                  data-test-id="rule-license"
                  >{{ license(currentRule, base).name }}</a
                >
              </dd>
              <template v-if="tacticsOf(currentRule).length">
                <dt class="text-muted-foreground">Tactics</dt>
                <dd>{{ tacticsOf(currentRule).map(sentenceCase).join(", ") }}</dd>
              </template>
              <template v-if="techniques.length">
                <dt class="text-muted-foreground">Techniques</dt>
                <dd class="flex flex-wrap gap-x-2">
                  <a
                    v-for="t in techniques"
                    :key="t"
                    :href="attackUrl(t)"
                    target="_blank"
                    rel="noopener"
                    class="underline decoration-border underline-offset-2 hover:decoration-current"
                    >{{ t }}</a
                  >
                </dd>
              </template>
            </dl>
            <!-- Labs says so itself: its rules are drafts until somebody read them -->
            <p v-if="placeholders.length" class="mt-2.5 border-l-2 pl-2 leading-relaxed text-muted-foreground">
              Needs your own values for {{ placeholders.join(", ") }}.
            </p>
            <template v-if="falsePositives.length">
              <p class="mt-2.5 font-medium">Known false positives</p>
              <ul class="mt-0.5 list-disc pl-4 text-muted-foreground">
                <li v-for="f in falsePositives" :key="f">{{ f }}</li>
              </ul>
            </template>
          </Rollout>

          <Rollout v-if="recorded.length" id="browse-recordings" title="Attack recordings" :icon="PhMonitorPlay" :summary="String(recorded.length)">
            <ul class="-mx-1.5">
              <li v-for="t in recorded.slice(0, 10)" :key="t.id">
                <router-link :to="replayLink(t.id)" class="block rounded-sm px-1.5 py-1 hover:bg-muted/60"
                  ><span class="line-clamp-2">{{ t.name }}</span
                  ><span class="text-muted-foreground">{{ t.id }}</span></router-link
                >
              </li>
            </ul>
            <p v-if="recorded.length > 10" class="mt-1 text-muted-foreground">And {{ recorded.length - 10 }} more.</p>
          </Rollout>

          <Rollout id="browse-similar" title="Rules like it" :icon="PhGitDiff" :summary="similar ? String(similar.length || 'None') : ''">
            <p v-if="similar && !similar.length" class="text-muted-foreground">None in SigmaHQ.</p>
            <ul class="-mx-1.5">
              <li v-for="s in similar" :key="s.rule.path">
                <button
                  type="button"
                  class="flex w-full items-start gap-2 rounded-sm px-1.5 py-1 text-left hover:bg-muted/60"
                  :title="`Both look for:\n${s.shared.join('\n')}`"
                  @click="open(s.rule)"
                >
                  <LevelMark :level="s.rule.level" class="mt-0.5" /><span class="min-w-0 flex-1 leading-snug">{{ s.rule.title }}</span>
                  <span class="shrink-0 tabular-nums text-muted-foreground">{{ Math.round(s.score * 100) }}%</span>
                </button>
              </li>
            </ul>
          </Rollout>

          <Rollout v-if="pages.length" id="browse-handbook" title="Handbook" :icon="PhBookOpen" :summary="String(pages.length)">
            <ul class="space-y-1">
              <li v-for="p in pages" :key="p.path">
                <router-link :to="p.url" class="hover:underline">{{ p.frontmatter.title }}</router-link>
              </li>
            </ul>
          </Rollout>

          <Rollout v-if="references.length" id="browse-references" title="References" :icon="PhLink" :summary="String(references.length)">
            <ul class="space-y-1">
              <li v-for="r in references" :key="r" class="min-w-0">
                <a
                  v-if="isLink(r)"
                  :href="r"
                  :title="r"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="block truncate text-primary underline-offset-2 hover:underline"
                  >{{ shortUrl(r) }}</a
                >
                <span v-else class="break-words">{{ r }}</span>
              </li>
            </ul>
          </Rollout>
        </aside>
      </div>
    </div>
  </Pane>
</template>
