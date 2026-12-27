<template>
  <!-- contain: the shell stretches this box to the window, and a long list must not stretch it further -->
  <div class="flex w-full max-w-full flex-col overflow-clip bg-(--chassis) [contain:size]">
    <header class="flex h-11 shrink-0 items-center gap-2 px-2">
      <SidebarTrigger />
      <Separator class="h-4!" orientation="vertical" />
      <span class="text-sm font-semibold">Rule browser</span>
      <router-link to="/docs/studio#rule-browser" class="text-xs text-muted-foreground hover:text-foreground max-sm:hidden"
        >Publishers and licenses</router-link
      >
      <div class="ml-auto"><ShareSigmaRuleButton /></div>
    </header>

    <div class="relative mx-1 mb-1 min-h-0 flex-1">
      <client-only>
        <SigmaRuleList v-if="isMobile" :initial-rule-id="ruleId" @rule-selected="detailsOpen = true" />
        <ResizablePanelGroup v-else auto-save-id="browser-columns" direction="horizontal" class="h-full">
          <ResizablePanel id="rules" :default-size="34" :min-size="20" :max-size="60"><SigmaRuleList :initial-rule-id="ruleId" /></ResizablePanel>
          <ResizableHandle id="rules-gap" class="pane-gap" />
          <ResizablePanel id="rule" :default-size="66" :min-size="30"><SigmaRuleViewer /></ResizablePanel>
        </ResizablePanelGroup>
      </client-only>
    </div>

    <!-- Mobile: the list gets the whole screen; details slide up over it -->
    <client-only>
      <Drawer v-if="isMobile" v-model:open="detailsOpen">
        <DrawerContent class="h-[92dvh] data-[swipe-direction=down]:max-h-[92dvh]">
          <div class="flex shrink-0 items-center justify-between gap-2 px-4 pt-2">
            <DrawerTitle class="truncate text-sm font-medium text-muted-foreground">
              {{ currentRule?.title ?? "Rule details" }}
            </DrawerTitle>
            <DrawerClose as-child>
              <Button size="icon-sm" variant="ghost" aria-label="Close rule details">
                <X class="h-4 w-4" />
              </Button>
            </DrawerClose>
          </div>
          <DrawerDescription class="sr-only"> Details of the selected Sigma rule. Swipe down to return to the list. </DrawerDescription>
          <SigmaRuleViewer class="min-h-0 flex-1" />
        </DrawerContent>
      </Drawer>
    </client-only>
  </div>
</template>

<script lang="ts" setup>
import SigmaRuleList from "@/components/SigmaRuleList.vue";
import SigmaRuleViewer from "@/components/SigmaRuleViewer.vue";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Button } from "@/components/ui/button";
import { X } from "lucide-vue-next";
import { ResizableHandle, ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Drawer, DrawerClose, DrawerContent, DrawerDescription, DrawerTitle } from "@/components/ui/drawer";
import { useMediaQuery } from "@vueuse/core";
import { computed, ref } from "vue";
import { useSigmaRulesStore } from "@/stores/SigmaBrowserStore";
import { useHead } from "@unhead/vue";
import { BROWSER_OG_IMAGE } from "@/lib/ogImage";
import { absoluteUrl } from "@/lib/sitemap";
import ShareSigmaRuleButton from "@/components/ShareSigmaRuleButton.vue";

/**
 * Head
 */
const title = "Rule browser | detection.studio";
const description = "Browse Sigma rules from SigmaHQ, ThreatDefence, Rustinel, Nebulock, 1Password, Huntress and Labs, and import them into the Studio.";
const image = absoluteUrl(`/${BROWSER_OG_IMAGE}`);
useHead({
  title,
  meta: [
    { name: "description", content: description },
    { property: "og:title", content: title },
    { property: "og:description", content: description },
    { property: "og:url", content: absoluteUrl("/browser") },
    { property: "og:image", content: image },
    { property: "og:image:width", content: "1200" },
    { property: "og:image:height", content: "630" },
    { property: "og:image:alt", content: "Rule browser" },
    { name: "twitter:card", content: "summary_large_image" },
    { name: "twitter:title", content: title },
    { name: "twitter:description", content: description },
    { name: "twitter:image", content: image },
  ],
});

// Accept route props
defineProps<{
  ruleId?: string | null;
}>();

/**
 * Below md the side-by-side split leaves each pane half a phone screen, so the
 * rule list takes the whole page and a picked rule slides up in a drawer.
 */
const isMobile = useMediaQuery("(max-width: 767px)");
const detailsOpen = ref(false);
const sigmaRulesStore = useSigmaRulesStore();
const currentRule = computed(() => sigmaRulesStore.currentRule);
</script>
