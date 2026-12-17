<template>
  <div class="flex flex-col h-screen w-full max-w-full overflow-hidden">
    <!-- Header - Fixed height, no overflow -->
    <header class="flex h-14 shrink-0 items-center gap-1 md:gap-2">
      <div class="w-full flex items-center gap-1 md:gap-4 px-4">
        <SidebarTrigger />
        <Separator class="h-4!" orientation="vertical" />
        <span class="text-sm font-semibold">Sigma Rules Browser</span>
        <div class="grow"></div>
        <div class="flex items-center gap-1 md:gap-2">
          <Button
            href="https://github.com/northsh/detection.studio/"
            size="sm"
            target="_blank"
            variant="ghost"
          >
            <Github class="h-4 w-4 text-primary" />
            GitHub
          </Button>

          <ShareSigmaRuleButton />
        </div>
      </div>
    </header>

    <div class="px-1 pb-6 mt-1">
      <div class="mx-auto">
        <div class="grid grid-cols-1 md:grid-cols-3 gap-6 h-[calc(100dvh-100px)]">
          <client-only>
            <SigmaRuleList
              :initialRuleId="ruleId"
              class="h-full border rounded-lg overflow-hidden shadow-xs"
              @rule-selected="onRuleSelected"
            />
            <!-- Desktop: list and details side by side -->
            <div v-if="!isMobile" class="md:col-span-2 h-full border rounded-lg overflow-hidden shadow-xs">
              <SigmaRuleViewer class="h-full" />
            </div>
          </client-only>
        </div>
      </div>
    </div>

    <!-- Mobile: the list gets the whole screen; details slide up over it -->
    <client-only>
      <Drawer v-if="isMobile" v-model:open="detailsOpen">
        <DrawerContent class="h-[92dvh] data-[swipe-direction=down]:max-h-[92dvh]">
          <div class="flex shrink-0 items-center justify-between gap-2 px-4 pt-2">
            <DrawerTitle class="truncate text-sm font-medium text-muted-foreground">
              {{ currentRule?.title ?? 'Rule details' }}
            </DrawerTitle>
            <DrawerClose as-child>
              <Button size="icon-sm" variant="ghost" aria-label="Close rule details">
                <X class="h-4 w-4" />
              </Button>
            </DrawerClose>
          </div>
          <DrawerDescription class="sr-only">
            Details of the selected Sigma rule. Swipe down to return to the list.
          </DrawerDescription>
          <SigmaRuleViewer class="min-h-0 flex-1" />
        </DrawerContent>
      </Drawer>
    </client-only>
  </div>
</template>

<script lang="ts" setup>
import SigmaRuleList from '@/components/SigmaRuleList.vue';
import SigmaRuleViewer from '@/components/SigmaRuleViewer.vue';
import {Separator} from "@/components/ui/separator";
import {SidebarTrigger} from "@/components/ui/sidebar";
import {Button} from "@/components/ui/button";
import {Github, X} from "lucide-vue-next";
import {Drawer, DrawerClose, DrawerContent, DrawerDescription, DrawerTitle} from "@/components/ui/drawer";
import {useMediaQuery} from "@vueuse/core";
import {computed, ref} from "vue";
import {useSigmaRulesStore} from "@/stores/SigmaBrowserStore";
import {useHead} from "@unhead/vue";
import ShareSigmaRuleButton from "@/components/ShareSigmaRuleButton.vue";

/**
 * Head
 */
useHead({
    title: 'Sigma Browser – detection.studio',
    meta: [
        {
            name: 'description',
            content: 'Browse and Import Sigma rules from different available repos.',
        },
    ],
})

// Accept route props
defineProps<{
    ruleId?: string | null
}>();

/**
 * Below md the side-by-side split leaves each pane half a phone screen, so the
 * rule list takes the whole page and a picked rule slides up in a drawer.
 */
const isMobile = useMediaQuery('(max-width: 767px)');
const detailsOpen = ref(false);
const sigmaRulesStore = useSigmaRulesStore();
const currentRule = computed(() => sigmaRulesStore.currentRule);

function onRuleSelected() {
    if (isMobile.value) detailsOpen.value = true;
}
</script>
