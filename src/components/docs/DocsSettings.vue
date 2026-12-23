<script setup lang="ts">
/** The cog in the docs header: the query language each box opens in, on every page. */
import { computed } from "vue";
import { Settings } from "lucide-vue-next";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { DOCS_LANGUAGES } from "@/lib/docsLanguage";
import { useSettingsStore } from "@/stores/SettingsStore";
import SiemMark from "./SiemMark.vue";

const settings = useSettingsStore();
const PAGE = "page";
const language = computed({
  get: () => settings.docsLanguage || PAGE,
  set: (id: string) => settings.setDocsLanguage(id === PAGE ? "" : id),
});
</script>

<template>
  <DropdownMenu>
    <DropdownMenuTrigger as-child>
      <button
        type="button"
        class="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-foreground data-[state=open]:bg-accent data-[state=open]:text-foreground"
        aria-label="Query language"
        title="Query language"
        data-test-id="docs-settings"
      >
        <Settings class="size-4" />
      </button>
    </DropdownMenuTrigger>
    <DropdownMenuContent align="end" class="w-72">
      <DropdownMenuLabel>
        Query language
        <span class="mt-0.5 block text-xs font-normal text-pretty text-muted-foreground">On every page, examples open in this language if they have it.</span>
      </DropdownMenuLabel>
      <DropdownMenuSeparator />
      <DropdownMenuRadioGroup v-model="language">
        <DropdownMenuRadioItem :value="PAGE">Page default</DropdownMenuRadioItem>
        <DropdownMenuRadioItem v-for="l in DOCS_LANGUAGES" :key="l.id" :value="l.id">
          <SiemMark :spec="l.spec" />
          <span>{{ l.name }}</span>
          <span class="ml-auto text-xs text-muted-foreground">{{ l.platform }}</span>
        </DropdownMenuRadioItem>
      </DropdownMenuRadioGroup>
    </DropdownMenuContent>
  </DropdownMenu>
</template>
