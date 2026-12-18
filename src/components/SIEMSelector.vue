<script lang="ts" setup>
import {computed, ref} from "vue";
import {useWorkspaceStore} from "@/stores/WorkspaceStore";
import {ChevronDown, Check} from 'lucide-vue-next';
import {Popover, PopoverContent, PopoverTrigger} from '@/components/ui/popover';
import {Button} from "@/components/ui/button";
import {
  Combobox,
  ComboboxGroup,
  ComboboxInput,
  ComboboxItem
} from '@/components/ui/combobox';
import {supportedSiems} from "@/types/SIEMs";
import {Badge} from "@/components/ui/badge";
import {Card} from "@/components/ui/card";
import splunk_svg from '@/images/splunk.svg?component';
import loki_svg from '@/images/grafana.svg?component';
import elasticsearch_svg from '@/images/elasticsearch.svg?component';

const props = withDefaults(defineProps<{ fluid?: boolean }>(), { fluid: false });

const workspace = useWorkspaceStore();
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

const open = ref(false);
const query = ref('');

const VENDORS = ['Splunk', 'Elasticsearch', 'Grafana'] as const;

function matches(siem: (typeof supportedSiems)[number]) {
  const q = query.value.trim().toLowerCase();
  if (!q) return true;
  return [siem.name, siem.company, siem.id].some(v => v?.toLowerCase().includes(q));
}

const vendorGroups = computed(() =>
  VENDORS.map(vendor => ({
    vendor,
    siems: supportedSiems.filter(siem => siem.company === vendor && matches(siem)),
  })).filter(group => group.siems.length > 0),
);

const otherSiems = computed(() =>
  supportedSiems
    .filter(siem => !VENDORS.some(v => v === siem.company) && matches(siem))
    .sort((a, b) => a.name.localeCompare(b.name)),
);

// On touch screens, focusing the search box on open would pop the keyboard up
// over the list; let people tap it when they want to search.
function onOpenAutoFocus(event: Event) {
  if (window.matchMedia('(pointer: coarse)').matches) event.preventDefault();
}

const noResults = computed(() => vendorGroups.value.length === 0 && otherSiems.value.length === 0);

const updateSelectedSiem = (value: unknown) => {
  if (sigma.value && typeof value === "string") {
    sigma.value.selected_siem = value;
  }
  open.value = false;
  query.value = '';
};

const selectedSiem = computed(() => {
  return supportedSiems.find(siem => siem.id === sigma.value?.selected_siem);
});
</script>

<template>
  <Popover v-model:open="open">
    <PopoverTrigger as-child>
      <Button
        variant="outline"
        role="combobox"
        :aria-expanded="open"
        :class="props.fluid ? 'w-full! h-8 border-primary justify-between bg-background px-3 font-normal hover:bg-background' : 'w-50! h-8 border-primary justify-between bg-background px-3 font-normal hover:bg-background'"
      >
        <template v-if="selectedSiem">
          <span class="flex min-w-0 items-center gap-2">
            <component
              v-if="selectedSiem.icon"
              :is="selectedSiem.icon as any"
              class="h-4 w-4"
              :class="selectedSiem.colorClass"
            />
            <span class="truncate flex items-center">
              {{ selectedSiem.name }} <Badge variant="outline" class="ml-2 text-[5pt] bg-cyan-500/10 text-cyan-500 border-cyan-600/40 px-1 py-0" v-if="selectedSiem.correlation">Correlation</Badge>
            </span>
          </span>
        </template>
        <template v-else>
          <span class="text-muted-foreground">Select a SIEM</span>
        </template>
        <ChevronDown
          :size="16"
          :stroke-width="2"
          class="shrink-0 text-muted-foreground/80"
          aria-hidden="true"
        />
      </Button>
    </PopoverTrigger>
    <!--
      Cap the panel at the space Reka measures between the trigger and the
      viewport edge, so on phones it never runs off screen and its list scrolls
      on its own (overscroll-contain keeps the swipe from moving the page).
    -->
    <PopoverContent
      class="flex flex-col p-1 rounded-xl w-[min(calc(100vw-1rem),var(--reka-popover-content-available-width))] md:w-auto max-h-[var(--reka-popover-content-available-height)]"
      align="start"
      :collision-padding="8"
      @open-auto-focus="onOpenAutoFocus"
    >
      <Combobox
        class="flex min-h-0 flex-1 flex-col"
        :model-value="sigma?.selected_siem"
        ignore-filter
        @update:model-value="updateSelectedSiem"
      >
        <!-- Header -->
        <div class="flex shrink-0 flex-wrap items-center gap-2 m-0 pt-2 pb-2 md:pb-0 px-3">
          <span class="text-sm font-medium">
            SIEMs <span class="opacity-30 px-1">/</span> Log Engines
          </span>
          <div class="w-full sm:ml-auto sm:w-56">
            <ComboboxInput
              v-model="query"
              :display-value="() => query"
              placeholder="Search…"
              aria-label="Search SIEMs"
              class="h-8 text-base md:text-sm"
            />
          </div>
        </div>

        <div data-siem-list class="min-h-0 flex-1 overflow-y-auto overscroll-contain touch-pan-y md:max-h-[32rem]">
        <div v-if="noResults" class="px-3 py-6 text-center text-sm text-muted-foreground">
          No SIEM matches “{{ query }}”
        </div>

        <!-- Main vendor cards in 3 columns -->
        <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2 p-2 pb-0">
          <template v-for="{ vendor, siems } in vendorGroups" :key="vendor">
            <Card class="p-1 px-3 mb-1 gap-0 flex flex-col w-full md:w-[220px]">
              <div class="flex gap-3 items-center p-1">
                <component
                  :is="vendor === 'Splunk' ? splunk_svg : vendor === 'Elasticsearch' ? elasticsearch_svg : loki_svg"
                  class="h-4 w-4 opacity-30"
                />
                <span>{{ vendor }}</span>
              </div>

              <ComboboxGroup>
                <template v-for="siem in siems" :key="siem.id">
                  <ComboboxItem
                    :value="siem.id"
                    class="justify-start transition-colors duration-75 hover:bg-secondary"
                    :class="[siem.id === sigma?.selected_siem ? 'bg-primary/10' : '']"
                  >
                    <span class="flex items-center gap-2 flex-1">
                      <component
                        :is="siem.icon as any"
                        :class="[siem.colorClass]"
                        class="h-4 w-4"
                      />
                      <span class="flex items-center">{{ siem.name }} <Badge variant="outline" class="ml-1 text-[5pt] bg-cyan-500/10 text-cyan-500 border-cyan-600/40 px-1 py-0" v-if="siem.correlation">Correlation</Badge></span>
                    </span>
                    <Check
                      v-if="siem.id === sigma?.selected_siem"
                      :size="16"
                      class="text-primary"
                    />
                  </ComboboxItem>
                </template>
              </ComboboxGroup>
            </Card>
          </template>
        </div>

        <!-- Other SIEMs without company -->
        <ComboboxGroup class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-1 p-2 pt-0">
          <template v-for="siem in otherSiems" :key="siem.id">
            <ComboboxItem
              :value="siem.id"
              class="justify-start transition-colors duration-75 hover:bg-secondary"
              :class="[siem.id === sigma?.selected_siem ? 'bg-primary/10' : '']"
            >
                <component
                    v-if="siem.icon"
                    :is="siem.icon as any"
                    :class="[siem.colorClass]"
                    class="h-4 w-4"
                />
              <span class="flex-1 flex items-center">{{ siem.name }} <Badge variant="outline" class="ml-1 text-[5pt] bg-cyan-500/10 text-cyan-500 border-cyan-600/40 px-1 py-0" v-if="siem.correlation">Correlation</Badge></span>
              <Check
                v-if="siem.id === sigma?.selected_siem"
                :size="16"
                class="text-primary"
              />
            </ComboboxItem>
          </template>
        </ComboboxGroup>
        </div>
      </Combobox>
    </PopoverContent>
  </Popover>
</template>
