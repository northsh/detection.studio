<script lang="ts" setup>
import {Button} from "@/components/ui/button";
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuGroup,
    DropdownMenuItem,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuSub,
    DropdownMenuSubContent,
    DropdownMenuSubTrigger,
    DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {Files, Filter, Folder, Plus, TextCursor, Trash, Workflow,} from "lucide-vue-next";
import sigmaTemplate from "@/templates/SigmaRuleTemplate";
import sigmaNetworkTemplate from "@/templates/SigmaNetworkTemplate";
import sigmaRegistryTemplate from "@/templates/SigmaRegistryTemplate";
import sigmaFileEventTemplate from "@/templates/SigmaFileEventTemplate";
import eventCountCorrelationTemplate from "@/templates/CorrelationRules/EventCountTemplate";
import valueCountCorrelationTemplate from "@/templates/CorrelationRules/ValueCountTemplate";
import temporalCorrelationTemplate from "@/templates/CorrelationRules/TemporalTemplate";
import sigmaFilterTemplate from "@/templates/SigmaFilterTemplate";
import sigmaPipelineTemplate from "@/templates/SigmaPipelineTemplate";
import {examplesFor} from "@/templates/pipelines/catalog";
import {pipelineExampleIcon} from "@/templates/pipelines/icons";
import {supportedSiems} from "@/types/SIEMs";
import {computed} from "vue";
import {ScrollArea} from "@/components/ui/scroll-area";
import {Tooltip, TooltipContent, TooltipProvider, TooltipTrigger,} from "@/components/ui/tooltip";
import FileListItem from "./FileListItem.vue";
import type {FileType} from "@/types/types.ts";
import {useWorkspaceStore} from "@/stores/WorkspaceStore";
import {useSettingsStore} from "@/stores/SettingsStore";
import SigmaLogo from '@/images/sigma.svg?component'
import {DropdownMenuPortal} from "reka-ui";

/**
 * Editing Focus
 */

const workspace = useWorkspaceStore();
const settings = useSettingsStore();
const fs = computed(() => workspace.currentWorkspace?.fileStore());
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());

const templates: Record<string, () => string> = {
    sigma: () => sigmaTemplate(settings.defaultAuthor),
    process_creation: () => sigmaTemplate(settings.defaultAuthor),
    network_connection: () => sigmaNetworkTemplate(settings.defaultAuthor),
    registry_event: () => sigmaRegistryTemplate(settings.defaultAuthor),
    file_event: () => sigmaFileEventTemplate(settings.defaultAuthor),
    correlation: eventCountCorrelationTemplate,
    filter: () => sigmaFilterTemplate(fs.value.getFile(
        sigma.value.active_sigma_rule_file_id
    )),
    pipeline: () => sigmaPipelineTemplate(fs.value.getFile(
        sigma.value.active_sigma_rule_file_id
    )),
    eventCount: eventCountCorrelationTemplate,
    valueCount: valueCountCorrelationTemplate,
    temporal: temporalCorrelationTemplate,
};

const newFile = (rule_type: FileType, template: string = '') => {
    // Use the user's default template preference when creating a sigma rule with no explicit template
    const resolvedTemplate = (rule_type === 'sigma' && !template)
        ? (settings.defaultTemplate !== 'default' ? settings.defaultTemplate : 'sigma')
        : template;

    fs.value.addFile({
        name: `new_${rule_type}_rule`,
        content: (templates[resolvedTemplate] ?? templates[rule_type] ?? templates['sigma'])() as string,
        type: rule_type,
    });
};

/**
 * Pipeline examples for the selected SIEM, plus the generic ones.
 */
const selectedSiem = computed(() => sigma.value?.selected_siem as string | undefined);
const selectedSiemInfo = computed(() => supportedSiems.find((s) => s.id === selectedSiem.value));
const selectedSiemName = computed(() => selectedSiemInfo.value?.name ?? selectedSiem.value);
const pipelineExamples = computed(() => examplesFor(selectedSiem.value));

const newPipeline = (exampleId: string) => {
    const siem = selectedSiem.value || "splunk";
    const example = [...pipelineExamples.value.specific, ...pipelineExamples.value.generic].find(
        (e) => e.id === exampleId,
    );
    // "splunk-stats" → "splunk_stats_pipeline", "sql-table" on ClickHouse →
    // "clickhouse_table_pipeline", "rename-fields" → "rename_fields_pipeline".
    const base = example?.siems ? `${siem}-${exampleId.replace(/^[^-]+-/, "")}` : exampleId;
    fs.value.addFile({
        name: `${base.replace(/-/g, "_")}_pipeline`,
        content: sigmaPipelineTemplate(
            fs.value.getFile(sigma.value.active_sigma_rule_file_id),
            siem,
            exampleId,
        ),
        type: "pipeline",
    });
};

const groupedFiles = computed(function () {
    const config = fs.value.files.filter((f) => f.type === "pipeline");
    const filters = fs.value.files.filter((f) => f.type === "filter");
    const rules = fs.value.files.filter((f) => ["sigma", "correlation"].includes(f.type));

    return {
        config,
        filters,
        rules,
    };
});
</script>

<template>
  <div class="flex flex-col h-full">
    <div class="space-y-2">
      <div class="flex bg-background pt-1 pl-2.5 pb-0 mb-0.5">
        <TooltipProvider>
          <DropdownMenu>
            <DropdownMenuTrigger>
              <Tooltip>
                <TooltipTrigger>
                  <Button class="h-6 w-6" data-test-id="new-sigma-rule" size="icon">
                    <Plus class="h-4 w-4" />
                  </Button>
                </TooltipTrigger>
                <TooltipContent align="start" side="bottom">
                  <p>Add to library</p>
                </TooltipContent>
              </Tooltip>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" side="bottom">
              <DropdownMenuGroup>
                <DropdownMenuLabel>Rule Type</DropdownMenuLabel>
              </DropdownMenuGroup>
              <DropdownMenuSub>
                <DropdownMenuSubTrigger class="flex gap-2 items-center">
                  <SigmaLogo class="h-4 w-4" />
                  <span>Sigma Rule</span>
                </DropdownMenuSubTrigger>
                <DropdownMenuPortal>
                  <DropdownMenuSubContent>
                    <DropdownMenuItem
                      class="flex flex-col items-start gap-1"
                      @click="newFile('sigma', 'process_creation')"
                    >
                      Process Creation
                      <p class="text-muted-foreground">Detect process execution events</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      class="flex flex-col items-start gap-1"
                      @click="newFile('sigma', 'network_connection')"
                    >
                      Network Connection
                      <p class="text-muted-foreground">Detect outbound network activity</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      class="flex flex-col items-start gap-1"
                      @click="newFile('sigma', 'registry_event')"
                    >
                      Registry Event
                      <p class="text-muted-foreground">Detect registry key modifications</p>
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      class="flex flex-col items-start gap-1"
                      @click="newFile('sigma', 'file_event')"
                    >
                      File Event
                      <p class="text-muted-foreground">Detect file creation or changes</p>
                    </DropdownMenuItem>
                  </DropdownMenuSubContent>
                </DropdownMenuPortal>
              </DropdownMenuSub>
              <DropdownMenuSub>
                <DropdownMenuSubTrigger class="flex gap-2 items-center">
                  <SigmaLogo class="h-4 w-4" />
                  <span>Sigma Correlation Rule</span>
                </DropdownMenuSubTrigger>
                <DropdownMenuPortal>
                  <DropdownMenuSubContent>
                    <DropdownMenuItem
                      class="flex flex-col items-start gap-1"
                      @click="newFile('correlation', 'eventCount')"
                    >
                      Event Count
                      <p class="text-muted-foreground">
                        Count the number of events in a time window
                      </p>
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      class="flex flex-col items-start gap-1"
                      @click="newFile('correlation', 'valueCount')"
                    >
                      Value Count
                      <p class="text-muted-foreground">
                        Count the number of individual values in a time window
                      </p>
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      class="flex flex-col items-start gap-1"
                      @click="newFile('correlation', 'temporal')"
                    >
                      Temporal
                      <p class="text-muted-foreground">
                        Multiple different events close together in time
                      </p>
                    </DropdownMenuItem>
                    <DropdownMenuItem disabled>Ordered Temporal</DropdownMenuItem>
                  </DropdownMenuSubContent>
                </DropdownMenuPortal>
              </DropdownMenuSub>
              <DropdownMenuSeparator />
              <DropdownMenuItem class="flex gap-2 items-center" @click="newFile('filter')">
                <Filter class="h-4 w-4" />
                <span>Sigma Filter</span>
              </DropdownMenuItem>
              <DropdownMenuSub>
                <DropdownMenuSubTrigger class="flex gap-2 items-center" data-test-id="new-pipeline">
                  <Workflow class="h-4 w-4" />
                  <span>Sigma Pipeline</span>
                </DropdownMenuSubTrigger>
                <DropdownMenuPortal>
                  <DropdownMenuSubContent
                    class="w-72 max-w-[calc(100vw-1rem)] max-h-[min(32rem,var(--reka-dropdown-menu-content-available-height))] overflow-y-auto"
                    data-test-id="pipeline-examples"
                  >
                    <template v-if="pipelineExamples.specific.length">
                      <DropdownMenuLabel class="flex items-center gap-1.5 text-xs text-muted-foreground">
                        <component :is="selectedSiemInfo.icon as any" v-if="selectedSiemInfo?.icon" aria-hidden="true" class="h-3.5 w-3.5" :class="selectedSiemInfo.colorClass" />
                        For {{ selectedSiemName }}
                      </DropdownMenuLabel>
                      <DropdownMenuItem
                        v-for="example in pipelineExamples.specific"
                        :key="example.id"
                        :data-example="example.id"
                        class="flex items-start gap-2.5"
                        @click="newPipeline(example.id)"
                      >
                        <component :is="pipelineExampleIcon(example.id)" class="mt-0.5 h-4 w-4 shrink-0" />
                        <div class="flex flex-col gap-1">
                          {{ example.title }}
                          <p class="text-muted-foreground">{{ example.description }}</p>
                        </div>
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                    </template>
                    <DropdownMenuLabel class="text-xs text-muted-foreground">Any SIEM</DropdownMenuLabel>
                    <DropdownMenuItem
                      v-for="example in pipelineExamples.generic"
                      :key="example.id"
                      :data-example="example.id"
                      class="flex items-start gap-2.5"
                      @click="newPipeline(example.id)"
                    >
                      <component :is="pipelineExampleIcon(example.id)" class="mt-0.5 h-4 w-4 shrink-0" />
                      <div class="flex flex-col gap-1">
                        {{ example.title }}
                        <p class="text-muted-foreground">{{ example.description }}</p>
                      </div>
                    </DropdownMenuItem>
                  </DropdownMenuSubContent>
                </DropdownMenuPortal>
              </DropdownMenuSub>
            </DropdownMenuContent>
          </DropdownMenu>

          <Tooltip>
            <TooltipTrigger>
              <Button
                class="h-6 w-6"
                size="icon"
                variant="ghost"
                @click="fs.startRename(fs.currentlyOpenFileId)"
              >
                <TextCursor class="text-muted-foreground h-4 w-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent align="start" side="bottom">
              <p>Rename File</p>
            </TooltipContent>
          </Tooltip>

          <Tooltip>
            <TooltipTrigger>
              <Button
                class="h-6 w-6"
                size="icon"
                variant="ghost"
                @click="fs.currentlyOpenFileId && fs.duplicateFile(fs.currentlyOpenFileId)"
              >
                <Files class="text-muted-foreground h-4 w-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent align="start" side="bottom">
              <p>Duplicate</p>
            </TooltipContent>
          </Tooltip>

          <Tooltip>
            <TooltipTrigger>
              <Button
                class="h-6 w-6"
                size="icon"
                variant="ghost"
                @click="fs.currentlyOpenFileId && fs.deleteFile(fs.currentlyOpenFileId)"
              >
                <Trash class="text-muted-foreground h-4 w-4" />
              </Button>
            </TooltipTrigger>
            <TooltipContent align="start" side="bottom">
              <p>Delete File(s)</p>
            </TooltipContent>
          </Tooltip>
        </TooltipProvider>
      </div>
      <div class="min-h-0">
        <ScrollArea class="h-full">
          <div class="space-y-1 p-2">
            <template v-for="(files, type) in groupedFiles" :key="type">
              <template v-if="files.length">
                <div>
                  <Button class="w-full justify-start h-7 px-2 hover:bg-muted/50" variant="ghost">
                    <Folder class="mr-2 text-muted-foreground h-4 w-4" />
                    <span class="truncate">{{ type }}</span>
                  </Button>
                </div>
                <FileListItem v-for="file in files" :key="file.id" :file="file" />
              </template>
            </template>
          </div>
        </ScrollArea>
      </div>
    </div>
  </div>
</template>

<style scoped>
.group:hover .hover-actions {
    opacity: 1;
}

.hover-actions {
    opacity: 0;
    transition: opacity 0.2s;
}
</style>
