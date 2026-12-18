<script setup lang="ts">
/**
 * The studio sidebar's docs: pages that fit what is open (the selected
 * target's track, topics the rule touches, pipelines and filters in the
 * workspace), then the full docs and the Sigma specification. A workspace
 * opened from a docs example leads with its page, linked to the example's
 * section. "Start from a docs example" opens the example picker.
 */
import { computed } from "vue";
import { BookOpen, ExternalLink, FlaskConical } from "lucide-vue-next";
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import IconTile from "@/components/docs/IconTile.vue";
import { ORDER } from "@/docs/nav";
import { relevantDocs } from "@/lib/relevantDocs";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import { examplePickerOpen } from "@/lib/openDocsExample";
import ExamplePicker from "@/components/ExamplePicker.vue";

const workspace = useWorkspaceStore();
const sigma = computed(() => workspace.currentWorkspace?.sigmaStore());
const fs = computed(() => workspace.currentWorkspace?.fileStore());

const byPath = new Map(ORDER.map((p) => [p.path, p]));

const pages = computed(() => {
  const files = fs.value?.files ?? [];
  const rule = files.find((f) => f.id === sigma.value?.active_sigma_rule_file_id)?.content;
  const paths = relevantDocs(
    {
      siem: sigma.value?.selected_siem,
      pipelines: sigma.value?.selected_pipelines,
      rule,
      hasPipelines: files.some((f) => f.type === "pipeline" && !!f.content?.trim()),
      hasFilters: files.some((f) => f.type === "filter" && !!f.content?.trim()),
      origin: workspace.currentWorkspace?.origin,
    },
    (path) => byPath.has(path),
  );
  // The example's own page opens at the section the example sits in
  const [originPath, section] = (workspace.currentWorkspace?.origin ?? "").split("#");
  return paths.map((path) => {
    const page = byPath.get(path)!;
    return { page, to: path === originPath && section ? `${page.url}#${section}` : page.url };
  });
});
</script>

<template>
  <SidebarGroup data-test-id="sidebar-docs-group">
    <SidebarGroupLabel class="text-muted-foreground">Docs</SidebarGroupLabel>
    <SidebarGroupContent>
      <SidebarMenu>
        <SidebarMenuItem v-for="{ page, to } in pages" :key="page.path">
          <router-link v-slot="{ navigate, href }" custom :to="to">
            <SidebarMenuButton as-child :tooltip="page.frontmatter.title">
              <a :href="href" data-test-id="sidebar-doc" @click="navigate">
                <IconTile :name="page.frontmatter.icon ?? page.navGroup?.icon" :accent="page.navGroup?.accent" size="sm" />
                <span class="truncate">{{ page.frontmatter.title }}</span>
              </a>
            </SidebarMenuButton>
          </router-link>
        </SidebarMenuItem>

        <SidebarMenuItem>
          <SidebarMenuButton tooltip="Start from a docs example" data-test-id="sidebar-example-picker" @click="examplePickerOpen = true">
            <FlaskConical />
            <span>Start from a docs example</span>
          </SidebarMenuButton>
        </SidebarMenuItem>
        <SidebarMenuItem>
          <router-link v-slot="{ navigate, href }" custom to="/docs">
            <SidebarMenuButton as-child tooltip="All docs">
              <a :href="href" data-test-id="sidebar-docs" @click="navigate">
                <BookOpen />
                <span>All docs</span>
              </a>
            </SidebarMenuButton>
          </router-link>
        </SidebarMenuItem>
        <SidebarMenuItem>
          <SidebarMenuButton as-child tooltip="Sigma specification">
            <a href="https://sigmahq.io/docs/" target="_blank" rel="noopener">
              <ExternalLink />
              <span>Sigma specification</span>
            </a>
          </SidebarMenuButton>
        </SidebarMenuItem>
      </SidebarMenu>
    </SidebarGroupContent>
  </SidebarGroup>
  <ExamplePicker />
</template>
