<script lang="ts" setup>
/**
 * The Studio's sidebar shell (Studio, Browser, Settings). Loaded on demand by
 * App.vue, so docs pages do not download the workspace stores, js-yaml and
 * the sidebar components.
 */
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarRail,
} from "@/components/ui/sidebar";
import { PhGearSix, PhNewspaper } from "@phosphor-icons/vue";
import IconTile from "@/components/docs/IconTile.vue";
import { SITE_LINKS } from "@/lib/siteLinks";
import ReportBugButton from "@/components/ReportBugButton.vue";
import ExamplePicker from "@/components/ExamplePicker.vue";
import PaletteButton from "@/components/PaletteButton.vue";

import { useWorkspaceStore } from "@/stores/WorkspaceStore";
import WorkspaceSelection from "@/components/WorkspaceSelection.vue";
import ChangelogDialog from "@/components/ChangelogDialog.vue";
import { computed, defineAsyncComponent, ref, watch } from "vue";
import { useRoute } from "vue-router";
import { useShellCommands } from "@/composables/useShellCommands";
import { palette } from "@/lib/commands";
import { Toaster } from "@/components/ui/sonner";

// Loads with the first ⌘K, and stays for the next ones
const CommandPalette = defineAsyncComponent(() => import("@/components/CommandPalette.vue"));
const paletteSeen = ref(false);
watch(palette, (open) => open && (paletteSeen.value = true));

const workStore = useWorkspaceStore();
// The Studio and the rule browser are screens, not pages: their panes scroll and the page does not
const route = useRoute();
const fixed = computed(() => route.path === "/" || route.path.startsWith("/browser"));
const changelogDialogRef = ref<InstanceType<typeof ChangelogDialog>>();

function openChangelog() {
  changelogDialogRef.value?.openDialog();
}

useShellCommands(openChangelog);
</script>

<template>
  <SidebarProvider v-model:open="workStore.sidebarOpen" class="flex min-h-screen" :class="fixed && 'app-screen'">
    <Sidebar collapsible="icon" variant="inset" class="-mr-1">
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem :class="{ 'mx-2': workStore.sidebarOpen }" class="flex items-center gap-2 pb-2">
            <a
              v-if="workStore.sidebarOpen"
              href="https://north.sh/"
              target="_blank"
              class="w-full font-semibold whitespace-nowrap flex items-center gap-3 no-underline text-inherit"
            >
              <img src="/images/logomark_light_64.webp" class="h-5 dark:hidden" alt="north.sh logo" />
              <img src="/images/logomark_dark_64.webp" class="h-5 hidden dark:block" alt="north.sh logo" />
              <span>Detection Studio</span>
            </a>
            <a v-else href="https://north.sh/" target="_blank" class="pl-1 w-full font-semibold pt-2 pb-4">
              <img src="/images/logomark_light_64.webp" class="translate-x-1 h-5 dark:hidden" alt="north.sh logo" />
              <img src="/images/logomark_dark_64.webp" class="translate-x-1 h-5 hidden dark:block" alt="north.sh logo" />
            </a>
          </SidebarMenuItem>
        </SidebarMenu>
        <SidebarMenu>
          <SidebarMenuItem>
            <WorkspaceSelection />
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupContent>
            <SidebarMenu>
              <PaletteButton />
              <!-- The same links, in the same order, as the top of the docs sidebar -->
              <SidebarMenuItem v-for="link in SITE_LINKS" :key="link.to">
                <router-link v-slot="{ href, isExactActive, navigate }" custom :to="link.to">
                  <SidebarMenuButton
                    as-child
                    :tooltip="link.label"
                    :is-active="isExactActive"
                    class="font-medium text-muted-foreground hover:text-foreground data-[active=true]:text-foreground"
                  >
                    <a :href="href" :data-test-id="link.to === '/docs' ? 'sidebar-docs' : undefined" @click="navigate">
                      <IconTile :name="link.icon" size="sm" />
                      <span>{{ link.label }}</span>
                    </a>
                  </SidebarMenuButton>
                </router-link>
              </SidebarMenuItem>

              <SidebarMenuItem>
                <router-link v-slot="{ isActive, navigate }" custom to="/settings">
                  <SidebarMenuButton
                    :is-active="isActive"
                    tooltip="Settings"
                    class="font-medium text-muted-foreground hover:text-foreground data-[active=true]:text-foreground"
                    @click="navigate"
                  >
                    <span class="inline-flex size-5 shrink-0 items-center justify-center"><PhGearSix weight="duotone" class="size-3.5" /></span>
                    <span>Settings</span>
                  </SidebarMenuButton>
                </router-link>
              </SidebarMenuItem>
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>
      <SidebarFooter>
        <SidebarMenu>
          <SidebarMenuItem>
            <ReportBugButton />
          </SidebarMenuItem>
          <SidebarMenuItem>
            <SidebarMenuButton class="relative" tooltip="Changelog" @click="openChangelog">
              <PhNewspaper weight="duotone" />
              <span>Changelog</span>
              <div class="relative flex size-3">
                <div class="absolute inline-flex h-full w-full animate-ping rounded-full bg-sky-400 opacity-75"></div>
                <div class="relative inline-flex size-3 rounded-full bg-sky-500"></div>
              </div>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
    <SidebarInset class="dark:bg-muted/30 flex-1 flex flex-col overflow-clip">
      <!-- Clip, not hide: a hidden overflow can still be scrolled sideways (iOS does, following the caret). -->
      <router-view class="flex-1 w-full overflow-clip"></router-view>
      <Toaster :position="'top-right'" />
    </SidebarInset>
  </SidebarProvider>

  <!-- Changelog Dialog with auto-show for new releases -->
  <ChangelogDialog ref="changelogDialogRef" :auto-show="true" />
  <ExamplePicker />
  <CommandPalette v-if="paletteSeen" />
</template>
