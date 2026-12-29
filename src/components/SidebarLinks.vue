<script lang="ts" setup>
/** The sidebar's links. On a phone the sidebar covers the page, so a tap on one closes it. */
import { PhGearSix } from "@phosphor-icons/vue";
import IconTile from "@/components/docs/IconTile.vue";
import { SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar";
import { SITE_LINKS } from "@/lib/siteLinks";

const { setOpenMobile } = useSidebar();

/** Closes for the page already on screen too, where the route does not change */
function go(navigate: (e: MouseEvent) => void, e: MouseEvent) {
  navigate(e);
  setOpenMobile(false);
}
</script>

<template>
  <!-- The same links, in the same order, as the top of the docs sidebar -->
  <SidebarMenuItem v-for="link in SITE_LINKS" :key="link.to">
    <router-link v-slot="{ href, isExactActive, navigate }" custom :to="link.to">
      <SidebarMenuButton
        as-child
        :tooltip="link.label"
        :is-active="isExactActive"
        class="font-medium text-muted-foreground group-data-[collapsible=icon]:p-1.5! hover:text-foreground data-[active=true]:text-foreground"
      >
        <a :href="href" :data-test-id="link.to === '/docs' ? 'sidebar-docs' : undefined" @click="go(navigate, $event)">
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
        class="font-medium text-muted-foreground group-data-[collapsible=icon]:p-1.5! hover:text-foreground data-[active=true]:text-foreground"
        @click="go(navigate, $event)"
      >
        <span class="inline-flex size-5 shrink-0 items-center justify-center"><PhGearSix weight="duotone" class="size-3.5" /></span>
        <span>Settings</span>
      </SidebarMenuButton>
    </router-link>
  </SidebarMenuItem>
</template>
