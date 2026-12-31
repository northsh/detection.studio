<script setup lang="ts">
/** The Studio's menus. Every entry is a command, so the menus, the palette and the keys never disagree */
import { computed } from "vue";
import { MenubarContent, MenubarMenu, MenubarPortal, MenubarRoot, MenubarTrigger } from "reka-ui";
import MenuRows from "@/components/workbench/MenuRows.vue";
import { useMenuPick } from "@/composables/useMenuPick";
import { useStudioMenus } from "@/composables/useStudioMenus";
import { allCommands, menuRows, type MenuEntry } from "@/lib/commands";
import { MENU } from "@/lib/menuStyle";

const { recent, targets, formats, group } = useStudioMenus();
const { pick, closed } = useMenuPick();

const MENUS: { label: string; entries: MenuEntry[] }[] = [
  {
    label: "File",
    entries: [
      { label: "New file", entries: () => group("New file", /^New /) },
      "file.paste",
      "file.reopen",
      null,
      "workspace.new",
      "workspace.example",
      "folder.open",
      { label: "Open recent", entries: recent },
      "workspace.import",
      null,
      "file.save",
      "file.saveAll",
      "file.revert",
      "folder.refresh",
      null,
      "file.rename",
      "file.duplicate",
      "file.download",
      "file.delete",
      null,
      { label: "Workspace", entries: () => ["workspace.rename", "workspace.duplicate", "workspace.delete"] },
      "workspace.share",
      "workspace.export",
      null,
      "file.close",
      "file.closeOthers",
      "file.closeAll",
    ],
  },
  {
    label: "Edit",
    entries: [
      "edit.undo",
      "edit.redo",
      null,
      "edit.cut",
      "edit.copy",
      "edit.paste",
      "edit.selectAll",
      "file.copy",
      null,
      "edit.find",
      "edit.line",
      null,
      "edit.comment",
      "edit.indent",
      "edit.outdent",
      "edit.lineCopy",
      "edit.lineUp",
      "edit.lineDown",
      "edit.lineDelete",
    ],
  },
  {
    label: "Rule",
    entries: [
      { label: "Level", entries: () => group("rule.level.") },
      { label: "Status", entries: () => group("rule.status.") },
      "rule.id",
      "rule.modified",
      null,
      "new.filter",
      "new.pipeline",
      null,
      "rule.copyId",
      "rule.attack",
    ],
  },
  {
    label: "View",
    entries: [
      "view.sidebar",
      "view.files",
      "view.inspector",
      "problems",
      "view.data",
      null,
      "view.wrap",
      { label: "Theme", entries: () => group("theme.") },
      null,
      "view.maximise",
      "view.fullscreen",
      "view.reset",
    ],
  },
  {
    label: "Convert",
    entries: [
      { label: "Target", entries: targets },
      { label: "Output format", entries: formats },
      null,
      "query.copy",
      "query.download",
      null,
      "convert.compare",
      "convert.every",
      "convert.all",
    ],
  },
  {
    label: "Data",
    entries: ["data.upload", "data.paste", "data.recording", "data.regression", null, "data.copy", "data.download", null, "data.clear"],
  },
  {
    label: "Go",
    entries: ["palette.open", "file.go", "edit.line", null, "file.next", "file.previous", null, "go./docs", "go./browser", "go./labs", "go.settings"],
  },
  { label: "Help", entries: ["go./docs", "help.sigma", "help.modifiers", "help.changelog", null, "help.github", "help.bug"] },
];
// Without the shell's commands the menus would show half their entries for a moment
const ready = computed(() => allCommands().length > 0);
</script>

<template>
  <MenubarRoot class="flex h-full items-center" aria-label="Menus" data-test-id="menu-bar">
    <MenubarMenu v-for="menu in MENUS" :key="menu.label" :value="menu.label">
      <MenubarTrigger
        class="flex h-6 cursor-default items-center rounded-sm px-2 text-xs outline-none select-none hover:bg-foreground/8 focus-visible:ring-1 focus-visible:ring-ring data-[state=open]:bg-foreground/12"
        :disabled="!ready"
      >
        {{ menu.label }}
      </MenubarTrigger>
      <MenubarPortal>
        <MenubarContent
          :class="[MENU, 'max-h-(--reka-menubar-content-available-height) overflow-y-auto data-[state=open]:slide-in-from-top-1']"
          align="start"
          :side-offset="3"
          @close-auto-focus="closed"
        >
          <MenuRows :rows="menuRows(menu.entries)" kind="bar" @pick="pick" />
        </MenubarContent>
      </MenubarPortal>
    </MenubarMenu>
  </MenubarRoot>
</template>
