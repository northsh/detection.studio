<script setup lang="ts">
/** The Studio's menus. Every entry is a command, so the menus, the palette and the keys never disagree */
import { computed, onMounted, ref } from "vue";
import {
  MenubarContent,
  MenubarItem,
  MenubarMenu,
  MenubarPortal,
  MenubarRoot,
  MenubarSeparator,
  MenubarSub,
  MenubarSubContent,
  MenubarSubTrigger,
  MenubarTrigger,
} from "reka-ui";
import { Check, ChevronRight } from "lucide-vue-next";
import { allCommands, findCommand, isMac, shortcutKeys, type Command } from "@/lib/commands";

/** A command id, a submenu, or a line between them */
type Entry = string | { label: string; of: (c: Command) => boolean } | null;
const MENUS: { label: string; entries: Entry[] }[] = [
  {
    label: "File",
    entries: [
      { label: "New file", of: (c) => c.group === "New file" },
      "workspace.new",
      "workspace.example",
      null,
      "folder.open",
      "folder.refresh",
      "workspace.import",
      null,
      "file.save",
      "file.saveAll",
      "file.revert",
      null,
      "file.rename",
      "file.duplicate",
      "file.delete",
      null,
      "file.history",
      "file.deleted",
      null,
      "workspace.share",
      "workspace.export",
      null,
      "file.close",
      "file.closeAll",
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
      "view.maximise",
      "view.reset",
      null,
      { label: "Theme", of: (c) => c.id.startsWith("theme.") },
    ],
  },
  {
    label: "Convert",
    entries: [
      { label: "Target", of: (c) => c.id.startsWith("convert.") && c.title.startsWith("Convert to") },
      "convert.compare",
      "convert.every",
      null,
      "convert.all",
      null,
      "data.upload",
    ],
  },
  { label: "Go", entries: ["palette.open", "file.go", null, "go./docs", "go./browser", "go./labs", "go.settings"] },
  { label: "Help", entries: ["go./docs", "help.changelog", null, "help.github", "help.bug"] },
];

const byTitle = (list: Command[]) => list.map((c) => ({ ...c, title: c.title.replace(/^(Convert to|New) /, "") }));
const menus = computed(() =>
  MENUS.map((m) => ({
    label: m.label,
    entries: m.entries.flatMap((e, i): ({ key: string } & ({ line: true } | { command: Command } | { label: string; commands: Command[] }))[] => {
      if (e === null) return [{ key: `line-${i}`, line: true }];
      if (typeof e !== "string") return [{ key: e.label, label: e.label, commands: byTitle(allCommands().filter(e.of)) }];
      const command = findCommand(e);
      return command ? [{ key: e, command }] : [];
    }),
  })),
);

const mac = ref(false);
onMounted(() => (mac.value = isMac()));

const CONTENT =
  "z-50 min-w-60 rounded-md border bg-popover p-1 text-xs text-popover-foreground shadow-lg data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:slide-in-from-top-1 duration-100";
const ITEM =
  "flex h-6.5 cursor-default items-center gap-2 rounded-sm pr-2 pl-1.5 outline-none select-none data-[highlighted]:bg-primary data-[highlighted]:text-primary-foreground data-[state=open]:bg-accent data-[disabled]:pointer-events-none data-[disabled]:opacity-45";
</script>

<template>
  <MenubarRoot class="flex h-full items-center" aria-label="Menus" data-test-id="menu-bar">
    <MenubarMenu v-for="menu in menus" :key="menu.label" :value="menu.label">
      <MenubarTrigger
        class="flex h-6 cursor-default items-center rounded-sm px-2 text-xs outline-none select-none hover:bg-foreground/8 focus-visible:ring-1 focus-visible:ring-ring data-[state=open]:bg-foreground/12"
      >
        {{ menu.label }}
      </MenubarTrigger>
      <MenubarPortal>
        <MenubarContent :class="CONTENT" align="start" :side-offset="3">
          <template v-for="entry in menu.entries" :key="entry.key">
            <MenubarSeparator v-if="'line' in entry" class="mx-1 my-1 h-px bg-border" />
            <MenubarSub v-else-if="'commands' in entry">
              <MenubarSubTrigger :class="ITEM">
                <span class="w-3.5" /><span class="flex-1">{{ entry.label }}</span
                ><ChevronRight class="size-3 opacity-60" />
              </MenubarSubTrigger>
              <MenubarPortal>
                <MenubarSubContent :class="[CONTENT, 'max-h-(--reka-menubar-content-available-height) overflow-y-auto']" :side-offset="2">
                  <MenubarItem v-for="c in entry.commands" :key="c.id" :class="ITEM" :disabled="!!c.disabled?.()" @select="c.run()">
                    <Check v-if="c.checked?.()" class="size-3.5 shrink-0" />
                    <component :is="c.icon" v-else-if="c.icon" class="size-3.5 shrink-0 opacity-75" />
                    <span class="flex-1 first-letter:uppercase">{{ c.title }}</span>
                  </MenubarItem>
                </MenubarSubContent>
              </MenubarPortal>
            </MenubarSub>
            <MenubarItem
              v-else-if="'command' in entry"
              :class="ITEM"
              :disabled="!!entry.command.disabled?.()"
              :title="entry.command.disabled?.()"
              @select="entry.command.run()"
            >
              <span class="flex w-3.5 shrink-0 justify-center"><Check v-if="entry.command.checked?.()" class="size-3.5" /></span>
              <span class="flex-1">{{ entry.command.title }}</span>
              <kbd v-if="entry.command.shortcut" class="pl-6 font-sans opacity-60">{{ shortcutKeys(entry.command.shortcut, mac).join(mac ? "" : "+") }}</kbd>
            </MenubarItem>
          </template>
        </MenubarContent>
      </MenubarPortal>
    </MenubarMenu>
  </MenubarRoot>
</template>
