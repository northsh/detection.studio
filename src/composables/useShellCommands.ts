/** Commands and keys for every page with the Studio's sidebar */
import { useRouter } from "vue-router";
import {
  BookOpen,
  Bug,
  Filter as BrowserIcon,
  FlaskConical,
  FolderOpen,
  Fullscreen,
  Github,
  Layers2,
  Monitor,
  Moon,
  PanelLeft,
  Plus,
  Search,
  Settings,
  Sun,
} from "lucide-vue-next";
import { toast } from "vue-sonner";
import { palette, useCommandKeys, useCommands, type Command } from "@/lib/commands";
import { canOpenFolders } from "@/lib/folder/disk";
import { openFolder } from "@/lib/folder/session";
import { examplePickerOpen } from "@/lib/openDocsExample";
import { reportBug } from "@/lib/reportBug";
import { SITE_LINKS } from "@/lib/siteLinks";
import { useSettingsStore, type Theme } from "@/stores/SettingsStore";
import { useWorkspaceStore } from "@/stores/WorkspaceStore";

export const NO_FOLDERS = "This browser can't open folders. Chrome and Edge can.";

export function useShellCommands(openChangelog: () => void) {
  const router = useRouter();
  const store = useWorkspaceStore();
  const settings = useSettingsStore();
  const studio = () => router.currentRoute.value.path !== "/" && router.push("/");

  const theme = (value: Theme, title: string, icon: Command["icon"]): Command => ({
    id: `theme.${value}`,
    title,
    group: "View",
    keywords: "theme colour color mode",
    icon,
    checked: () => settings.theme === value,
    run: () => settings.setTheme(value),
  });
  const pageIcons: Record<string, Command["icon"]> = { "/docs": BookOpen, "/browser": BrowserIcon, "/labs": FlaskConical };

  useCommands([
    {
      id: "palette.open",
      title: "Search or run a command",
      group: "Go to",
      icon: Search,
      shortcut: "mod+k",
      hidden: true,
      run: () => (palette.value = palette.value ? null : "all"),
    },
    { id: "file.go", title: "Go to a file", group: "Go to", icon: Search, shortcut: "mod+p", run: () => (palette.value = "files") },
    {
      id: "folder.open",
      title: "Open a folder of rules…",
      group: "Workspace",
      keywords: "directory repository git local disk",
      icon: FolderOpen,
      shortcut: "mod+o",
      disabled: () => (canOpenFolders() ? undefined : NO_FOLDERS),
      run: async () => {
        try {
          if (await openFolder()) studio();
        } catch (e) {
          console.error(e);
          toast.error("The folder did not open", { description: e instanceof Error ? e.message : String(e) });
        }
      },
    },
    {
      id: "workspace.new",
      title: "New workspace",
      group: "Workspace",
      icon: Plus,
      run: () => {
        store.newWorkspace("New Workspace", "Free");
        studio();
      },
    },
    { id: "workspace.example", title: "New workspace from a docs example", group: "Workspace", icon: Layers2, run: () => (examplePickerOpen.value = true) },
    {
      id: "view.sidebar",
      title: "Show or hide the sidebar",
      group: "View",
      icon: PanelLeft,
      shortcut: "mod+b",
      keysElsewhere: true,
      checked: () => store.sidebarOpen,
      run: () => (store.sidebarOpen = !store.sidebarOpen),
    },
    theme("light", "Use the light theme", Sun),
    theme("dark", "Use the dark theme", Moon),
    theme("system", "Use the system theme", Monitor),
    ...SITE_LINKS.map((l): Command => ({
      id: `go.${l.to}`,
      title: l.label,
      group: "Go to",
      keywords: "page",
      icon: pageIcons[l.to],
      run: () => router.push(l.to),
    })),
    {
      id: "go.settings",
      title: "Settings",
      group: "Go to",
      keywords: "preferences author default offline download",
      icon: Settings,
      run: () => router.push("/settings"),
    },
    { id: "help.changelog", title: "Changelog", group: "Help", keywords: "release new", icon: BookOpen, run: openChangelog },
    {
      id: "help.github",
      title: "Source code on GitHub",
      group: "Help",
      keywords: "repository open source",
      icon: Github,
      run: () => window.open("https://github.com/northsh/detection.studio/", "_blank", "noopener"),
    },
    {
      id: "help.sigma",
      title: "Sigma specification",
      group: "Help",
      keywords: "reference fields docs",
      icon: BookOpen,
      run: () => window.open("https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md", "_blank", "noopener"),
    },
    {
      id: "help.modifiers",
      title: "Sigma modifiers",
      group: "Help",
      keywords: "contains endswith windash reference",
      icon: BookOpen,
      run: () => router.push("/docs/first-detection#selections-and-modifiers"),
    },
    {
      id: "view.fullscreen",
      title: "Full screen",
      group: "View",
      keywords: "window browser",
      icon: Fullscreen,
      checked: () => !!document.fullscreenElement,
      disabled: () => (document.fullscreenEnabled ? undefined : "This browser has no full screen for pages."),
      run: () => (document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen()),
    },
    { id: "help.bug", title: "Report a bug", group: "Help", keywords: "feedback", icon: Bug, run: reportBug },
  ]);
  useCommandKeys();
}
