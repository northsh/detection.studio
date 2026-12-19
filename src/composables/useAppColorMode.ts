import { useSettingsStore } from "@/stores/SettingsStore";
import { useColorMode, usePreferredDark } from "@vueuse/core";
import { computed } from "vue";

/**
 * Single source of truth for color mode across the app.
 * The mode lives in the settings store (persisted under the `settings` key,
 * which the inline script in index.html reads before first paint) and is
 * applied as the `light` / `dark` class on <html>, matching the
 * @custom-variant dark defined in index.css.
 */
export function useAppColorMode() {
  const settings = useSettingsStore();

  const stored = computed({
    get: () => (settings.theme === "system" ? "auto" : settings.theme),
    set: (mode: string) => settings.setTheme(mode === "auto" ? "system" : (mode as "light" | "dark")),
  });

  const colorMode = useColorMode({
    attribute: "class",
    modes: { light: "light", dark: "dark" },
    storageRef: stored,
  });

  const prefersDark = usePreferredDark();

  const isDark = computed(() => colorMode.value === "dark" || (colorMode.value === "auto" && prefersDark.value));

  return { colorMode, prefersDark, isDark };
}
