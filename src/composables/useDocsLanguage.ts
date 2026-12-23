import { computed } from "vue";
import { useRoute } from "vue-router";
import { pageFor } from "@/docs/nav";
import { useSettingsStore } from "@/stores/SettingsStore";

/**
 * The query language the boxes on this page follow, or "" for the page's own
 * order. A platform guide keeps its order: its text is about the first query.
 */
export function useDocsLanguage() {
  const settings = useSettingsStore();
  const path = useRoute().path;
  const guide = pageFor(path)?.section === "Platforms";
  return computed(() => (guide ? "" : settings.docsLanguage));
}
