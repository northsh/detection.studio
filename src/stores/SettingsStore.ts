import { defineStore } from "pinia";
import { ref } from "vue";

export type Theme = "light" | "dark" | "system";

export const useSettingsStore = defineStore(
  "settings",
  () => {
    // State
    const defaultAuthor = ref("");
    const defaultSIEM = ref("splunk");
    const defaultTemplate = ref("default");
    const theme = ref<Theme>("system");
    /** Platform id whose query language the docs open in, or "" for each page's own order */
    const docsLanguage = ref("");
    /** Ids of the query hints the user put away */
    const hiddenHints = ref<string[]>([]);

    // Actions
    function setDefaultAuthor(author: string) {
      defaultAuthor.value = author;
    }

    function setDefaultSIEM(siem: string) {
      defaultSIEM.value = siem;
    }

    function setDefaultTemplate(template: string) {
      defaultTemplate.value = template;
    }

    function setTheme(newTheme: Theme) {
      theme.value = newTheme;
    }

    function setDocsLanguage(language: string) {
      docsLanguage.value = language;
    }

    return {
      // State
      defaultAuthor,
      defaultSIEM,
      defaultTemplate,
      theme,
      docsLanguage,
      hiddenHints,

      // Actions
      setDefaultAuthor,
      setDefaultSIEM,
      setDefaultTemplate,
      setTheme,
      setDocsLanguage,
    };
  },
  {
    persist: true,
  },
);
