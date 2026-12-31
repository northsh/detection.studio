import { versioned } from "@/lib/versioned";
import { ref, computed } from "vue";
import { useStorage } from "@vueuse/core";

export interface Release {
  version: string;
  date: string;
  file: string;
}

export interface ChangelogManifest {
  releases: Release[];
}

const CHANGELOG_BASE_URL = `${import.meta.env.BASE_URL}changelogs`;

/**
 * Make changelog videos play inline. Without `playsinline`, iOS Safari takes
 * any playing `<video>` full screen, so an autoplaying clip hijacks the page
 * as soon as the dialog opens. Also keeps the clip out of picture-in-picture.
 */
export function inlineVideos(html: string): string {
  return html.replace(/<video\b([^>]*)>/gi, (_tag, attrs: string) => {
    let extra = "";
    if (!/\bplaysinline\b/i.test(attrs)) extra += " playsinline webkit-playsinline";
    if (!/\bdisablepictureinpicture\b/i.test(attrs)) extra += " disablepictureinpicture";
    return `<video${attrs}${extra}>`;
  });
}

const BASE = import.meta.env.BASE_URL ?? "/";

/**
 * `![What it shows](/changelogs/images/labs)` as a screenshot. Each has four files: light and dark, and for each a
 * tall one for phones, where a whole desktop would be too small to read. A hidden one is not downloaded.
 */
function screenshot(alt: string, path: string): string {
  const url = (name: string) => versioned(`${path}${name}.webp`);
  const text = alt.replace(/"/g, "&quot;");
  const theme = (name: string, shown: string) =>
    `<picture class="${shown}"><source media="(max-width: 639px)" srcset="${url(`-phone-${name}`)}" width="780" height="1120"><img src="${url(`-${name}`)}" alt="${text}" width="1440" height="810" loading="lazy" decoding="async"></picture>`;
  return `<figure class="release-shot">${theme("light", "dark:hidden")}${theme("dark", "hidden dark:block")}</figure>`;
}

export interface ReleaseSection {
  title: string;
  /** Screenshot and text */
  html: string;
  /** Its list, apart, so that a long one can be folded */
  list: string;
  items: number;
}

/** Release notes cut at each `## ` heading. The text before the first one has no title */
export function releaseSections(markdown: string): ReleaseSection[] {
  return markdown
    .replace(/^# .*\n+/, "")
    .split(/^(?=## )/m)
    .map((part) => {
      const [, title = "", body = part] = /^## (.*)\n*([\s\S]*)$/.exec(part) ?? [];
      const lines = body.trim().split("\n");
      const items = lines.filter((l) => l.startsWith("- "));
      const rest = lines.filter((l) => !l.startsWith("- ")).join("\n").replace(/\n{3,}/g, "\n\n").trim(); // prettier-ignore
      const html = (md: string) => (md ? withBase(markdownToHtml(md)) : "");
      return { title: markdownToHtml(title).replace(/^<p>|<\/p>$/g, ""), html: html(rest), list: html(items.join("\n")), items: items.length };
    })
    .filter((s) => s.html || s.list);
}

/** Files of this site, also where it is served from a folder */
const withBase = (html: string) => html.replace(/(src|srcset|href)="\/(?!\/)/g, `$1="${BASE}`);

/** The release notes' small markdown subset as HTML (the dialog and /docs/changelog). */
export function markdownToHtml(markdown: string): string {
  let html = markdown
    // Inline code (before bold/italic so `*` inside code is left alone)
    .replace(/`([^`\n]+)`/g, (_m, code: string) => `<code>${code.replace(/\*/g, "&#42;")}</code>`)
    // Other headers
    .replace(/^### (.*$)/gim, "<h3>$1</h3>")
    .replace(/^## (.*$)/gim, "<h2>$1</h2>")
    .replace(/^# (.*$)/gim, "<h1>$1</h1>")
    // Bold
    .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
    // Italic
    .replace(/\*(.*?)\*/g, '<em class="italic">$1</em>')
    // Lists
    .replace(/^- (.*$)/gim, "<li>$1</li>")
    .replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, (_m, alt: string, path: string) => screenshot(alt, path))
    // Links
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
    // Horizontal rules
    .replace(/^---$/gim, "<hr />")
    // Line breaks
    .replace(/\n\n/g, "</p><p>")
    .replace(/\n/g, "<br />")
    // Items on consecutive lines form one list, not one list per line
    .replace(/<\/li><br \/>(?=<li>)/g, "</li>");

  // Wrap in paragraph tags
  html = `<p>${html}</p>`;

  // Wrap consecutive list items in ul tags
  html = html.replace(/(<li.*?<\/li>(?:\s*<li.*?<\/li>)*)/g, '<ul class="list-disc">$1</ul>');

  return inlineVideos(html);
}

const DISMISSED_RELEASES_KEY = "dismissedReleases";

export function useChangelog() {
  const manifest = ref<ChangelogManifest | null>(null);
  const changelogs = ref<Map<string, string>>(new Map());
  const loading = ref(false);
  const error = ref<string | null>(null);

  // Store dismissed releases in localStorage
  const dismissedReleases = useStorage<string[]>(DISMISSED_RELEASES_KEY, []);

  // Load the manifest file
  async function loadManifest() {
    try {
      loading.value = true;
      error.value = null;

      const response = await fetch(versioned(`${CHANGELOG_BASE_URL}/manifest.json`));
      if (!response.ok) {
        throw new Error("Failed to load changelog manifest");
      }

      manifest.value = await response.json();
    } catch (e) {
      error.value = e instanceof Error ? e.message : "Unknown error";
      console.error("Error loading changelog manifest:", e);
    } finally {
      loading.value = false;
    }
  }

  // Load a specific changelog file
  async function loadChangelog(version: string) {
    if (changelogs.value.has(version)) {
      return changelogs.value.get(version);
    }

    try {
      const release = manifest.value?.releases.find((r) => r.version === version);
      if (!release) {
        throw new Error(`Release ${version} not found`);
      }

      const response = await fetch(versioned(`${CHANGELOG_BASE_URL}/${release.file}`));
      if (!response.ok) {
        throw new Error(`Failed to load changelog for version ${version}`);
      }

      const content = await response.text();
      changelogs.value.set(version, content);
      return content;
    } catch (e) {
      error.value = e instanceof Error ? e.message : "Unknown error";
      console.error(`Error loading changelog for ${version}:`, e);
      return null;
    }
  }

  // Load all changelogs and concatenate them
  async function loadAllChangelogs() {
    if (!manifest.value) {
      await loadManifest();
    }

    if (!manifest.value?.releases) {
      return "";
    }

    const contents = await Promise.all(manifest.value.releases.map((release) => loadChangelog(release.version)));

    return contents.filter(Boolean).join("\n\n---\n\n");
  }

  // Get the latest release
  const latestRelease = computed(() => {
    return manifest.value?.releases[0] || null;
  });

  // Check if there's a new release that hasn't been dismissed
  const hasNewRelease = computed(() => {
    if (!latestRelease.value) return false;
    return !dismissedReleases.value.includes(latestRelease.value.version);
  });

  // Dismiss a release notification
  function dismissRelease(version: string) {
    if (!dismissedReleases.value.includes(version)) {
      dismissedReleases.value = [...dismissedReleases.value, version];
    }
  }

  return {
    manifest,
    changelogs,
    loading,
    error,
    latestRelease,
    hasNewRelease,
    loadManifest,
    loadChangelog,
    loadAllChangelogs,
    dismissRelease,
    markdownToHtml,
  };
}
