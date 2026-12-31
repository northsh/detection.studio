import { defineStore, getActivePinia, type StoreDefinition } from "pinia";
import { toast } from "vue-sonner";
import { computed, type ComputedRef, onMounted, type Ref, ref } from "vue";
import { createSigmaStore } from "@/stores/CreateSigmaStore";
import { createFileStore, type FileStore } from "@/stores/CreateFileStore";
import { createDataStore, type DataStoreInterface } from "@/stores/CreateDataStore";
import { importedWorkspaceName, isPackedLink, useWorkspaceSharingStore } from "@/stores/ShareStore.ts";
import { useSettingsStore } from "@/stores/SettingsStore.ts";
import type { SigmaStore } from "@/types/SigmaStore.ts";
import { forgetHandle } from "@/lib/folder/disk";
import type { RecentFile } from "@/lib/recent";
import { seedFingerprint, type ExampleSeed, type SeedState } from "@/lib/docsExamples";

/** `name`, or "name (2)", "name (3)"... when a workspace already has it. */
export function uniqueWorkspaceName(name: string, existing: string[]): string {
  const taken = new Set(existing);
  if (!taken.has(name)) return name;
  let n = 2;
  while (taken.has(`${name} (${n})`)) n++;
  return `${name} (${n})`;
}

export type Workspace = {
  id: string;
  name: string;
  plan: string;
  fileStore: StoreDefinition<string, FileStore>;
  sigmaStore: StoreDefinition<string, SigmaStore>;
  dataStore: StoreDefinition<string, DataStoreInterface>;
  /** The docs page (and section) the workspace was opened from: "deeper/dcsync#allow-named-accounts" */
  origin?: string;
  /** seedFingerprint() of what the docs example put in it, to reuse it while it is unedited */
  seed?: string;
  /** Name of the folder on this computer that holds the files (lib/folder/session.ts) */
  folder?: string;
  /** When it was last on screen */
  usedAt?: number;
  /** Files that were open, the latest first (lib/recent.ts) */
  recentFiles?: RecentFile[];
};

type SerializedWorkspace = Omit<Workspace, "sigmaStore" | "fileStore" | "dataStore">;

/**
 * Persisted workspace state with each workspace's stores rebuilt. Saved
 * state from older versions or a damaged entry must not stop the app from
 * starting: entries without an id are dropped, a missing name or plan is
 * filled in.
 */
export function deserializeWorkspaceState(state: string) {
  const parsed = JSON.parse(state) ?? {};
  const saved: unknown[] = Array.isArray(parsed.availableWorkspaces) ? parsed.availableWorkspaces : [];
  const availableWorkspaces = saved
    .filter(
      (w): w is SerializedWorkspace => !!w && typeof w === "object" && typeof (w as SerializedWorkspace).id === "string" && !!(w as SerializedWorkspace).id,
    )
    .map((w) => ({
      ...w,
      name: typeof w.name === "string" && w.name.trim() ? w.name : "Workspace",
      plan: w.plan ?? "free",
      sigmaStore: createSigmaStore(w.id),
      fileStore: createFileStore(w.id),
      dataStore: createDataStore(w.id),
    }));

  return {
    ...parsed,
    availableWorkspaces,
  };
}

export const useWorkspaceStore = defineStore(
  "workspace",
  () => {
    const sidebarOpen = ref(true);
    const availableWorkspaces = ref<Workspace[]>([]);
    const currentWorkspaceID: Ref<string> = ref("default");

    /**
     * Inspect the hash of the current URL to determine the workspace to load
     */
    const shareStore = useWorkspaceSharingStore();

    async function loadWorkspaceFromHash() {
      const hash = window.location.hash.slice(1);
      if (!hash) return;

      // A hash that is not a share (a page anchor, a truncated link) is left alone
      try {
        await importWorkspace(hash);
      } catch (e) {
        console.error("Could not import the workspace in the URL:", e);
        if (isPackedLink(hash)) {
          const newer = (e as Error).name === "NewerLinkError";
          toast.error("The share link did not open", {
            description: newer
              ? "A newer version of the Studio made it. Reload the page to get that version."
              : "Part of it is missing or changed. Ask for the link again, and copy all of it.",
          });
        }
        return;
      }
      removeHash();
    }

    /** Add the workspace a share link's hash holds and switch to it. Throws when it is not a share. */
    async function importWorkspace(hash: string): Promise<Workspace> {
      const read = shareStore.reconstructFromUrl(hash);
      const workspace = read instanceof Promise ? await read : read;
      workspace.name = importedWorkspaceName(
        workspace.name,
        availableWorkspaces.value.map((w) => w.name),
      );
      availableWorkspaces.value.push(workspace);
      setCurrentWorkspace(workspace);
      return workspace;
    }

    function removeHash() {
      var scrollV,
        scrollH,
        loc = window.location;
      // Replace, so Back from the Studio does not land on the share URL and import it again
      if ("replaceState" in history) history.replaceState(history.state, document.title, loc.pathname + loc.search);
      else {
        // Prevent scrolling by storing the page's current scroll offset
        scrollV = document.body.scrollTop;
        scrollH = document.body.scrollLeft;

        loc.hash = "";

        // Restore the scroll offset, should be flicker free
        document.body.scrollTop = scrollV;
        document.body.scrollLeft = scrollH;
      }
    }

    onMounted(() => loadWorkspaceFromHash());

    // Initialize default workspaces
    function initializeDefaultWorkspaces() {
      const id = crypto.randomUUID();
      availableWorkspaces.value = [
        {
          id,
          name: "Default",
          plan: "free",
          fileStore: createFileStore(id),
          sigmaStore: createSigmaStore(id),
          dataStore: createDataStore(id),
        },
      ];

      setCurrentWorkspace(availableWorkspaces.value[0]);
    }

    onMounted(() => {
      // Initialize on store creation if empty
      if (availableWorkspaces.value.length === 0) {
        initializeDefaultWorkspaces();
      }
    });

    function setCurrentWorkspace(workspace: Workspace) {
      const now = Math.max(Date.now(), ...availableWorkspaces.value.map((w) => (w.usedAt ?? 0) + 1));
      for (const w of availableWorkspaces.value) {
        // The one that is left was in use until now
        if (w.id === currentWorkspaceID.value) w.usedAt = now;
        if (w.id === workspace.id) w.usedAt = now + 1;
      }
      currentWorkspaceID.value = workspace.id;
    }

    /** The other workspaces, the last used first. Those from before this was kept count as the oldest */
    const recentWorkspaces = computed(() =>
      availableWorkspaces.value
        .filter((w) => w.id !== currentWorkspace.value.id)
        .reverse()
        .sort((a, b) => (b.usedAt ?? 0) - (a.usedAt ?? 0)),
    );

    function newWorkspace(name: string, plan: string): Workspace {
      const id = crypto.randomUUID();
      const sigmaStore = createSigmaStore(id);
      const newWorkspace: Workspace = {
        id,
        name,
        plan,
        fileStore: createFileStore(id),
        sigmaStore,
        dataStore: createDataStore(id),
      };

      availableWorkspaces.value.push(newWorkspace);
      setCurrentWorkspace(newWorkspace);

      // Apply the user's preferred default SIEM to the new workspace
      const settingsStore = useSettingsStore();
      if (settingsStore.defaultSIEM) {
        sigmaStore().selected_siem = settingsStore.defaultSIEM;
      }

      return newWorkspace;
    }

    /** A copy with its files, settings and sample data. A folder's files belong to the folder, so it has no copy */
    function duplicateWorkspace(workspace: Workspace): Workspace {
      const names = availableWorkspaces.value.map((w) => w.name);
      const copy = newWorkspace(uniqueWorkspaceName(`${workspace.name} copy`, names), workspace.plan);
      const [from, sigma, data] = [workspace.fileStore(), workspace.sigmaStore(), workspace.dataStore()];
      const ids = new Map(from.files.map((f) => [f.id, crypto.randomUUID() as string]));
      const plain = <T>(value: T): T => (value == null ? value : JSON.parse(JSON.stringify(value)));
      copy.fileStore().$patch((state) => {
        state.files = from.files.map((f) => ({ ...f, id: ids.get(f.id)! }));
        state.openFiles = from.openFiles.flatMap((id) => ids.get(id) ?? []);
        state.currentlyOpenFileId = ids.get(from.currentlyOpenFileId ?? "") ?? null;
      });
      const to = copy.sigmaStore();
      to.$patch({
        selected_siem: sigma.selected_siem,
        selected_pipelines: [...sigma.selected_pipelines],
        active_sigma_rule_file_id: ids.get(sigma.active_sigma_rule_file_id) ?? "",
      });
      to.output_formats = plain(sigma.output_formats);
      to.backend_options = plain(sigma.backend_options);
      to.compare_targets = plain(sigma.compare_targets);
      to.compare_pipelines = plain(sigma.compare_pipelines);
      if (data.current_data_frame)
        copy.dataStore().$patch(
          plain({
            current_data_frame: data.current_data_frame,
            log: data.log,
            validation_metadata: data.validation_metadata,
            expectations: data.expectations,
          }),
        );
      return copy;
    }

    /** A workspace over a folder on this computer, named after it */
    function newFolderWorkspace(folder: string): Workspace {
      newWorkspace(
        uniqueWorkspaceName(
          folder,
          availableWorkspaces.value.map((w) => w.name),
        ),
        "free",
      );
      // The entry in the array is the reactive one
      const workspace = availableWorkspaces.value[availableWorkspaces.value.length - 1];
      workspace.folder = folder;
      return workspace;
    }

    /** What a workspace holds of the parts a docs example fills in */
    function seedState(workspace: Workspace): SeedState {
      const sigma = workspace.sigmaStore();
      return {
        siem: sigma.selected_siem,
        pipelines: [...sigma.selected_pipelines],
        files: workspace.fileStore().files.map((f) => ({ name: f.name, content: f.content, type: f.type })),
        events: workspace.dataStore().current_data_frame ?? null,
        log: workspace.dataStore().log ?? undefined,
        format: sigma.output_formats?.[sigma.selected_siem] || undefined,
      };
    }

    /** Fill a workspace with a docs example's rule, pipelines, filters, events and format */
    function applySeed(workspace: Workspace, seed: ExampleSeed) {
      const files = seed.files.map((f) => ({ ...f, id: crypto.randomUUID() }));
      const rule = files[0].id;
      workspace.fileStore().$patch((state) => {
        state.files = files.map((f) => ({ ...f, active: f.id === rule }));
        state.openFiles = [rule];
        state.currentlyOpenFileId = rule;
      });
      const sigma = workspace.sigmaStore();
      sigma.$patch({ selected_siem: seed.siem, selected_pipelines: [...seed.pipelines], active_sigma_rule_file_id: rule });
      const { [seed.siem]: _previous, ...formats } = sigma.output_formats ?? {};
      sigma.output_formats = seed.format ? { ...formats, [seed.siem]: seed.format } : formats;
      const data = workspace.dataStore();
      if (seed.events && seed.log) data.setLog(seed.events, seed.log);
      else if (seed.events) data.setExampleData(seed.events, seed.expectations ?? null);
      else data.clearCurrentDataFrame();
      workspace.origin = seed.origin;
      workspace.seed = seedFingerprint(seedState(workspace));
    }

    /**
     * A workspace holding a docs example: its rule, pipelines, filters and
     * test events. Opening an example again reuses the workspace it opened in
     * before, as long as nothing in that workspace has changed since.
     */
    function workspaceFromExample(seed: ExampleSeed): Workspace {
      const unedited = availableWorkspaces.value.find((w) => w.origin === seed.origin && !!w.seed && w.seed === seedFingerprint(seedState(w)));
      if (unedited) {
        // The same content again needs no new files; a changed example replaces the old one
        if (unedited.seed !== seedFingerprint(seed)) applySeed(unedited, seed);
        setCurrentWorkspace(unedited);
        return unedited;
      }
      const id = crypto.randomUUID();
      const workspace: Workspace = {
        id,
        name: uniqueWorkspaceName(
          seed.name,
          availableWorkspaces.value.map((w) => w.name),
        ),
        plan: "free",
        fileStore: createFileStore(id),
        sigmaStore: createSigmaStore(id),
        dataStore: createDataStore(id),
        origin: seed.origin,
      };
      availableWorkspaces.value.push(workspace);
      // The entry in the array is reactive; write the fingerprint through it
      applySeed(availableWorkspaces.value[availableWorkspaces.value.length - 1], seed);
      setCurrentWorkspace(workspace);
      return availableWorkspaces.value[availableWorkspaces.value.length - 1];
    }

    const currentWorkspace: ComputedRef<Workspace> = computed(
      () => availableWorkspaces.value.find((w) => w.id === currentWorkspaceID.value) ?? availableWorkspaces.value[0] ?? newWorkspace("Default", "free"),
    );

    /** Stop a deleted workspace's stores and remove its rules and events, from memory and from localStorage */
    function removeStores(workspace: Workspace) {
      const state = getActivePinia()?.state.value;
      for (const store of [workspace.sigmaStore(), workspace.fileStore(), workspace.dataStore()]) {
        store.$dispose();
        if (state) delete state[store.$id];
        // The persistence plugin saves a store under its id
        if (typeof localStorage !== "undefined") localStorage.removeItem(store.$id);
      }
    }

    function deleteWorkspace(workspaceId: string) {
      // Prevent deleting the last workspace
      if (availableWorkspaces.value.length <= 1) {
        return false;
      }

      const workspace = availableWorkspaces.value.find((w) => w.id === workspaceId);
      if (!workspace) {
        return false;
      }

      // Filter out the workspace with the given ID
      availableWorkspaces.value = availableWorkspaces.value.filter((w) => w.id !== workspaceId);

      // If current workspace is deleted, set to another available workspace
      if (currentWorkspaceID.value === workspaceId && availableWorkspaces.value.length > 0) {
        setCurrentWorkspace(availableWorkspaces.value[0]);
      }

      removeStores(workspace);
      if (workspace.folder) forgetHandle(workspace.id).catch((e) => console.warn("The folder is still remembered:", e));
      return true;
    }

    function renameWorkspace(workspaceId: string, newName: string) {
      const workspace = availableWorkspaces.value.find((w) => w.id === workspaceId);
      const name = newName.trim();
      if (workspace && name) {
        workspace.name = name;
        return true;
      }
      return false;
    }

    return {
      sidebarOpen,
      currentWorkspaceID,
      availableWorkspaces,
      setCurrentWorkspace,
      newWorkspace,
      newFolderWorkspace,
      duplicateWorkspace,
      recentWorkspaces,
      workspaceFromExample,
      currentWorkspace,
      deleteWorkspace,
      renameWorkspace,
      loadWorkspaceFromHash,
      importWorkspace,
    };
  },
  {
    persist: {
      serializer: {
        serialize: (state) => {
          return JSON.stringify({
            ...state,
            availableWorkspaces: state.availableWorkspaces,
          });
        },
        deserialize: deserializeWorkspaceState,
      },
    },
  },
);
