import { defineStore } from "pinia";
import type { Workspace } from "./WorkspaceStore";
import { createSigmaStore } from "@/stores/CreateSigmaStore";
import { createFileStore } from "@/stores/CreateFileStore";
import { createDataStore } from "@/stores/CreateDataStore";
import type { FileItem, FileType } from "@/types/types";

export interface WorkspaceShare {
  workspace: SerializedWorkspace;
  timestamp: number;
  version: string;
}

// Match the persistent state serialization type
// Note: dataState is intentionally excluded — data frames can be very large
// and are not suitable for URL hash-based sharing.
type SerializedWorkspace = {
  id: string;
  name: string;
  plan: string;
  sigmaState?: any;
  fileState?: any;
  /**
   * Only in links from a docs page's "Open in Studio": the example's test
   * events, which are a few kilobytes. Studio share links never carry data.
   */
  dataState?: { current_data_frame?: unknown };
  /** The docs page the link came from, "deeper/dcsync#allow-named-accounts" */
  origin?: unknown;
};

/** The most sample data a link may carry (docs examples are far smaller) */
export const MAX_SHARED_DATA = 64 * 1024;

// What a share link carries of each store: the user's files and conversion
// settings (the same keys the Sigma store persists), never session state
// such as evaluation results (which hold the unshared sample data),
// readiness flags, errors or a rename in progress.
const SHARED_SIGMA_KEYS = ["selected_siem", "selected_pipelines", "output_formats", "backend_options", "active_sigma_rule_file_id"] as const;
const SHARED_FILE_KEYS = ["files", "openFiles", "currentlyOpenFileId"] as const;
const FILE_TYPES: readonly FileType[] = ["sigma", "correlation", "filter", "pipeline", "test", "vm"];

const isObject = (v: unknown): v is Record<string, any> => !!v && typeof v === "object" && !Array.isArray(v);

function pick(state: Record<string, any> | undefined, keys: readonly string[]): Record<string, any> | undefined {
  if (!isObject(state)) return undefined;
  const out: Record<string, any> = {};
  for (const key of keys) if (key in state) out[key] = state[key];
  return out;
}

/** What a link holds of a file. Its path and saved text belong to the folder on this computer. */
const sharedFile = (f: FileItem): FileItem => ({ id: f.id, name: f.name, content: f.content, type: f.type, ...(f.off === true && { off: true }) });

/** Files of a shared file state that are well-formed, and open ids that exist. */
function sanitizeFileState(state: Record<string, any>) {
  const files: FileItem[] = (Array.isArray(state.files) ? state.files : [])
    .filter(
      (f: unknown): f is FileItem =>
        isObject(f) && typeof f.id === "string" && typeof f.name === "string" && typeof f.content === "string" && FILE_TYPES.includes(f.type),
    )
    .map(sharedFile);
  const ids = new Set(files.map((f) => f.id));
  const openFiles: string[] = (Array.isArray(state.openFiles) ? state.openFiles : []).filter((id: unknown) => typeof id === "string" && ids.has(id));
  let currentlyOpenFileId: string | null =
    typeof state.currentlyOpenFileId === "string" && ids.has(state.currentlyOpenFileId) ? state.currentlyOpenFileId : (openFiles[0] ?? null);
  if (currentlyOpenFileId && !openFiles.includes(currentlyOpenFileId)) openFiles.push(currentlyOpenFileId);
  return {
    files: files.map((f) => ({ ...f, active: f.id === currentlyOpenFileId })),
    openFiles,
    currentlyOpenFileId,
  };
}

/** Compressed links start with the number of their dictionary and a dot, which older links cannot hold (lib/share/link.ts) */
export const isPackedLink = (hash: string) => /^\d+\.[\w-]+$/.test(hash);

/**
 * base64url of the UTF-8 JSON of a share: the format of every link made before
 * compression, which has to stay readable.
 */
export function encodeSharePayload(shareData: WorkspaceShare): string {
  const utf8Bytes = new TextEncoder().encode(JSON.stringify(shareData));
  const binaryString = Array.from(utf8Bytes, (byte) => String.fromCharCode(byte)).join("");
  return btoa(binaryString).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

/** The share in a URL hash; throws if it is not a workspace share. */
export function decodeSharePayload(shareParam: string): WorkspaceShare {
  const base64 = shareParam.replace(/-/g, "+").replace(/_/g, "/");
  const padding = base64.length % 4;
  const paddedBase64 = padding ? base64 + "=".repeat(4 - padding) : base64;
  const binaryString = atob(paddedBase64);
  const utf8Bytes = Uint8Array.from(binaryString, (ch) => ch.charCodeAt(0));
  const shareData: unknown = JSON.parse(new TextDecoder().decode(utf8Bytes));
  if (!isObject(shareData) || !isObject(shareData.workspace) || typeof shareData.workspace.name !== "string") {
    throw new Error("Not a workspace share");
  }
  return shareData as WorkspaceShare;
}

const IMPORTED = " (Imported)";
const withoutImported = (name: string) => name.replace(/( \(Imported\))+$/, "");

/**
 * The name for a workspace imported from a link, next to `existing` names:
 * "<name> (Imported)", or "<name> (n) (Imported)" when a workspace of that
 * name (imported or not) already exists. A name that was itself imported
 * does not get a second "(Imported)".
 */
export function importedWorkspaceName(sharedName: string, existing: string[]): string {
  const base = withoutImported(sharedName);
  const taken = new Set(existing.map(withoutImported));
  if (!taken.has(base)) return base + IMPORTED;
  const root = base.replace(/ \(\d+\)$/, "");
  let counter = 1;
  while (taken.has(`${root} (${counter})`)) counter++;
  return `${root} (${counter})${IMPORTED}`;
}

export const useWorkspaceSharingStore = defineStore("workspaceSharing", () => {
  // Serialize workspace for sharing (dataState is intentionally excluded — too large for URL hashes)
  function serializeWorkspace(workspace: Workspace): SerializedWorkspace {
    const sigmaState = pick(workspace.sigmaStore()?.$state, SHARED_SIGMA_KEYS);
    const fileState = pick(workspace.fileStore()?.$state, SHARED_FILE_KEYS);
    if (fileState) {
      // Of a folder, only what is on screen or changes the query: tabs, and the filters and pipelines that apply
      const files: FileItem[] = fileState.files ?? [];
      const inUse = (f: FileItem) => fileState.openFiles?.includes(f.id) || (!f.off && (f.type === "filter" || f.type === "pipeline"));
      fileState.files = (workspace.folder ? files.filter(inUse) : files).map(sharedFile);
    }

    return {
      id: workspace.id,
      name: workspace.name,
      plan: workspace.plan,
      sigmaState,
      fileState,
    };
  }

  // Deserialize workspace from shared data
  function deserializeWorkspace(serialized: SerializedWorkspace): Workspace {
    // Generate a new ID for the imported workspace to prevent duplicates
    const newId = crypto.randomUUID();

    // Create new store instances with the new ID
    const sigmaStore = createSigmaStore(newId);
    const fileStore = createFileStore(newId);
    const dataStore = createDataStore(newId);

    // Restore store states if available, keeping only what a share carries
    // (links from older versions carried the whole state) and repairing ids
    // that point at files the link does not contain.
    const fileState = isObject(serialized.fileState) ? sanitizeFileState(serialized.fileState) : null;
    if (fileState) {
      fileStore().$patch(fileState);
    }
    const sigmaState = pick(serialized.sigmaState, SHARED_SIGMA_KEYS);
    if (sigmaState) {
      const ruleIds = new Set((fileState?.files ?? []).filter((f) => f.type === "sigma" || f.type === "correlation").map((f) => f.id));
      if ("active_sigma_rule_file_id" in sigmaState && !ruleIds.has(sigmaState.active_sigma_rule_file_id)) {
        sigmaState.active_sigma_rule_file_id = "";
      }
      sigmaStore().$patch(sigmaState);
    }
    // Studio share links carry no sample data; docs links carry their test events
    const data = isObject(serialized.dataState) ? serialized.dataState.current_data_frame : undefined;
    if (typeof data === "string" && data.trim() && data.length <= MAX_SHARED_DATA) {
      dataStore().setCurrentDataFrame(data);
    }

    return {
      id: newId,
      name: withoutImported(serialized.name) + IMPORTED,
      plan: serialized.plan ?? "free",
      sigmaStore,
      fileStore,
      dataStore,
      ...(typeof serialized.origin === "string" && /^[\w/-]+(#[\w-]+)?$/.test(serialized.origin) ? { origin: serialized.origin } : {}),
    };
  }

  /** The link to a workspace, compressed (lib/share/link.ts) */
  async function generateShareableUrl(workspace: Workspace): Promise<string> {
    const serialized = serializeWorkspace(workspace);
    let hash: string | null = null;
    try {
      hash = (await import("@/lib/share/link")).packLink(serialized);
    } catch (e) {
      console.warn("The compressor did not load, so the link is a long one:", e);
    }
    // The format before compression, which every version of the Studio opens
    hash ??= encodeSharePayload({ workspace: serialized, timestamp: Date.now(), version: "1.0" });
    return `${window.location.origin}${import.meta.env.BASE_URL}#${hash}`;
  }

  /**
   * The workspace in a link's hash. Throws if it holds none. A hash in the
   * format before compression is read at once, without loading anything.
   */
  function reconstructFromUrl(hash: string): Workspace | Promise<Workspace> {
    if (isPackedLink(hash)) return import("@/lib/share/link").then(({ unpackLink }) => deserializeWorkspace({ id: "", plan: "free", ...unpackLink(hash) }));
    const shareData = decodeSharePayload(hash);

    // Check version compatibility if needed
    if (shareData.version !== "1.0") {
      console.warn("Workspace share version mismatch");
    }

    return deserializeWorkspace(shareData.workspace);
  }

  return {
    generateShareableUrl,
    reconstructFromUrl,
    serializeWorkspace, // Exposed for testing
    deserializeWorkspace, // Exposed for testing
  };
});
