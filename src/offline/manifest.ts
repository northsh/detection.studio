/** What the build tells the service worker */
export interface OfflineManifest {
  /** The build */
  rev: string;
  /** The app's entry chunk, which each page of this build names */
  entry: string;
  /** Pages that work offline, from the site's root without slashes: "" is the Studio */
  pages: string[];
  files: string[];
  /** Set to take offline support away again: the worker deletes its caches and itself */
  disabled?: boolean;
}
