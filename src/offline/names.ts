/** What the page and the service worker agree on: cache names, and which requests are Python's */

/** Previews share an origin with other builds, so a cache's name holds the path the site is served from */
export const shellPrefix = (base: string) => `offline-studio:${base}:`;
export const pythonCache = (base: string) => `offline-python:${base}`;

/** Files that never change under their URL: a Pyodide release, and wheels, whose URL holds a hash */
const FIXED = /^https:\/\/(?:cdn\.jsdelivr\.net\/pyodide\/v[^/]+\/|files\.pythonhosted\.org\/packages\/)/;
/** PyPI's list of a package's releases, which changes with each release */
const INDEX = /^https:\/\/pypi\.org\/(?:simple|pypi)\//;

export const pythonFile = (url: string): "fixed" | "index" | null => (FIXED.test(url) ? "fixed" : INDEX.test(url) ? "index" : null);

/** PyPI answers in HTML unless asked for JSON, so the URL alone is not the whole request */
export const INDEX_ACCEPT = "application/vnd.pypi.simple.v1+json, */*;q=0.01";
