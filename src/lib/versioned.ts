/**
 * The URL of a file the site fetches by a fixed name (it sits in `public/`,
 * so the build gives it no content hash), with the build's commit as `?v=`.
 * Without it a browser keeps serving the copy it cached from an earlier
 * deploy, next to code that expects the new one.
 */
export function versioned(url: string, rev: string = typeof __BUILD_REV__ === "string" ? __BUILD_REV__ : ""): string {
  if (!rev) return url;
  return `${url}${url.includes("?") ? "&" : "?"}v=${rev}`;
}
