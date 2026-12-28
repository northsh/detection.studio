import { describe, expect, it } from "bun:test";
import { createHandler } from "../handler";
import type { OfflineManifest } from "../manifest";
import { pythonFile } from "../names";

const SITE = "https://detection.studio/";
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.asm.wasm";
const INDEX = "https://pypi.org/simple/pysigma/";

const urlOf = (r: RequestInfo | URL) => (typeof r === "string" ? new URL(r, SITE).href : r instanceof URL ? r.href : r.url);

/** Cache storage in memory, with the calls the worker makes */
function memoryCaches() {
  const all = new Map<string, Map<string, Response>>();
  const open = async (name: string) => {
    if (!all.has(name)) all.set(name, new Map());
    const cache = all.get(name)!;
    return {
      match: async (r: RequestInfo) => cache.get(urlOf(r))?.clone(),
      put: async (r: RequestInfo, response: Response) => void cache.set(urlOf(r), response),
    } as unknown as Cache;
  };
  return {
    all,
    open,
    keys: async () => [...all.keys()],
    delete: async (name: string) => all.delete(name),
    match: async (r: RequestInfo, o?: MultiCacheQueryOptions) => all.get(o!.cacheName!)?.get(urlOf(r))?.clone(),
  };
}

const build = (n: number, more: Partial<OfflineManifest> = {}): OfflineManifest => ({
  rev: `rev${n}`,
  entry: `app-${n}.js`,
  pages: ["", "settings"],
  files: [`assets/app-${n}.js`, "assets/same-1.js", "favicon.ico"],
  ...more,
});

function setup(manifest = build(1), caches = memoryCaches(), scope = SITE) {
  const net = { online: true, live: 1, status: 200, delay: 0, asked: [] as string[] };
  const fetch = async (input: RequestInfo) => {
    const url = urlOf(input);
    net.asked.push(url);
    if (net.delay) await Bun.sleep(net.delay);
    if (!net.online) throw new TypeError("Failed to fetch");
    if (net.status !== 200) return new Response("broken", { status: net.status });
    if (!url.startsWith(scope)) return new Response(`net ${url}`);
    if (/\.\w+$/.test(url)) return new Response(`file ${url}`, { headers: { "content-type": "text/javascript" } });
    return new Response(`<script src="/assets/app-${net.live}.js"></script>`, { headers: { "content-type": "text/html" } });
  };
  return { net, caches, handler: createHandler(manifest, { scope, caches, fetch, patience: 30 }) };
}
/** A page load. Bun does not let a test create a request in this mode. */
const visit = (path: string) => ({ url: new URL(path, SITE).href, method: "GET", mode: "navigate", headers: new Headers() }) as Request;
const text = async (r: Promise<Response> | undefined) => (await r)?.text();

describe("the stored Studio", () => {
  it("loads its pages and files without a connection", async () => {
    const { net, handler } = setup();
    await handler.install();
    net.online = false;
    for (const path of ["/", "/?example=pipelines&section=x", "/index.html", "/settings", "/settings/"])
      expect(await text(handler.respond(visit(path)))).toContain("app-1.js");
    expect(await text(handler.respond(new Request(`${SITE}assets/app-1.js`)))).toBe(`file ${SITE}assets/app-1.js`);
  });

  it("says which part works when a page is not stored", async () => {
    const { net, handler } = setup();
    await handler.install();
    net.online = false;
    const response = await handler.respond(visit("/docs/studio"))!;
    expect(response.status).toBe(503);
    expect(await response.text()).toContain("This page needs a connection");
  });

  it("shows a new deploy at once", async () => {
    const { net, handler } = setup();
    await handler.install();
    net.live = 2;
    expect(await text(handler.respond(visit("/")))).toContain("app-2.js");
    // Its files are not this worker's to answer
    expect(handler.respond(new Request(`${SITE}assets/app-2.js`))).toBeUndefined();
  });

  it("answers from storage when the server fails or takes too long", async () => {
    const { net, handler } = setup();
    await handler.install();
    net.live = 2;
    net.status = 502;
    expect(await text(handler.respond(visit("/")))).toContain("app-1.js");
    net.status = 200;
    net.delay = 200;
    expect(await text(handler.respond(visit("/")))).toContain("app-1.js");
    // A page that is not stored is waited for
    expect(await text(handler.respond(visit("/docs")))).toContain("app-2.js");
  });

  it("uses the request the browser started before the worker was up", async () => {
    const { net, handler } = setup();
    expect(await text(handler.respond(visit("/"), Promise.resolve(new Response("early"))))).toBe("early");
    expect(net.asked).toEqual([]);
  });

  it("is not stored from a page of another build", async () => {
    const { net, handler } = setup(build(2));
    net.live = 1;
    await expect(handler.install()).rejects.toThrow("not from this build");
  });

  it("is not stored with a file missing", async () => {
    const { net, handler } = setup();
    net.status = 404;
    await expect(handler.install()).rejects.toThrow("did not load");
  });
});

describe("an update", () => {
  it("takes unchanged files from the last build, then deletes it and nothing else", async () => {
    const first = setup();
    await first.handler.install();
    await first.caches.open("offline-python:/");
    await first.caches.open("offline-studio:/pr-7/:rev1");
    await first.caches.open("somebody-else");
    const next = setup(build(2), first.caches);
    next.net.live = 2;
    await next.handler.install();
    expect(next.net.asked).toContain(`${SITE}assets/app-2.js`);
    expect(next.net.asked).not.toContain(`${SITE}assets/same-1.js`);
    // Its name does not change with its content
    expect(next.net.asked).toContain(`${SITE}favicon.ico`);
    await next.handler.activate();
    expect(await first.caches.keys()).toEqual(["offline-python:/", "offline-studio:/pr-7/:rev1", "somebody-else", "offline-studio:/:rev2"]);
  });

  it("removes everything when a build turns offline use off", async () => {
    const first = setup();
    await first.handler.install();
    await first.caches.open("offline-python:/");
    const last = setup(build(2, { disabled: true }), first.caches);
    await last.handler.install();
    await last.handler.activate();
    expect(await first.caches.keys()).toEqual([]);
    expect(last.handler.respond(visit("/"))).toBeUndefined();
  });
});

describe("Python's files", () => {
  it("tells releases and wheels from the package index, and leaves other hosts alone", () => {
    expect(pythonFile(PYODIDE)).toBe("fixed");
    expect(pythonFile("https://files.pythonhosted.org/packages/ee/c1/pysigma-2.5.0-py3-none-any.whl")).toBe("fixed");
    expect(pythonFile(INDEX)).toBe("index");
    expect(pythonFile("https://raw.githubusercontent.com/mitre/cti/master/x.json")).toBeNull();
    expect(pythonFile("https://cdn.jsdelivr.net/npm/vue")).toBeNull();
  });

  it("come from storage, except an index while there is a connection", async () => {
    const { net, caches, handler } = setup();
    const python = await caches.open("offline-python:/");
    await python.put(PYODIDE, new Response("stored"));
    await python.put(INDEX, new Response("stored"));
    expect(await text(handler.respond(new Request(PYODIDE)))).toBe("stored");
    expect(await text(handler.respond(new Request(INDEX)))).toBe(`net ${INDEX}`);
    net.online = false;
    expect(await text(handler.respond(new Request(INDEX)))).toBe("stored");
  });

  it("does not store anything itself, so turning offline use off lasts", async () => {
    const { caches, handler } = setup();
    await handler.respond(new Request(PYODIDE));
    await handler.respond(new Request(INDEX));
    await handler.respond(visit("/"));
    expect(await caches.keys()).toEqual([]);
  });
});

it("leaves other requests to the browser", () => {
  const { handler } = setup();
  expect(handler.respond(new Request("https://o1.ingest.sentry.io/x", { method: "POST" }))).toBeUndefined();
  expect(handler.respond(new Request(`${SITE}labs/clip.mp4`, { headers: { range: "bytes=0-" } }))).toBeUndefined();
  expect(handler.respond(new Request(`${SITE}sigma-rules-index.json`))).toBeUndefined();
});
