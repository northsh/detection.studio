/// <reference lib="webworker" />
/**
 * The service worker, built into /sw.js by src/lib/plugins/offline.ts after
 * the site, when the names of all files are known.
 */
import { createHandler } from "./handler";
import type { OfflineManifest } from "./manifest";

declare const __OFFLINE__: OfflineManifest;
const worker = self as unknown as ServiceWorkerGlobalScope;

const handler = createHandler(__OFFLINE__, { scope: worker.registration.scope, caches, fetch: (input, init) => fetch(input, init) });

worker.addEventListener("install", (event) => event.waitUntil(handler.install().then(() => worker.skipWaiting())));

worker.addEventListener("activate", (event) =>
  event.waitUntil(
    (async () => {
      await handler.activate();
      if (__OFFLINE__.disabled) return void (await worker.registration.unregister());
      // The page's request starts while this worker does
      await worker.registration.navigationPreload?.enable();
      await worker.clients.claim();
    })(),
  ),
);

worker.addEventListener("fetch", (event) => {
  const response = handler.respond(event.request, event.preloadResponse as Promise<Response | undefined>);
  if (response) event.respondWith(response);
});
