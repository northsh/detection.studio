import "./assets/index.css";
import App from "./App.vue";

import { createPinia } from "pinia";
import { PiniaColada } from "@pinia/colada";
import piniaPluginPersistedState from "pinia-plugin-persistedstate";
import { PiniaUndo } from "pinia-undo";

// Import stores
import { useSigmaRulesStore } from "./stores/SigmaBrowserStore.ts";
import { useSettingsStore } from "./stores/SettingsStore.ts";

import "@fontsource-variable/dm-sans/index.css";

import { ViteSSG } from "vite-ssg";
import * as Sentry from "@sentry/vue";
import { installStaleChunkReload, isReloadingForStaleChunk } from "@/lib/staleChunkReload";
import { PAGES, REDIRECTS } from "@/docs/nav";
import CodeBlock from "@/components/docs/CodeBlock.vue";
import CodeGroup from "@/components/docs/CodeGroup.vue";
import Cards from "@/components/docs/Cards.vue";
import Card from "@/components/docs/Card.vue";
import StudioCta from "@/components/docs/StudioCta.vue";
import Steps from "@/components/docs/Steps.vue";
import { createDiagrams } from "@northsh/diagrams";
import { docsIcon } from "@/docs/icons";
import Screenshot from "@/components/docs/Screenshot.vue";
import References from "@/components/docs/References.vue";
import Term from "@/components/docs/Term.vue";
import SiemIcons from "@/components/docs/SiemIcons.vue";
import DocsChangelog from "@/components/docs/DocsChangelog.vue";
import { defineAsyncComponent } from "vue";

// The editor and converter load with the first docs page that uses them
const LiveDetection = defineAsyncComponent(() => import("@/components/docs/LiveDetection.vue"));

// Diagrams and explorables used by a few pages each: their own chunks
const IngestLagDiagram = defineAsyncComponent(() => import("@/components/docs/IngestLagDiagram.vue"));
const Base64Explorer = defineAsyncComponent(() => import("@/components/docs/explorables/Base64Explorer.vue"));
const CidrExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/CidrExplorer.vue"));
const AccessMaskExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/AccessMaskExplorer.vue"));
const CommandLineExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/CommandLineExplorer.vue"));
const ProcessTreeExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/ProcessTreeExplorer.vue"));
const ScheduleExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/ScheduleExplorer.vue"));
const SprayShapeExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/SprayShapeExplorer.vue"));
const RiskExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/RiskExplorer.vue"));
const LokiLabelExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/LokiLabelExplorer.vue"));
const CorrelationExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/CorrelationExplorer.vue"));
const PyramidExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/PyramidExplorer.vue"));
const DocsMap = defineAsyncComponent(() => import("@/components/docs/DocsMap.vue"));
const TechniqueIndex = defineAsyncComponent(() => import("@/components/docs/TechniqueIndex.vue"));
const ThreeCirclesExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/ThreeCirclesExplorer.vue"));
const CoverageExplorer = defineAsyncComponent(() => import("@/components/docs/explorables/CoverageExplorer.vue"));
const LabsLogOrder = defineAsyncComponent(() => import("@/components/docs/explorables/LabsLogOrder.vue"));
const LabsVolumes = defineAsyncComponent(() => import("@/components/docs/explorables/LabsVolumes.vue"));
const LabsTactics = defineAsyncComponent(() => import("@/components/docs/explorables/LabsTactics.vue"));
const LabsSysmon = defineAsyncComponent(() => import("@/components/docs/explorables/LabsSysmon.vue"));
const LabsSensors = defineAsyncComponent(() => import("@/components/docs/explorables/LabsSensors.vue"));
const LabsEngines = defineAsyncComponent(() => import("@/components/docs/explorables/LabsEngines.vue"));
const LabsRun = defineAsyncComponent(() => import("@/components/docs/explorables/LabsRun.vue"));

const routes = [
  {
    path: "/",
    name: "studio",
    component: () => import("@/views/Studio.vue"),
  },
  {
    path: "/browser",
    name: "browser",
    component: () => import("@/views/RulesBrowser.vue"),
    // Add query parameters to allow sharing specific rules
    props: (route: any) => ({
      ruleId: route.query.ruleId || null,
    }),
  },
  {
    // Recordings of Atomic Red Team tests (public/labs, written by scripts/import-labs.py)
    path: "/labs",
    name: "labs",
    component: () => import("@/views/Labs.vue"),
  },
  {
    // One page for every recording (?test=T1059.003-4): the site is static, so an unknown path would not load
    path: "/labs/replay",
    name: "labs-replay",
    component: () => import("@/views/LabsReplay.vue"),
  },
  {
    // The lab page moved into the Studio (tests and VM definitions are workspace files)
    path: "/lab",
    redirect: "/",
  },
  {
    path: "/settings",
    name: "settings",
    component: () => import("@/views/Settings.vue"),
  },
  {
    // The custom 404 page, served by Bunny for missing files and by the router for unknown paths
    path: "/404",
    component: () => import("@/views/docs/DocsLayout.vue"),
    meta: { docs: true, notFound: true },
    children: [{ path: "", component: () => import("@/views/docs/NotFound.vue") }],
  },
  {
    path: "/:pathMatch(.*)*",
    component: () => import("@/views/docs/DocsLayout.vue"),
    meta: { docs: true, notFound: true },
    children: [{ path: "", component: () => import("@/views/docs/NotFound.vue") }],
  },
  {
    // One prerendered route per markdown page (src/docs/pages)
    path: "/docs",
    component: () => import("@/views/docs/DocsLayout.vue"),
    meta: { docs: true },
    children: [
      ...PAGES.map((page) => ({ path: page.path, component: page.load, meta: { docs: true } })),
      // Merged pages: send old links to the section that replaced them
      ...Object.entries(REDIRECTS)
        .filter(([from]) => !from.includes("#"))
        .map(([from, to]) => {
          const [path, hash] = to.split("#");
          return {
            path: from,
            // A moved section has its own entry ("old#anchor"); any other anchor on the old link wins over the default
            redirect: (route: { hash: string }) => {
              const exact = REDIRECTS[`${from}${route.hash}`];
              if (exact) {
                const [p, h] = exact.split("#");
                return { path: p ? `/docs/${p}` : "/docs", hash: h ? `#${h}` : "" };
              }
              return { path: path ? `/docs/${path}` : "/docs", hash: route.hash || (hash ? `#${hash}` : "") };
            },
          };
        }),
    ],
  },
];

export const createApp = ViteSSG(
  // the root component
  App,
  // vue-router options
  {
    routes,
    base: import.meta.env.BASE_URL,
    // Docs anchors and page changes: land on the heading below the sticky header
    scrollBehavior(to, _from, saved) {
      if (saved) return saved;
      if (to.hash) return { el: to.hash, top: 72, behavior: "smooth" };
      return { top: 0 };
    },
  },
  // function to have custom setups
  ({ app, router, isClient }) => {
    // Initialize Sentry for error tracking and performance monitoring
    if (isClient) {
      // Older iOS versions pinch in spite of touch-action. A trackpad's gesture is left alone
      if (matchMedia("(pointer: coarse)").matches) document.addEventListener("gesturestart", (e) => e.preventDefault(), { passive: false });
      // Tabs opened before a deploy reference chunk files that no longer
      // exist; reload once instead of leaving a broken route.
      installStaleChunkReload(router);

      Sentry.init({
        app,
        dsn: import.meta.env.VITE_SENTRY_DSN,
        // Not from automated browsers: CI runs the browser tests against the
        // production build, and test failures are not user errors.
        enabled: !navigator.webdriver,
        // A tab from before a deploy reloads itself: what fails until then is not a bug
        beforeSend: (event) => (isReloadingForStaleChunk() ? null : event),
        integrations: [
          Sentry.browserTracingIntegration({
            router,
          }),
          // Replay and Feedback load once the page is idle (see below)
        ],
        // Tracing
        tracesSampleRate: 1.0, //  Capture 100% of the transactions
        // Session Replay
        replaysSessionSampleRate: 0.1, // This sets the sample rate at 10%. You may want to change it to 100% while in development and then sample at a lower rate in production.
        replaysOnErrorSampleRate: 1.0, // If you're not already sampling the entire session, change the sample rate to 100% when sampling sessions where errors occur.
      });

      // Keep Replay and Feedback out of the entry chunk: add them after first paint
      if (!navigator.webdriver) {
        const idle = window.requestIdleCallback ?? ((cb: () => void) => setTimeout(cb, 1500));
        idle(() => {
          import("@/lib/sentryLazy").then((m) => m.addDeferredIntegrations()).catch(() => {});
        });
      }
    }

    // Components the docs markdown uses
    app.component("LiveDetection", LiveDetection);
    app.component("CodeBlock", CodeBlock);
    app.component("CodeGroup", CodeGroup);
    app.component("Cards", Cards);
    app.component("Card", Card);
    app.component("Steps", Steps);
    app.component("IngestLagDiagram", IngestLagDiagram);
    app.use(createDiagrams({ icon: docsIcon }));
    app.component("DocsChangelog", DocsChangelog);
    app.component("StudioCta", StudioCta);
    app.component("CoverageExplorer", CoverageExplorer);
    app.component("LabsLogOrder", LabsLogOrder);
    app.component("LabsVolumes", LabsVolumes);
    app.component("LabsTactics", LabsTactics);
    app.component("LabsSysmon", LabsSysmon);
    app.component("LabsSensors", LabsSensors);
    app.component("LabsEngines", LabsEngines);
    app.component("LabsRun", LabsRun);
    app.component("DocsMap", DocsMap);
    app.component("TechniqueIndex", TechniqueIndex);
    app.component("ThreeCirclesExplorer", ThreeCirclesExplorer);
    app.component("SiemIcons", SiemIcons);
    app.component("Term", Term);
    app.component("Base64Explorer", Base64Explorer);
    app.component("CidrExplorer", CidrExplorer);
    app.component("AccessMaskExplorer", AccessMaskExplorer);
    app.component("CommandLineExplorer", CommandLineExplorer);
    app.component("ProcessTreeExplorer", ProcessTreeExplorer);
    app.component("ScheduleExplorer", ScheduleExplorer);
    app.component("SprayShapeExplorer", SprayShapeExplorer);
    app.component("RiskExplorer", RiskExplorer);
    app.component("LokiLabelExplorer", LokiLabelExplorer);
    app.component("CorrelationExplorer", CorrelationExplorer);
    app.component("PyramidExplorer", PyramidExplorer);
    app.component("Screenshot", Screenshot);
    app.component("References", References);

    let pinia = createPinia();

    pinia = pinia.use(PiniaUndo).use(piniaPluginPersistedState);
    // Initialize stores
    app.use(pinia).use(PiniaColada, {});
    useSigmaRulesStore(pinia);
    useSettingsStore(pinia);
  },
);
