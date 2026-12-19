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
import { installStaleChunkReload } from "@/lib/staleChunkReload";
import { PAGES, REDIRECTS } from "@/docs/nav";
import CodeBlock from "@/components/docs/CodeBlock.vue";
import CodeGroup from "@/components/docs/CodeGroup.vue";
import Cards from "@/components/docs/Cards.vue";
import Card from "@/components/docs/Card.vue";
import StudioCta from "@/components/docs/StudioCta.vue";
import Steps from "@/components/docs/Steps.vue";
import IngestLagDiagram from "@/components/docs/IngestLagDiagram.vue";
import Flow from "@/components/docs/Flow.vue";
import Base64Explorer from "@/components/docs/explorables/Base64Explorer.vue";
import CidrExplorer from "@/components/docs/explorables/CidrExplorer.vue";
import CorrelationExplorer from "@/components/docs/explorables/CorrelationExplorer.vue";
import PyramidExplorer from "@/components/docs/explorables/PyramidExplorer.vue";
import Screenshot from "@/components/docs/Screenshot.vue";
import References from "@/components/docs/References.vue";
import CoverageExplorer from "@/components/docs/explorables/CoverageExplorer.vue";
import TechniqueIndex from "@/components/docs/TechniqueIndex.vue";
import SiemIcons from "@/components/docs/SiemIcons.vue";
import { defineAsyncComponent } from "vue";

// The editor and converter load with the first docs page that uses them
const LiveDetection = defineAsyncComponent(() => import("@/components/docs/LiveDetection.vue"));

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
    path: "/settings",
    name: "settings",
    component: () => import("@/views/Settings.vue"),
  },
  {
    // One prerendered route per markdown page (src/docs/pages)
    path: "/docs",
    component: () => import("@/views/docs/DocsLayout.vue"),
    meta: { docs: true },
    children: [
      ...PAGES.map((page) => ({ path: page.path, component: page.load, meta: { docs: true } })),
      // Merged pages: send old links to the section that replaced them
      ...Object.entries(REDIRECTS).map(([from, to]) => {
        const [path, hash] = to.split("#");
        return { path: from, redirect: { path: `/docs/${path}`, hash: hash ? `#${hash}` : "" } };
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
      // Tabs opened before a deploy reference chunk files that no longer
      // exist; reload once instead of leaving a broken route.
      installStaleChunkReload(router);

      Sentry.init({
        app,
        dsn: import.meta.env.VITE_SENTRY_DSN,
        // Not from automated browsers: CI runs the browser tests against the
        // production build, and test failures are not user errors.
        enabled: !navigator.webdriver,
        integrations: [
          Sentry.browserTracingIntegration({
            router,
          }),
          Sentry.replayIntegration({
            maskAllText: false,
            blockAllMedia: false,
          }),
          Sentry.feedbackIntegration({
            // Additional SDK configuration goes in here, for example:
            colorScheme: "dark",
          }),
        ],
        // Tracing
        tracesSampleRate: 1.0, //  Capture 100% of the transactions
        // Session Replay
        replaysSessionSampleRate: 0.1, // This sets the sample rate at 10%. You may want to change it to 100% while in development and then sample at a lower rate in production.
        replaysOnErrorSampleRate: 1.0, // If you're not already sampling the entire session, change the sample rate to 100% when sampling sessions where errors occur.
      });
    }

    // Components the docs markdown uses
    app.component("LiveDetection", LiveDetection);
    app.component("CodeBlock", CodeBlock);
    app.component("CodeGroup", CodeGroup);
    app.component("Cards", Cards);
    app.component("Card", Card);
    app.component("Steps", Steps);
    app.component("IngestLagDiagram", IngestLagDiagram);
    app.component("Flow", Flow);
    app.component("StudioCta", StudioCta);
    app.component("CoverageExplorer", CoverageExplorer);
    app.component("TechniqueIndex", TechniqueIndex);
    app.component("SiemIcons", SiemIcons);
    app.component("Base64Explorer", Base64Explorer);
    app.component("CidrExplorer", CidrExplorer);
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
