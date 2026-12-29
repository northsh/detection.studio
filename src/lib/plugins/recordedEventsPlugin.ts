/**
 * Writes labs/events/<part>.json: the events of public/labs/techniques grouped
 * by log, so the Studio can run a rule on every recording of its log source
 * without downloading 296 technique files.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Plugin } from "vite";
import { splitEvents } from "../insights/datasets.ts";

const DIR = "labs/events";

export function recordedEventsPlugin(techniquesDir: string): Plugin {
  let ssr = false;
  const files = () => {
    const techniques = readdirSync(techniquesDir)
      .filter((f) => f.endsWith(".json"))
      .sort()
      .map((f) => JSON.parse(readFileSync(join(techniquesDir, f), "utf8")));
    return Object.entries(splitEvents(techniques)).map(([part, data]) => [`${DIR}/${part}.json`, JSON.stringify(data)] as const);
  };
  return {
    name: "recorded-events",
    configResolved(config) {
      ssr = !!config.build.ssr;
    },
    generateBundle() {
      if (ssr) return;
      for (const [fileName, source] of files()) this.emitFile({ type: "asset", fileName, source });
    },
    configureServer(server) {
      let made: Map<string, string> | undefined;
      server.middlewares.use((req, res, next) => {
        const url = (req.url ?? "").split("?")[0].replace(server.config.base.replace(/\/$/, ""), "").slice(1);
        if (!url.startsWith(`${DIR}/`)) return next();
        made ??= new Map(files());
        const body = made.get(url);
        if (!body) return next();
        res.setHeader("Content-Type", "application/json");
        res.end(body);
      });
    },
  };
}
