/**
 * Generates sigma-rules-index.json and sigma-rules-facts.json from .sigma-repo.
 * Used in CI, where the Vite plugin leaves the clone and the index to the workflow.
 */
import path from "node:path";
import { writeSigmaIndex } from "../src/lib/plugins/sigmaIndex.ts";

console.log(`Generated sigma-rules-index.json with ${await writeSigmaIndex(path.resolve(".sigma-repo"))} rules.`);
