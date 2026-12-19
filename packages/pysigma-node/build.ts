// Builds dist/ with Bun's bundler: ESM (with .d.ts) and CJS for each entry.
import { copyFile, rm } from "node:fs/promises";

const shared = {
    entrypoints: [
        "src/index.ts",
        "src/core.ts",
        "src/worker.ts",
        // Registry only: lets UIs read targets without bundling the engine/wheels.
        "src/targets.ts",
    ],
    outdir: "dist",
    target: "browser",
    sourcemap: "linked",
    // pyodide is a peer dependency and must never be bundled.
    external: ["pyodide"],
    // The .py file stays the single source of truth in src/; the string and
    // the wheel bytes only appear in dist/.
    loader: { ".py": "text", ".whl": "binary" },
} as const;

await rm("dist", { recursive: true, force: true });

for (const config of [
    // A library must not inject <link rel=modulepreload> code into its chunks.
    { ...shared, format: "esm", splitting: true, modulePreload: false, dts: true },
    { ...shared, format: "cjs", naming: { entry: "[name].cjs" } },
] as const) {
    const result = await Bun.build(config as Parameters<typeof Bun.build>[0]);
    if (!result.success) {
        for (const log of result.logs) console.error(log);
        process.exit(1);
    }
}

await copyFile("src/wheels/LICENSES.txt", "dist/JQ-LICENSES.txt");
await copyFile("src/wheels/LICENSES-re2-pyyaml.txt", "dist/RE2-PYYAML-LICENSES.txt");
