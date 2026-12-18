import type { PyodideInterface } from "pyodide";
import jqWheel from "./wheels/jq-1.13.0-cp314-cp314-pyemscripten_2026_0_wasm32.whl";
import re2Wheel from "./wheels/google_re2-1.1.20261208-cp314-cp314-pyemscripten_2026_0_wasm32.whl";
import pyyamlWheel from "./wheels/pyyaml-6.0.5-cp314-cp314-pyemscripten_2026_0_wasm32.whl";
import cloudflareWheel from "./wheels/pysigma_backend_cloudflare-0.1.0-py3-none-any.whl";

/**
 * A wheel cross-built for Pyodide and bundled into this package, so installs
 * need neither a C toolchain nor a separate wheel host. See `src/wheels/README.md`.
 */
export interface BundledWheel {
    filename: string;
    bytes: Uint8Array;
}

/** jq 1.13.0 (libjq + Oniguruma): needed by pySigma for JSON field access. */
export const JQ_WHEEL: BundledWheel = {
    filename: "jq-1.13.0-cp314-cp314-pyemscripten_2026_0_wasm32.whl",
    bytes: jqWheel,
};

/** google-re2 1.1.20261208 (RE2 + Abseil): required by pySigma 2.x. */
export const RE2_WHEEL: BundledWheel = {
    filename: "google_re2-1.1.20261208-cp314-cp314-pyemscripten_2026_0_wasm32.whl",
    bytes: re2Wheel,
};

/**
 * PyYAML 6.0.5 with the libyaml C loader. pySigma 2.2+ needs PyYAML >= 6.0.4;
 * Pyodide only ships 6.0.3.
 */
export const PYYAML_WHEEL: BundledWheel = {
    filename: "pyyaml-6.0.5-cp314-cp314-pyemscripten_2026_0_wasm32.whl",
    bytes: pyyamlWheel,
};

/** Every bundled wheel, in install order. */
export const BUNDLED_WHEELS: readonly BundledWheel[] = [PYYAML_WHEEL, JQ_WHEEL, RE2_WHEEL];

/**
 * Pure-Python backends that are not on PyPI yet, keyed by the requirement a
 * target names (see `src/wheels/README.md` for where each wheel comes from). Installing such
 * a requirement installs the bundled wheel instead of asking PyPI.
 */
export const BUNDLED_BACKEND_WHEELS: Readonly<Record<string, BundledWheel>> = {
    "pysigma-backend-cloudflare==0.1.0": {
        filename: "pysigma_backend_cloudflare-0.1.0-py3-none-any.whl",
        bytes: cloudflareWheel,
    },
};

/**
 * Split requirements into bundled backend wheels and requirements for PyPI.
 */
export function resolveBundledRequirements(requirements: readonly string[]): {
    wheels: BundledWheel[];
    requirements: string[];
} {
    const wheels: BundledWheel[] = [];
    const rest: string[] = [];
    for (const requirement of requirements) {
        const wheel = BUNDLED_BACKEND_WHEELS[requirement];
        if (wheel) wheels.push(wheel);
        else rest.push(requirement);
    }
    return { wheels, requirements: rest };
}

/**
 * Install bundled wheels from Pyodide's virtual filesystem, together with any
 * `extra` requirements, in a single micropip call: one dependency resolution
 * and parallel downloads instead of one round per package group.
 */
export async function installBundledWheels(
    pyodide: PyodideInterface,
    wheels: readonly BundledWheel[] = BUNDLED_WHEELS,
    extra: readonly string[] = [],
): Promise<void> {
    const micropip = pyodide.pyimport("micropip");
    const written: string[] = [];
    try {
        for (const wheel of wheels) {
            const path = `/tmp/${wheel.filename}`;
            pyodide.FS.writeFile(path, wheel.bytes);
            written.push(path);
        }
        await micropip.install([...written.map((path) => `emfs:${path}`), ...extra]);
    } finally {
        for (const path of written) pyodide.FS.unlink(path);
        micropip.destroy();
    }
}

/** Install the bundled jq build without requiring a separate asset host. */
export function installJq(pyodide: PyodideInterface): Promise<void> {
    return installBundledWheels(pyodide, [JQ_WHEEL]);
}
