import type { PyodideInterface } from "pyodide";
import { describe, expect, it, vi } from "vitest";
import {
    BUNDLED_BACKEND_WHEELS,
    BUNDLED_WHEELS,
    installBundledWheels,
    resolveBundledRequirements,
    installJq,
    JQ_WHEEL,
} from "./native-packages";

function runtime() {
    const micropip = { install: vi.fn().mockResolvedValue(undefined), destroy: vi.fn() };
    const pyodide = {
        FS: { writeFile: vi.fn(), unlink: vi.fn() },
        pyimport: vi.fn().mockReturnValue(micropip),
    };
    return { pyodide, micropip };
}

describe("installJq", () => {
    it("installs the bundled wheel from the virtual filesystem and cleans up", async () => {
        const { pyodide, micropip } = runtime();
        await installJq(pyodide as unknown as PyodideInterface);
        const [path, bytes] = pyodide.FS.writeFile.mock.calls[0];
        expect(bytes).toBeInstanceOf(Uint8Array);
        expect(Array.from(bytes.slice(0, 2))).toEqual([0x50, 0x4b]);
        expect(micropip.install).toHaveBeenCalledWith([`emfs:${path}`]);
        expect(path).toBe(`/tmp/${JQ_WHEEL.filename}`);
        expect(pyodide.FS.unlink).toHaveBeenCalledWith(path);
        expect(micropip.destroy).toHaveBeenCalledOnce();
    });

    it("removes the wheel and releases the Python proxy if installation fails", async () => {
        const { pyodide, micropip } = runtime();
        const error = new Error("incompatible wheel");
        micropip.install.mockRejectedValue(error);
        await expect(installJq(pyodide as unknown as PyodideInterface)).rejects.toThrow(error);
        expect(pyodide.FS.unlink).toHaveBeenCalledOnce();
        expect(micropip.destroy).toHaveBeenCalledOnce();
    });

    it("releases the Python proxy if writing the wheel fails", async () => {
        const { pyodide, micropip } = runtime();
        pyodide.FS.writeFile.mockImplementation(() => {
            throw new Error("write failed");
        });
        await expect(installJq(pyodide as unknown as PyodideInterface)).rejects.toThrow(
            "write failed",
        );
        expect(micropip.install).not.toHaveBeenCalled();
        expect(pyodide.FS.unlink).not.toHaveBeenCalled();
        expect(micropip.destroy).toHaveBeenCalledOnce();
    });
});

describe("installBundledWheels", () => {
    it("bundles real wheels for jq, google-re2 and PyYAML built for the Pyodide ABI", () => {
        expect(BUNDLED_WHEELS.map((w) => w.filename.split("-")[0])).toEqual([
            "pyyaml",
            "jq",
            "google_re2",
        ]);
        for (const wheel of BUNDLED_WHEELS) {
            expect(wheel.filename).toMatch(/-cp314-cp314-pyemscripten_2026_0_wasm32\.whl$/);
            // Zip local-file-header magic: a real archive, not a placeholder.
            expect(Array.from(wheel.bytes.slice(0, 4))).toEqual([0x50, 0x4b, 0x03, 0x04]);
        }
    });

    it("installs every wheel in a single micropip resolution and removes all temp files", async () => {
        const { pyodide, micropip } = runtime();
        await installBundledWheels(pyodide as unknown as PyodideInterface);

        const paths = BUNDLED_WHEELS.map((w) => `/tmp/${w.filename}`);
        expect(pyodide.FS.writeFile.mock.calls.map(([p]) => p)).toEqual(paths);
        expect(micropip.install).toHaveBeenCalledOnce();
        expect(micropip.install).toHaveBeenCalledWith(paths.map((p) => `emfs:${p}`));
        expect(pyodide.FS.unlink.mock.calls.map(([p]) => p)).toEqual(paths);
        expect(micropip.destroy).toHaveBeenCalledOnce();
    });

    it("only unlinks the wheels that were written when a write fails midway", async () => {
        const { pyodide, micropip } = runtime();
        pyodide.FS.writeFile
            .mockImplementationOnce(() => undefined)
            .mockImplementationOnce(() => {
                throw new Error("disk full");
            });
        await expect(installBundledWheels(pyodide as unknown as PyodideInterface)).rejects.toThrow(
            "disk full",
        );
        expect(pyodide.FS.unlink).toHaveBeenCalledTimes(1);
        expect(micropip.install).not.toHaveBeenCalled();
        expect(micropip.destroy).toHaveBeenCalledOnce();
    });
});

describe("bundled backend wheels", () => {
    it("bundles a pure-Python wheel for each in-repo backend", () => {
        for (const [requirement, wheel] of Object.entries(BUNDLED_BACKEND_WHEELS)) {
            const [name, version] = requirement.split("==");
            expect(wheel.filename).toBe(`${name.replaceAll("-", "_")}-${version}-py3-none-any.whl`);
            expect(Array.from(wheel.bytes.slice(0, 4))).toEqual([0x50, 0x4b, 0x03, 0x04]);
        }
    });

    it("installs bundled requirements from their wheel and the rest from PyPI", () => {
        const { wheels, requirements } = resolveBundledRequirements([
            "pysigma-backend-splunk==3.2.0",
            "pysigma-backend-cloudflare==0.1.0",
        ]);
        expect(wheels.map((w) => w.filename)).toEqual([
            "pysigma_backend_cloudflare-0.1.0-py3-none-any.whl",
        ]);
        expect(requirements).toEqual(["pysigma-backend-splunk==3.2.0"]);
    });

    it("leaves other versions of a bundled backend to PyPI", () => {
        expect(resolveBundledRequirements(["pysigma-backend-cloudflare==9.9.9"])).toEqual({
            wheels: [],
            requirements: ["pysigma-backend-cloudflare==9.9.9"],
        });
    });
});
