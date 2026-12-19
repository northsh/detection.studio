import { describe, expect, it, vi } from "bun:test";
import type { EngineStatus } from "./types";

// Stand-in for the real DirectTransport so the test never boots Pyodide. The
// point under test is that the engine module is only loaded on demand.
const created: any[] = [];
vi.mock("./transports/directTransport", () => ({
    DirectTransport: class {
        listener: ((s: EngineStatus) => void) | null = null;
        dispose = vi.fn();
        options: unknown;
        constructor(options: unknown) {
            this.options = options;
            created.push(this);
        }
        addStatusListener(l: (s: EngineStatus) => void) {
            this.listener = l;
            return () => undefined;
        }
        getStatus = vi.fn(async () => ({ ready: true, pyodideReady: true, installedBackends: [] }));
        installBackend = vi.fn(async () => ({ success: true }));
        convert = vi.fn(async () => ({ result: "q", success: true }));
        getAvailablePipelines = vi.fn(async () => ({ success: true, pipelines: ["p"] }));
    },
}));

import { LazyDirectTransport } from "./transports/lazyDirectTransport";

describe("LazyDirectTransport", () => {
    it("loads the engine module on construction and forwards calls once loaded", async () => {
        created.length = 0;
        const transport = new LazyDirectTransport({ preloadTargets: ["loki"] });

        await expect(
            transport.convert({ rule: "r", target: "splunk" }),
        ).resolves.toEqual({ result: "q", success: true });
        await expect(transport.installBackend("splunk")).resolves.toEqual({ success: true });
        await expect(transport.getAvailablePipelines("splunk")).resolves.toMatchObject({
            pipelines: ["p"],
        });

        expect(created).toHaveLength(1);
        expect(created[0].options).toEqual({ preloadTargets: ["loki"] });
    });

    it("reports a not-ready status until the engine reports, then relays updates", async () => {
        const transport = new LazyDirectTransport();
        const listener = vi.fn();
        transport.addStatusListener(listener);
        expect(listener).toHaveBeenLastCalledWith({
            ready: false,
            pyodideReady: false,
            installedBackends: [],
        });

        await transport.getStatus();
        const ready: EngineStatus = { ready: true, pyodideReady: true, installedBackends: ["x"] };
        created.at(-1).listener(ready);
        expect(listener).toHaveBeenLastCalledWith(ready);
    });

    it("disposes the underlying transport even if disposed before it loaded", async () => {
        const transport = new LazyDirectTransport();
        transport.dispose();
        await transport.getStatus();
        expect(created.at(-1).dispose).toHaveBeenCalled();
    });
});
