import { describe, expect, it } from "bun:test";
import { DEFAULT_SIGMA_TARGETS } from "@northsh/pysigma-node/targets";
import { supportedSiems } from "@/types/SIEMs";

// The picker and the output header show these names, so every target needs one
describe("SIEM names", () => {
    it.each([...DEFAULT_SIGMA_TARGETS.keys()])("%s has a display name", (id) => {
        const siem = supportedSiems.find((s) => s.id === id);
        expect(siem?.name).toBeTruthy();
        expect(siem!.name).not.toBe(id);
    });
});
