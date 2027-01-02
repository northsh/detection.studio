/** The deploy's custom 404 setting for the storage zone. */
import { describe, expect, it } from "bun:test";
// @ts-expect-error a plain Node script, run by the deploy job without a build
import { CUSTOM_404_PATH, custom404Body, storageZoneNamed } from "../../../scripts/bunny-custom-404.mjs";

describe("bunny custom 404", () => {
  it("points 404 responses at the page the build writes", () => {
    expect(CUSTOM_404_PATH).toBe("/404.html");
    expect(custom404Body()).toEqual({ Custom404FilePath: "/404.html", Rewrite404To200: false });
  });

  it("finds the zone by STORAGE_NAME, not another zone", () => {
    const zones = [
      { Id: 1, Name: "honey-evidence" },
      { Id: 2, Name: "detection-studio" },
    ];
    expect(storageZoneNamed(zones, "detection-studio")?.Id).toBe(2);
    expect(storageZoneNamed(zones, "missing")).toBeUndefined();
  });
});
