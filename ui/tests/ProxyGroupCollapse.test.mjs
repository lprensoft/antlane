import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const uiRoot = path.resolve(__dirname, "..");
const require = createRequire(path.join(uiRoot, "package.json"));
const esbuild = require("esbuild");

let tmpDir;
let isProxyGroupCollapsed;
let areAllGroupsCollapsed;
let toggleSingleGroupCollapse;
let setAllGroupsCollapsed;
let isInlineProviderVehicle;
let runBoundedProviderUpdates;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-proxy-collapse-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          isProxyGroupCollapsed,
          areAllGroupsCollapsed,
          toggleSingleGroupCollapse,
          setAllGroupsCollapsed,
        } from "./src/proxyGroupCollapse.ts";
        export {
          isInlineProviderVehicle,
          runBoundedProviderUpdates,
        } from "./src/providerHelpers.ts";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    outfile: outFile,
  });

  const mod = require(outFile);
  isProxyGroupCollapsed = mod.isProxyGroupCollapsed;
  areAllGroupsCollapsed = mod.areAllGroupsCollapsed;
  toggleSingleGroupCollapse = mod.toggleSingleGroupCollapse;
  setAllGroupsCollapsed = mod.setAllGroupsCollapsed;
  isInlineProviderVehicle = mod.isInlineProviderVehicle;
  runBoundedProviderUpdates = mod.runBoundedProviderUpdates;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("proxyGroupCollapse helpers", () => {
  it("defaults to expanded when defaultCollapsed is false and respects manual toggle", () => {
    let overrides = {};
    assert.equal(isProxyGroupCollapsed("Proxy", false, overrides, ""), false);
    assert.equal(areAllGroupsCollapsed(["Proxy", "Auto"], false, overrides), false);

    overrides = toggleSingleGroupCollapse(overrides, "Proxy", false);
    assert.equal(isProxyGroupCollapsed("Proxy", false, overrides, ""), true);
    assert.equal(isProxyGroupCollapsed("Auto", false, overrides, ""), false);
    assert.equal(areAllGroupsCollapsed(["Proxy", "Auto"], false, overrides), false);

    overrides = toggleSingleGroupCollapse(overrides, "Proxy", false);
    assert.deepEqual(overrides, {});
    assert.equal(isProxyGroupCollapsed("Proxy", false, overrides, ""), false);
  });

  it("defaults to collapsed when defaultCollapsed is true and expands on click", () => {
    let overrides = {};
    assert.equal(isProxyGroupCollapsed("Proxy", true, overrides, ""), true);
    assert.equal(areAllGroupsCollapsed(["Proxy", "Auto"], true, overrides), true);

    overrides = toggleSingleGroupCollapse(overrides, "Proxy", true);
    assert.equal(isProxyGroupCollapsed("Proxy", true, overrides, ""), false);
    assert.equal(isProxyGroupCollapsed("Auto", true, overrides, ""), true);
    assert.equal(areAllGroupsCollapsed(["Proxy", "Auto"], true, overrides), false);
  });

  it("auto-expands all groups while search query is non-empty without mutating overrides", () => {
    const overrides = { Proxy: true };
    assert.equal(isProxyGroupCollapsed("Proxy", true, overrides, "HK"), false);
    assert.equal(isProxyGroupCollapsed("Auto", true, overrides, "  HK "), false);
    assert.equal(isProxyGroupCollapsed("Proxy", true, overrides, "   "), true);
  });

  it("supports collapse-all and expand-all across visible groups", () => {
    const groups = ["Proxy", "Auto", "Media"];
    let overrides = setAllGroupsCollapsed({}, groups, true, false);
    assert.equal(areAllGroupsCollapsed(groups, false, overrides), true);
    assert.equal(isProxyGroupCollapsed("Media", false, overrides, ""), true);

    overrides = setAllGroupsCollapsed(overrides, groups, false, false);
    assert.deepEqual(overrides, {});
    assert.equal(areAllGroupsCollapsed(groups, false, overrides), false);
    assert.equal(areAllGroupsCollapsed([], true, {}), false);
  });
});

describe("providerHelpers", () => {
  it("detects inline providers case-insensitively", () => {
    assert.equal(isInlineProviderVehicle("Inline"), true);
    assert.equal(isInlineProviderVehicle(" inline "), true);
    assert.equal(isInlineProviderVehicle("HTTP"), false);
    assert.equal(isInlineProviderVehicle("File"), false);
  });

  it("runs bounded concurrent updates and collects per-provider errors", async () => {
    let active = 0;
    let maxActive = 0;
    const result = await runBoundedProviderUpdates(
      ["p1", "p2", "p3", "p4", "p5"],
      async (name) => {
        active += 1;
        maxActive = Math.max(maxActive, active);
        await new Promise((r) => setTimeout(r, 15));
        active -= 1;
        if (name === "p3") {
          throw new Error("network timeout");
        }
      },
      2,
    );

    assert.ok(maxActive <= 2, `expected concurrency <= 2, got ${maxActive}`);
    assert.deepEqual(result.succeeded.sort(), ["p1", "p2", "p4", "p5"]);
    assert.match(result.errors.p3, /network timeout/);
  });
});
