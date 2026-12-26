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
let SILENT_FETCH_RETRY_DELAYS_MS;
let getSilentFetchRetryDelay;
let resolveSidebarRoutingRulesCount;
let shouldFetchMihomoRules;
let shouldFetchProxyProviders;
let shouldFetchRuleProviders;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-reopen-fetch-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          SILENT_FETCH_RETRY_DELAYS_MS,
          getSilentFetchRetryDelay,
          resolveSidebarRoutingRulesCount,
          shouldFetchMihomoRules,
          shouldFetchProxyProviders,
          shouldFetchRuleProviders,
        } from "./src/reopenFetchHelpers.ts";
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
  SILENT_FETCH_RETRY_DELAYS_MS = mod.SILENT_FETCH_RETRY_DELAYS_MS;
  getSilentFetchRetryDelay = mod.getSilentFetchRetryDelay;
  resolveSidebarRoutingRulesCount = mod.resolveSidebarRoutingRulesCount;
  shouldFetchMihomoRules = mod.shouldFetchMihomoRules;
  shouldFetchProxyProviders = mod.shouldFetchProxyProviders;
  shouldFetchRuleProviders = mod.shouldFetchRuleProviders;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("reopenFetchHelpers", () => {
  it("exposes bounded backoff retry delays", () => {
    assert.deepEqual(Array.from(SILENT_FETCH_RETRY_DELAYS_MS), [500, 1500, 3000]);
    assert.equal(getSilentFetchRetryDelay(0), 500);
    assert.equal(getSilentFetchRetryDelay(1), 1500);
    assert.equal(getSilentFetchRetryDelay(2), 3000);
    assert.equal(getSilentFetchRetryDelay(3), null);
    assert.equal(getSilentFetchRetryDelay(-1), null);
  });

  it("resolves sidebar routing rules count from loaded list or status fallback", () => {
    assert.equal(
      resolveSidebarRoutingRulesCount({
        loadedRulesCount: 120,
        statusRulesCount: 99,
        mihomoRunning: true,
      }),
      120,
    );
    assert.equal(
      resolveSidebarRoutingRulesCount({
        loadedRulesCount: null,
        statusRulesCount: 99,
        mihomoRunning: true,
      }),
      99,
    );
    assert.equal(
      resolveSidebarRoutingRulesCount({
        loadedRulesCount: null,
        statusRulesCount: 99,
        mihomoRunning: false,
      }),
      null,
    );
    assert.equal(
      resolveSidebarRoutingRulesCount({
        loadedRulesCount: null,
        statusRulesCount: undefined,
        mihomoRunning: true,
      }),
      null,
    );
  });

  it("lazy-loads rules and providers only on their owning pages", () => {
    assert.equal(
      shouldFetchMihomoRules({
        page: "dashboard",
        serviceOffline: false,
        mihomoRunning: true,
      }),
      false,
    );
    assert.equal(
      shouldFetchMihomoRules({
        page: "routing",
        serviceOffline: false,
        mihomoRunning: true,
      }),
      true,
    );
    assert.equal(
      shouldFetchMihomoRules({
        page: "routing",
        serviceOffline: true,
        mihomoRunning: true,
      }),
      false,
    );
    assert.equal(
      shouldFetchMihomoRules({
        page: "routing",
        serviceOffline: false,
        mihomoRunning: false,
      }),
      false,
    );

    assert.equal(shouldFetchProxyProviders({ page: "dashboard", baseToken: "tok" }), false);
    assert.equal(shouldFetchProxyProviders({ page: "proxies", baseToken: "tok" }), true);
    assert.equal(shouldFetchProxyProviders({ page: "proxies", baseToken: null }), false);

    assert.equal(shouldFetchRuleProviders({ page: "dashboard", baseToken: "tok" }), false);
    assert.equal(shouldFetchRuleProviders({ page: "routing", baseToken: "tok" }), true);
    assert.equal(shouldFetchRuleProviders({ page: "routing", baseToken: null }), false);
  });
});
