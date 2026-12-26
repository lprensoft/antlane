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
let isWaitingMihomoSnapForExit;
let shouldSkipDuplicateSilentFetch;
let resolveMissingPageRecoveryTargets;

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
          isWaitingMihomoSnapForExit,
          shouldSkipDuplicateSilentFetch,
          resolveMissingPageRecoveryTargets,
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
  isWaitingMihomoSnapForExit = mod.isWaitingMihomoSnapForExit;
  shouldSkipDuplicateSilentFetch = mod.shouldSkipDuplicateSilentFetch;
  resolveMissingPageRecoveryTargets = mod.resolveMissingPageRecoveryTargets;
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

  it("keeps waitingMihomoSnap true during retry backoff and releases once settled", () => {
    const base = {
      serviceOffline: false,
      mihomoEnabled: true,
      mihomoRunning: true,
      mihomoMode: "rule",
      snapToken: "tok-1",
      currentSnapToken: "tok-1",
      waitingRetry: false,
      runtimeConfigGeneration: 1,
      profilesSettled: true,
    };
    assert.equal(isWaitingMihomoSnapForExit(base), false);
    assert.equal(isWaitingMihomoSnapForExit({ ...base, waitingRetry: true }), true);
    assert.equal(isWaitingMihomoSnapForExit({ ...base, snapToken: "tok-0" }), true);
    assert.equal(
      isWaitingMihomoSnapForExit({ ...base, waitingRetry: true, mihomoMode: "direct" }),
      false,
    );
    assert.equal(
      isWaitingMihomoSnapForExit({ ...base, waitingRetry: true, mihomoRunning: false }),
      false,
    );
  });

  it("deduplicates only matching silent in-flight fetches", () => {
    assert.equal(
      shouldSkipDuplicateSilentFetch({
        silent: true,
        inFlightKey: "tok-1",
        targetKey: "tok-1",
      }),
      true,
    );
    assert.equal(
      shouldSkipDuplicateSilentFetch({
        silent: false,
        inFlightKey: "tok-1",
        targetKey: "tok-1",
      }),
      false,
    );
    assert.equal(
      shouldSkipDuplicateSilentFetch({
        silent: true,
        inFlightKey: "tok-1",
        targetKey: "tok-2",
      }),
      false,
    );
    assert.equal(
      shouldSkipDuplicateSilentFetch({
        silent: true,
        inFlightKey: null,
        targetKey: "tok-1",
      }),
      false,
    );
  });

  it("recovers missing page data without refetching loaded or in-flight resources", () => {
    const base = {
      serviceOffline: false,
      hasStatus: true,
      profilesLoadedOk: false,
      profilesInFlight: false,
      routingTemplatesLoadedOk: false,
      routingTemplatesInFlight: false,
      presetsLoadedOk: false,
      presetsInFlight: false,
      automationLoadedOk: false,
      automationInFlight: false,
    };
    assert.deepEqual(
      resolveMissingPageRecoveryTargets({ ...base, page: "profiles" }),
      { profiles: true, routingTemplates: false, presets: false, automation: false },
    );
    assert.deepEqual(
      resolveMissingPageRecoveryTargets({
        ...base,
        page: "profiles",
        profilesLoadedOk: true,
      }),
      { profiles: false, routingTemplates: false, presets: false, automation: false },
    );
    assert.deepEqual(
      resolveMissingPageRecoveryTargets({
        ...base,
        page: "profiles",
        profilesInFlight: true,
      }),
      { profiles: false, routingTemplates: false, presets: false, automation: false },
    );
    assert.deepEqual(
      resolveMissingPageRecoveryTargets({ ...base, page: "presets" }),
      { profiles: true, routingTemplates: true, presets: true, automation: true },
    );
    assert.deepEqual(
      resolveMissingPageRecoveryTargets({ ...base, page: "routing" }),
      { profiles: false, routingTemplates: true, presets: false, automation: false },
    );
    assert.deepEqual(
      resolveMissingPageRecoveryTargets({ ...base, page: "automation" }),
      { profiles: false, routingTemplates: false, presets: true, automation: true },
    );
    assert.deepEqual(
      resolveMissingPageRecoveryTargets({ ...base, page: "presets", serviceOffline: true }),
      { profiles: false, routingTemplates: false, presets: false, automation: false },
    );
  });
});
