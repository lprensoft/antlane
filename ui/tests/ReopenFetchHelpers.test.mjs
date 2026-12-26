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
let buildMihomoSnapToken;
let buildMihomoSnapContextKey;
let canCacheExitProbeForMihomo;
let createProxiesSnapshotLifecycle;
let resolveProxiesPanelViewState;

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
          buildMihomoSnapToken,
          buildMihomoSnapContextKey,
          canCacheExitProbeForMihomo,
          createProxiesSnapshotLifecycle,
          resolveProxiesPanelViewState,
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
  buildMihomoSnapToken = mod.buildMihomoSnapToken;
  buildMihomoSnapContextKey = mod.buildMihomoSnapContextKey;
  canCacheExitProbeForMihomo = mod.canCacheExitProbeForMihomo;
  createProxiesSnapshotLifecycle = mod.createProxiesSnapshotLifecycle;
  resolveProxiesPanelViewState = mod.resolveProxiesPanelViewState;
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

  it("includes preset id and revision in buildMihomoSnapToken", () => {
    const tokenA = buildMihomoSnapToken({
      activePresetId: "preset-a",
      presetsRevision: 1,
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 5,
      mode: "rule",
    });
    const tokenB = buildMihomoSnapToken({
      activePresetId: "preset-b",
      presetsRevision: 2,
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 5,
      mode: "rule",
    });
    assert.notEqual(tokenA, tokenB);
    assert.equal(
      shouldSkipDuplicateSilentFetch({
        silent: true,
        force: true,
        inFlightKey: tokenA,
        targetKey: tokenA,
      }),
      false,
    );
  });
});

function createFakeScheduler() {
  let now = 0;
  let nextId = 1;
  const timers = new Map();
  return {
    getNow: () => now,
    scheduleTimer(fn, delayMs) {
      const id = nextId++;
      timers.set(id, { at: now + delayMs, fn });
      return id;
    },
    clearTimer(id) {
      timers.delete(id);
    },
    async advanceTo(targetMs) {
      while (true) {
        let earliestId = null;
        let earliestAt = Infinity;
        for (const [id, entry] of timers.entries()) {
          if (entry.at <= targetMs && entry.at < earliestAt) {
            earliestAt = entry.at;
            earliestId = id;
          }
        }
        if (earliestId === null) break;
        const entry = timers.get(earliestId);
        timers.delete(earliestId);
        now = entry.at;
        entry.fn();
        // Flush microtasks so async refresh settles before next timer fires
        for (let i = 0; i < 8; i++) {
          await Promise.resolve();
        }
      }
      now = targetMs;
    },
  };
}

describe("proxiesSnapshotLifecycle", () => {
  it("stops retrying after 3 bounded attempts on proxies page without infinite loop", async () => {
    const scheduler = createFakeScheduler();
    const callTimes = [];
    const state = {
      page: "proxies",
      serviceOffline: false,
      mihomoRunning: true,
      currentSnapToken: buildMihomoSnapToken({
        activePresetId: "A",
        presetsRevision: 1,
        activeProfileId: "p1",
        mode: "rule",
      }),
    };
    let snap = null;
    let snapToken = null;
    let settledToken = null;
    let loading = false;
    let waitingRetry = false;

    const lifecycle = createProxiesSnapshotLifecycle({
      fetchProxies: async () => {
        callTimes.push(scheduler.getNow());
        throw new Error("pipe busy");
      },
      scheduleTimer: scheduler.scheduleTimer,
      clearTimer: scheduler.clearTimer,
      getState: () => state,
      onSnap: (s) => {
        snap = s;
      },
      onSnapToken: (t) => {
        snapToken = t;
      },
      onSettledToken: (t) => {
        settledToken = t;
      },
      onLoading: (l) => {
        loading = l;
      },
      onWaitingRetry: (w) => {
        waitingRetry = w;
      },
    });

    await lifecycle.refresh(true, state.currentSnapToken);
    assert.deepEqual(callTimes, [0]);
    assert.equal(waitingRetry, true);
    assert.equal(snap, null);
    assert.equal(snapToken, null);
    assert.equal(settledToken, null);

    // During backoff, exit probe must stay blocked.
    await scheduler.advanceTo(350);
    assert.equal(
      isWaitingMihomoSnapForExit({
        serviceOffline: false,
        mihomoEnabled: true,
        mihomoRunning: true,
        mihomoMode: "rule",
        snapToken,
        settledToken,
        currentSnapToken: state.currentSnapToken,
        waitingRetry,
        runtimeConfigGeneration: 1,
        profilesSettled: true,
      }),
      true,
    );

    // Advance well past all retries (500, 2000, 5000ms) -> must stop at 4 total calls.
    await scheduler.advanceTo(20_000);
    assert.deepEqual(callTimes, [0, 500, 2000, 5000]);
    assert.equal(waitingRetry, false);
    assert.equal(loading, false);
    assert.equal(snapToken, null);
    assert.equal(settledToken, state.currentSnapToken);

    // Re-entering proxies page resets budget and tries again once.
    state.page = "dashboard";
    lifecycle.ensureOnProxiesPage();
    assert.equal(callTimes.length, 4);
    state.page = "proxies";
    lifecycle.ensureOnProxiesPage();
    for (let i = 0; i < 8; i++) await Promise.resolve();
    assert.equal(callTimes.length, 5);
    lifecycle.dispose();
  });

  it("deduplicates initial and proxies-page entry calls on direct reopen", async () => {
    const scheduler = createFakeScheduler();
    let calls = 0;
    let resolveFetch;
    const state = {
      page: "proxies",
      serviceOffline: false,
      mihomoRunning: true,
      currentSnapToken: buildMihomoSnapToken({ activePresetId: "A", presetsRevision: 1 }),
    };
    const lifecycle = createProxiesSnapshotLifecycle({
      fetchProxies: () => {
        calls += 1;
        return new Promise((r) => {
          resolveFetch = r;
        });
      },
      scheduleTimer: scheduler.scheduleTimer,
      clearTimer: scheduler.clearTimer,
      getState: () => state,
      onSnap: () => {},
      onSnapToken: () => {},
      onLoading: () => {},
      onWaitingRetry: () => {},
    });

    const p = lifecycle.refresh(true, state.currentSnapToken);
    lifecycle.ensureOnProxiesPage();
    assert.equal(calls, 1);
    resolveFetch({ mode: "rule", groups: [], nodes: {} });
    await p;
    lifecycle.dispose();
  });

  it("supersedes in-flight preset A request when switching to same-mode preset B", async () => {
    const scheduler = createFakeScheduler();
    const pending = [];
    let snap = null;
    const tokenA = buildMihomoSnapToken({
      activePresetId: "preset-A",
      presetsRevision: 1,
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 10,
      mode: "rule",
    });
    const tokenB = buildMihomoSnapToken({
      activePresetId: "preset-B",
      presetsRevision: 2,
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 10,
      mode: "rule",
    });
    const state = {
      page: "proxies",
      serviceOffline: false,
      mihomoRunning: true,
      currentSnapToken: tokenA,
    };
    const lifecycle = createProxiesSnapshotLifecycle({
      fetchProxies: () =>
        new Promise((resolve) => {
          pending.push(resolve);
        }),
      scheduleTimer: scheduler.scheduleTimer,
      clearTimer: scheduler.clearTimer,
      getState: () => state,
      onSnap: (s) => {
        snap = s;
      },
      onSnapToken: () => {},
      onLoading: () => {},
      onWaitingRetry: () => {},
    });

    const pA = lifecycle.refresh(true, tokenA);
    state.currentSnapToken = tokenB;
    const pB = lifecycle.refresh(true, tokenB);
    assert.equal(pending.length, 2);

    // Resolve B first, then stale A arrives later.
    pending[1]({ label: "PresetB" });
    await pB;
    assert.deepEqual(snap, { label: "PresetB" });

    pending[0]({ label: "PresetA-Stale" });
    await pA;
    assert.deepEqual(snap, { label: "PresetB" });
    lifecycle.dispose();
  });

  it("preserves same-token snapshot on manual refresh transient failure, reports error, and recovers via bounded retry", async () => {
    const scheduler = createFakeScheduler();
    const token = buildMihomoSnapToken({
      activePresetId: "preset-A",
      presetsRevision: 1,
      activeProfileId: "prof-1",
      mode: "rule",
    });
    const state = {
      page: "proxies",
      serviceOffline: false,
      mihomoRunning: true,
      currentSnapToken: token,
    };
    const snapCalls = [];
    const errors = [];
    let clearErrorCount = 0;
    let attempt = 0;
    const callTimes = [];

    const lifecycle = createProxiesSnapshotLifecycle({
      fetchProxies: async () => {
        callTimes.push(scheduler.getNow());
        attempt += 1;
        if (attempt === 2) {
          throw new Error("transient ipc error");
        }
        return { label: attempt === 1 ? "Initial" : "Recovered" };
      },
      scheduleTimer: scheduler.scheduleTimer,
      clearTimer: scheduler.clearTimer,
      getState: () => state,
      onSnap: (s) => {
        snapCalls.push(s);
      },
      onSnapToken: () => {},
      onLoading: () => {},
      onWaitingRetry: () => {},
      onError: (err) => {
        errors.push(String(err));
      },
      onClearError: () => {
        clearErrorCount += 1;
      },
    });

    // Load initial valid snapshot.
    await lifecycle.refresh(true, token);
    assert.deepEqual(snapCalls, [{ label: "Initial" }]);

    // Manual refresh fails transiently; existing snapshot must NOT be cleared.
    // External error banner must NOT be cleared before an error was reported by lifecycle.
    await lifecycle.refresh(false, token);
    assert.equal(clearErrorCount, 0);
    assert.equal(errors.length, 1);
    assert.match(errors[0], /transient ipc error/);
    assert.deepEqual(snapCalls, [{ label: "Initial" }]);
    assert.equal(lifecycle.isWaitingRetry(), true);

    // Retry at 500ms succeeds, updates snapshot, and clears lifecycle-reported error.
    await scheduler.advanceTo(500);
    assert.deepEqual(callTimes, [0, 0, 500]);
    assert.deepEqual(snapCalls, [{ label: "Initial" }, { label: "Recovered" }]);
    assert.equal(clearErrorCount, 1);
    assert.equal(lifecycle.isWaitingRetry(), false);
    lifecycle.dispose();
  });

  it("preserves same-token snapshot on manual refresh persistent failure and stops after 3 bounded retries", async () => {
    const scheduler = createFakeScheduler();
    const token = buildMihomoSnapToken({
      activePresetId: "preset-A",
      presetsRevision: 1,
      activeProfileId: "prof-1",
      mode: "rule",
    });
    const state = {
      page: "proxies",
      serviceOffline: false,
      mihomoRunning: true,
      currentSnapToken: token,
    };
    let snap = null;
    const snapCalls = [];
    const errors = [];
    const callTimes = [];
    let shouldFail = false;

    const lifecycle = createProxiesSnapshotLifecycle({
      fetchProxies: async () => {
        callTimes.push(scheduler.getNow());
        if (shouldFail) {
          throw new Error("persistent ipc error");
        }
        return { label: "ValidSnap" };
      },
      scheduleTimer: scheduler.scheduleTimer,
      clearTimer: scheduler.clearTimer,
      getState: () => state,
      onSnap: (s) => {
        snap = s;
        snapCalls.push(s);
      },
      onSnapToken: () => {},
      onLoading: () => {},
      onWaitingRetry: () => {},
      onError: (err) => {
        errors.push(String(err));
      },
    });

    await lifecycle.refresh(true, token);
    assert.deepEqual(snap, { label: "ValidSnap" });

    shouldFail = true;
    callTimes.length = 0;
    await lifecycle.refresh(false, token);
    await scheduler.advanceTo(20_000);

    // Must stop after 1 initial + 3 bounded retries (0, 500, 2000, 5000).
    assert.deepEqual(callTimes, [0, 500, 2000, 5000]);
    assert.equal(errors.length, 1);
    assert.deepEqual(snap, { label: "ValidSnap" });
    assert.deepEqual(snapCalls, [{ label: "ValidSnap" }]);
    assert.equal(lifecycle.isWaitingRetry(), false);
    lifecycle.dispose();
  });

  it("hides stale preset A snapshot during preset B load and transient failure until B recovers", async () => {
    const scheduler = createFakeScheduler();
    const tokenA = buildMihomoSnapToken({
      activePresetId: "preset-A",
      presetsRevision: 1,
      activeProfileId: "prof-1",
      mode: "rule",
    });
    const tokenB = buildMihomoSnapToken({
      activePresetId: "preset-B",
      presetsRevision: 2,
      activeProfileId: "prof-1",
      mode: "rule",
    });
    const contextA = buildMihomoSnapContextKey({
      activePresetId: "preset-A",
      activeProfileId: "prof-1",
      mode: "rule",
    });
    const contextB = buildMihomoSnapContextKey({
      activePresetId: "preset-B",
      activeProfileId: "prof-1",
      mode: "rule",
    });
    const state = {
      page: "proxies",
      serviceOffline: false,
      mihomoRunning: true,
      currentSnapToken: tokenA,
      currentContextKey: contextA,
    };
    let snap = null;
    let snapToken = null;
    let snapContextKey = null;
    let loading = false;
    let waitingRetry = false;
    let resolveB;
    let bAttempts = 0;

    const lifecycle = createProxiesSnapshotLifecycle({
      fetchProxies: async () => {
        if (state.currentSnapToken === tokenA) {
          return { label: "PresetA" };
        }
        bAttempts += 1;
        if (bAttempts === 1) {
          return new Promise((_, reject) => {
            resolveB = () => reject(new Error("preset B temp error"));
          });
        }
        return { label: "PresetB" };
      },
      scheduleTimer: scheduler.scheduleTimer,
      clearTimer: scheduler.clearTimer,
      getState: () => state,
      onSnap: (s) => {
        snap = s;
      },
      onSnapToken: (t) => {
        snapToken = t;
      },
      onSnapContextKey: (k) => {
        snapContextKey = k;
      },
      onLoading: (l) => {
        loading = l;
      },
      onWaitingRetry: (w) => {
        waitingRetry = w;
      },
    });

    await lifecycle.refresh(true, tokenA);
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        snapContextKey,
        currentSnapToken: tokenA,
        currentContextKey: contextA,
        loading,
        waitingRetry,
      }),
      {
        snapshot: { label: "PresetA" },
        loading: false,
        stale: false,
        contextStale: false,
      },
    );

    // Switch to preset B while B's /proxies request is pending.
    state.currentSnapToken = tokenB;
    state.currentContextKey = contextB;
    const pB = lifecycle.refresh(true, tokenB);
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        snapContextKey,
        currentSnapToken: tokenB,
        currentContextKey: contextB,
        loading,
        waitingRetry,
      }),
      { snapshot: null, loading: true, stale: true, contextStale: true },
    );

    // When B's first fetch fails transiently, stale A snapshot must be cleared (not preserved across token change).
    resolveB();
    await pB;
    assert.equal(snap, null);
    assert.equal(snapToken, null);
    assert.equal(waitingRetry, true);
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        snapContextKey,
        currentSnapToken: tokenB,
        currentContextKey: contextB,
        loading,
        waitingRetry,
      }),
      { snapshot: null, loading: true, stale: true, contextStale: true },
    );

    // Retry at 500ms recovers preset B.
    await scheduler.advanceTo(500);
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        snapContextKey,
        currentSnapToken: tokenB,
        currentContextKey: contextB,
        loading,
        waitingRetry,
      }),
      {
        snapshot: { label: "PresetB" },
        loading: false,
        stale: false,
        contextStale: false,
      },
    );
    lifecycle.dispose();
  });

  it("keeps node list mounted during same-context presets_revision bump and preserves snapshot on transient failure", async () => {
    const scheduler = createFakeScheduler();
    const tokenRev1 = buildMihomoSnapToken({
      activePresetId: "preset-A",
      presetsRevision: 1,
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 5,
      mode: "rule",
    });
    const tokenRev2 = buildMihomoSnapToken({
      activePresetId: "preset-A",
      presetsRevision: 2,
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 5,
      mode: "rule",
    });
    const contextA = buildMihomoSnapContextKey({
      activePresetId: "preset-A",
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 5,
      mode: "rule",
    });
    assert.notEqual(tokenRev1, tokenRev2);

    const state = {
      page: "proxies",
      serviceOffline: false,
      mihomoRunning: true,
      currentSnapToken: tokenRev1,
      currentContextKey: contextA,
    };
    let snap = null;
    let snapToken = null;
    let snapContextKey = null;
    let loading = false;
    let waitingRetry = false;
    let rev2Attempts = 0;

    const lifecycle = createProxiesSnapshotLifecycle({
      fetchProxies: async () => {
        if (state.currentSnapToken === tokenRev1) {
          return { label: "PresetA-Rev1" };
        }
        rev2Attempts += 1;
        if (rev2Attempts === 1) {
          throw new Error("temporary failure after node select");
        }
        return { label: "PresetA-Rev2" };
      },
      scheduleTimer: scheduler.scheduleTimer,
      clearTimer: scheduler.clearTimer,
      getState: () => state,
      onSnap: (s) => {
        snap = s;
      },
      onSnapToken: (t) => {
        snapToken = t;
      },
      onSnapContextKey: (k) => {
        snapContextKey = k;
      },
      onLoading: (l) => {
        loading = l;
      },
      onWaitingRetry: (w) => {
        waitingRetry = w;
      },
    });

    await lifecycle.refresh(true, tokenRev1);
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        snapContextKey,
        currentSnapToken: tokenRev1,
        currentContextKey: contextA,
        loading,
        waitingRetry,
      }),
      {
        snapshot: { label: "PresetA-Rev1" },
        loading: false,
        stale: false,
        contextStale: false,
      },
    );

    // Normal node selection bumps presets_revision while keeping same context key.
    state.currentSnapToken = tokenRev2;
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        snapContextKey,
        currentSnapToken: tokenRev2,
        currentContextKey: contextA,
        loading,
        waitingRetry,
      }),
      {
        snapshot: { label: "PresetA-Rev1" },
        loading: true,
        stale: true,
        contextStale: false,
      },
    );

    // Transient failure on rev2 preserves rev1 snapshot (same context) instead of blanking list.
    await lifecycle.refresh(true, tokenRev2);
    assert.deepEqual(snap, { label: "PresetA-Rev1" });
    assert.equal(waitingRetry, true);

    // Retry at 500ms recovers rev2 snapshot and clears loading.
    await scheduler.advanceTo(500);
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        snapContextKey,
        currentSnapToken: tokenRev2,
        currentContextKey: contextA,
        loading,
        waitingRetry,
      }),
      {
        snapshot: { label: "PresetA-Rev2" },
        loading: false,
        stale: false,
        contextStale: false,
      },
    );
    lifecycle.dispose();
  });

  it("isolates snapshot error clearing from unrelated global errors on retry recovery", async () => {
    const scheduler = createFakeScheduler();
    const token = buildMihomoSnapToken({
      activePresetId: "preset-A",
      presetsRevision: 1,
      activeProfileId: "prof-1",
      mode: "rule",
    });
    const contextKey = buildMihomoSnapContextKey({
      activePresetId: "preset-A",
      activeProfileId: "prof-1",
      mode: "rule",
    });
    const state = {
      page: "proxies",
      serviceOffline: false,
      mihomoRunning: true,
      currentSnapToken: token,
      currentContextKey: contextKey,
    };
    const ipcErr = new Error("snapshot ipc failed");
    let globalError = null;
    let snapshotError = null;
    const clearedErrors = [];
    let attempt = 0;

    const lifecycle = createProxiesSnapshotLifecycle({
      fetchProxies: async () => {
        attempt += 1;
        if (attempt === 1) {
          throw ipcErr;
        }
        return { label: "Recovered" };
      },
      scheduleTimer: scheduler.scheduleTimer,
      clearTimer: scheduler.clearTimer,
      getState: () => state,
      onSnap: () => {},
      onSnapToken: () => {},
      onLoading: () => {},
      onWaitingRetry: () => {},
      onError: (err) => {
        snapshotError = String(err);
      },
      onClearError: (reportedErr) => {
        clearedErrors.push(reportedErr);
        snapshotError = null;
      },
    });

    // 1. Manual refresh fails and sets isolated snapshot error.
    await lifecycle.refresh(false, token);
    assert.match(snapshotError, /snapshot ipc failed/);
    assert.equal(globalError, null);

    // 2. Another operation sets a separate global error (e.g. preset conflict).
    globalError = "preset conflict";

    // 3. Snapshot retry succeeds at 500ms: only snapshot error is cleared, global error stays intact.
    await scheduler.advanceTo(500);
    assert.equal(snapshotError, null);
    assert.equal(globalError, "preset conflict");
    assert.equal(clearedErrors.length, 1);
    assert.equal(clearedErrors[0], ipcErr);
    lifecycle.dispose();
  });

  it("never stamps stale snapshot with new revision token on failure and disables exit cache until synced", async () => {
    const scheduler = createFakeScheduler();
    const tokenRev1 = buildMihomoSnapToken({
      activePresetId: "preset-A",
      presetsRevision: 1,
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 5,
      mode: "rule",
    });
    const tokenRev2 = buildMihomoSnapToken({
      activePresetId: "preset-A",
      presetsRevision: 2,
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 5,
      mode: "rule",
    });
    const contextA = buildMihomoSnapContextKey({
      activePresetId: "preset-A",
      activeProfileId: "prof-1",
      activeRoutingTemplateId: "tpl-1",
      runtimeConfigGeneration: 5,
      mode: "rule",
    });
    const state = {
      page: "proxies",
      serviceOffline: false,
      mihomoRunning: true,
      currentSnapToken: tokenRev1,
      currentContextKey: contextA,
    };
    let snap = null;
    let snapToken = null;
    let settledToken = null;
    let snapContextKey = null;
    let loading = false;
    let waitingRetry = false;
    let failRev2 = true;
    const callTimes = [];

    const lifecycle = createProxiesSnapshotLifecycle({
      fetchProxies: async () => {
        callTimes.push(scheduler.getNow());
        if (state.currentSnapToken === tokenRev1) {
          return { node: "Node0" };
        }
        if (failRev2) {
          throw new Error("rev2 ipc failed");
        }
        return { node: "Node1" };
      },
      scheduleTimer: scheduler.scheduleTimer,
      clearTimer: scheduler.clearTimer,
      getState: () => state,
      onSnap: (s) => {
        snap = s;
      },
      onSnapToken: (t) => {
        snapToken = t;
      },
      onSettledToken: (t) => {
        settledToken = t;
      },
      onSnapContextKey: (k) => {
        snapContextKey = k;
      },
      onLoading: (l) => {
        loading = l;
      },
      onWaitingRetry: (w) => {
        waitingRetry = w;
      },
    });

    // 1. Initial load for rev1 (Node0) succeeds.
    await lifecycle.refresh(true, tokenRev1);
    assert.deepEqual(snap, { node: "Node0" });
    assert.equal(snapToken, tokenRev1);
    assert.equal(settledToken, tokenRev1);
    assert.equal(
      canCacheExitProbeForMihomo({
        mihomoEnabled: true,
        mihomoMode: "rule",
        hasSnapshot: snap !== null,
        snapToken,
        currentSnapToken: tokenRev1,
      }),
      true,
    );

    // 2. Revision bumps to rev2 (Node1 on backend, same context), fetch fails continuously.
    state.currentSnapToken = tokenRev2;
    callTimes.length = 0;
    await lifecycle.refresh(true, tokenRev2);
    assert.deepEqual(snap, { node: "Node0" });
    assert.equal(snapToken, tokenRev1);
    assert.equal(settledToken, null);
    assert.equal(waitingRetry, true);
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        settledToken,
        snapContextKey,
        currentSnapToken: tokenRev2,
        currentContextKey: contextA,
        loading,
        waitingRetry,
      }),
      {
        snapshot: { node: "Node0" },
        loading: true,
        stale: true,
        contextStale: false,
      },
    );
    assert.equal(
      isWaitingMihomoSnapForExit({
        serviceOffline: false,
        mihomoEnabled: true,
        mihomoRunning: true,
        mihomoMode: "rule",
        snapToken,
        settledToken,
        currentSnapToken: tokenRev2,
        waitingRetry,
        runtimeConfigGeneration: 5,
        profilesSettled: true,
      }),
      true,
    );
    assert.equal(
      canCacheExitProbeForMihomo({
        mihomoEnabled: true,
        mihomoMode: "rule",
        hasSnapshot: snap !== null,
        snapToken,
        currentSnapToken: tokenRev2,
      }),
      false,
    );

    // 3. After all 3 retries exhaust, snapshot stays Node0 with snapToken STILL rev1 (never rev2),
    // settledToken marks rev2 exhausted so UI unlocks manual refresh, and exit cache stays disabled.
    await scheduler.advanceTo(20_000);
    assert.deepEqual(callTimes, [0, 500, 2000, 5000]);
    assert.deepEqual(snap, { node: "Node0" });
    assert.equal(snapToken, tokenRev1);
    assert.equal(settledToken, tokenRev2);
    assert.equal(waitingRetry, false);
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        settledToken,
        snapContextKey,
        currentSnapToken: tokenRev2,
        currentContextKey: contextA,
        loading,
        waitingRetry,
      }),
      {
        snapshot: { node: "Node0" },
        loading: false,
        stale: true,
        contextStale: false,
      },
    );
    assert.equal(
      isWaitingMihomoSnapForExit({
        serviceOffline: false,
        mihomoEnabled: true,
        mihomoRunning: true,
        mihomoMode: "rule",
        snapToken,
        settledToken,
        currentSnapToken: tokenRev2,
        waitingRetry,
        runtimeConfigGeneration: 5,
        profilesSettled: true,
      }),
      false,
    );
    assert.equal(
      canCacheExitProbeForMihomo({
        mihomoEnabled: true,
        mihomoMode: "rule",
        hasSnapshot: snap !== null,
        snapToken,
        currentSnapToken: tokenRev2,
      }),
      false,
    );

    // 4. Subsequent manual refresh succeeds with Node1 -> token & cache become valid again.
    failRev2 = false;
    await lifecycle.refresh(false, tokenRev2);
    assert.deepEqual(snap, { node: "Node1" });
    assert.equal(snapToken, tokenRev2);
    assert.equal(settledToken, tokenRev2);
    assert.deepEqual(
      resolveProxiesPanelViewState({
        serviceOffline: false,
        mihomoRunning: true,
        snap,
        snapToken,
        settledToken,
        snapContextKey,
        currentSnapToken: tokenRev2,
        currentContextKey: contextA,
        loading,
        waitingRetry,
      }),
      {
        snapshot: { node: "Node1" },
        loading: false,
        stale: false,
        contextStale: false,
      },
    );
    assert.equal(
      canCacheExitProbeForMihomo({
        mihomoEnabled: true,
        mihomoMode: "rule",
        hasSnapshot: snap !== null,
        snapToken,
        currentSnapToken: tokenRev2,
      }),
      true,
    );
    lifecycle.dispose();
  });
});
