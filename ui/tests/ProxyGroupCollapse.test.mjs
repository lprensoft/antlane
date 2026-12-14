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
let React;
let renderToStaticMarkup;
let MihomoProxiesPanel;
let isProxyGroupCollapsed;
let areAllGroupsCollapsed;
let toggleSingleGroupCollapse;
let setAllGroupsCollapsed;
let isInlineProviderVehicle;
let runBoundedProviderUpdates;
let createProviderUpdateQueue;
let EMPTY_PROVIDER_QUEUE_SNAPSHOT;
let buildProviderListBaseToken;
let isProviderListVersionMatching;
let resolveEffectiveProviderList;
let outSpyFile;

function createHookOrderHarness() {
  let committedTypes = null;
  let states = [];
  let memos = [];
  let hookIdx = 0;
  let stateIdx = 0;
  let memoIdx = 0;
  let currentTypes = [];

  const recordHook = (kind) => {
    const idx = hookIdx++;
    currentTypes.push(kind);
    if (committedTypes !== null) {
      if (idx >= committedTypes.length) {
        throw new Error("Rendered more hooks than during the previous render.");
      }
      if (committedTypes[idx] !== kind) {
        throw new Error(
          `React has detected a change in the order of Hooks: expected ${committedTypes[idx]}, got ${kind}`,
        );
      }
    }
  };

  return {
    hooks: {
      useState(init) {
        recordHook("useState");
        const idx = stateIdx++;
        if (states.length <= idx) {
          states.push(typeof init === "function" ? init() : init);
        }
        const setState = (updater) => {
          states[idx] =
            typeof updater === "function" ? updater(states[idx]) : updater;
        };
        return [states[idx], setState];
      },
      useMemo(factory, deps) {
        recordHook("useMemo");
        const idx = memoIdx++;
        const prev = memos[idx];
        const changed =
          !prev ||
          !deps ||
          prev.deps.length !== deps.length ||
          deps.some((d, i) => !Object.is(d, prev.deps[i]));
        if (changed) {
          const value = factory();
          memos[idx] = { deps: deps ? [...deps] : [], value };
        }
        return memos[idx].value;
      },
      useEffect() {
        recordHook("useEffect");
      },
    },
    render(fn) {
      hookIdx = 0;
      stateIdx = 0;
      memoIdx = 0;
      currentTypes = [];
      const tree = fn();
      if (committedTypes !== null && currentTypes.length < committedTypes.length) {
        throw new Error("Rendered fewer hooks than expected.");
      }
      committedTypes = currentTypes;
      return tree;
    },
  };
}

function findElement(node, predicate) {
  if (!node || typeof node !== "object") return null;
  if (Array.isArray(node)) {
    for (const item of node) {
      const hit = findElement(item, predicate);
      if (hit) return hit;
    }
    return null;
  }
  if (predicate(node)) return node;
  if (node.props && node.props.children !== undefined) {
    return findElement(node.props.children, predicate);
  }
  return null;
}

function collectElements(node, predicate, acc = []) {
  if (!node || typeof node !== "object") return acc;
  if (Array.isArray(node)) {
    for (const item of node) {
      collectElements(item, predicate, acc);
    }
    return acc;
  }
  if (predicate(node)) acc.push(node);
  if (node.props && node.props.children !== undefined) {
    collectElements(node.props.children, predicate, acc);
  }
  return acc;
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-proxy-collapse-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  outSpyFile = path.join(tmpDir, "panel-spy.cjs");

  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export { MihomoProxiesPanel } from "./src/components/MihomoProxiesPanel.tsx";
        export {
          isProxyGroupCollapsed,
          areAllGroupsCollapsed,
          toggleSingleGroupCollapse,
          setAllGroupsCollapsed,
        } from "./src/proxyGroupCollapse.ts";
        export {
          isInlineProviderVehicle,
          runBoundedProviderUpdates,
          createProviderUpdateQueue,
          EMPTY_PROVIDER_QUEUE_SNAPSHOT,
          buildProviderListBaseToken,
          isProviderListVersionMatching,
          resolveEffectiveProviderList,
        } from "./src/providerHelpers.ts";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    jsx: "automatic",
    outfile: outFile,
    plugins: [
      {
        name: "stub-tauri-api",
        setup(build) {
          build.onResolve({ filter: /^\.\.\/api$/ }, () => ({
            path: "stub-api",
            namespace: "stub-api",
          }));
          build.onLoad({ filter: /.*/, namespace: "stub-api" }, () => ({
            contents: "export const api = {};",
            loader: "js",
          }));
        },
      },
    ],
  });

  await esbuild.build({
    stdin: {
      contents: `
        export { MihomoProxiesPanel } from "./src/components/MihomoProxiesPanel.tsx";
        export { ProxiesPage } from "./src/pages/ProxiesPage.tsx";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    jsx: "automatic",
    outfile: outSpyFile,
    plugins: [
      {
        name: "spy-react-and-api",
        setup(build) {
          build.onResolve({ filter: /^react$/ }, () => ({
            path: "spy-react",
            namespace: "spy-react",
          }));
          build.onLoad({ filter: /.*/, namespace: "spy-react" }, () => ({
            contents: `
              export const useState = (init) => globalThis.__ANTLANE_HOOK_SPY__.useState(init);
              export const useMemo = (fn, deps) => globalThis.__ANTLANE_HOOK_SPY__.useMemo(fn, deps);
              export const useEffect = (fn, deps) => globalThis.__ANTLANE_HOOK_SPY__.useEffect(fn, deps);
              export const useCallback = (fn) => fn;
              export const useLayoutEffect = () => {};
              export const useRef = (val) => ({ current: val });
              export const useId = () => "spy-id";
            `,
            loader: "js",
          }));
          build.onResolve({ filter: /^react\/jsx-runtime$/ }, () => ({
            path: "spy-jsx",
            namespace: "spy-jsx",
          }));
          build.onLoad({ filter: /.*/, namespace: "spy-jsx" }, () => ({
            contents: `
              export const Fragment = Symbol.for("react.fragment");
              export const jsx = (type, props, key) => ({ type, props, key });
              export const jsxs = (type, props, key) => ({ type, props, key });
            `,
            loader: "js",
          }));
          build.onResolve({ filter: /^\.\.\/api$/ }, () => ({
            path: "stub-api",
            namespace: "stub-api",
          }));
          build.onLoad({ filter: /.*/, namespace: "stub-api" }, () => ({
            contents: "export const api = {};",
            loader: "js",
          }));
        },
      },
    ],
  });

  const mod = require(outFile);
  React = mod.React;
  renderToStaticMarkup = mod.renderToStaticMarkup;
  MihomoProxiesPanel = mod.MihomoProxiesPanel;
  isProxyGroupCollapsed = mod.isProxyGroupCollapsed;
  areAllGroupsCollapsed = mod.areAllGroupsCollapsed;
  toggleSingleGroupCollapse = mod.toggleSingleGroupCollapse;
  setAllGroupsCollapsed = mod.setAllGroupsCollapsed;
  isInlineProviderVehicle = mod.isInlineProviderVehicle;
  runBoundedProviderUpdates = mod.runBoundedProviderUpdates;
  createProviderUpdateQueue = mod.createProviderUpdateQueue;
  EMPTY_PROVIDER_QUEUE_SNAPSHOT = mod.EMPTY_PROVIDER_QUEUE_SNAPSHOT;
  buildProviderListBaseToken = mod.buildProviderListBaseToken;
  isProviderListVersionMatching = mod.isProviderListVersionMatching;
  resolveEffectiveProviderList = mod.resolveEffectiveProviderList;
});

after(() => {
  delete globalThis.__ANTLANE_HOOK_SPY__;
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

describe("MihomoProxiesPanel hooks & search lock", () => {
  const baseProps = {
    snapshot: {
      mode: "rule",
      groups: [
        {
          name: "Proxy",
          group_type: "Selector",
          now: "HK-01",
          all: ["HK-01", "US-01"],
          udp: true,
          hidden: false,
        },
      ],
      nodes: {
        "HK-01": { name: "HK-01", proxy_type: "Shadowsocks", udp: true },
        "US-01": { name: "US-01", proxy_type: "VMess", udp: false },
      },
    },
    loading: false,
    serviceOffline: false,
    adminUnavailable: false,
    defaultCollapsed: true,
    collapseOverrides: {},
    onChangeCollapseOverrides: () => {},
    t: (k) => k,
    onRefreshSnapshot: async () => {},
    onRefreshStatus: async () => {},
    onEnableMihomo: async () => {},
    onSetMode: async () => {},
    onGoProfiles: () => {},
    onError: () => {},
  };

  it("keeps identical hook order across core stopped -> running -> stopped transitions", () => {
    const harness = createHookOrderHarness();
    globalThis.__ANTLANE_HOOK_SPY__ = harness.hooks;
    const { MihomoProxiesPanel: SpyPanel } = require(outSpyFile);

    harness.render(() =>
      SpyPanel({
        ...baseProps,
        mihomoStatus: { running: false, enabled: false, config: { mode: "rule" } },
      }),
    );
    harness.render(() =>
      SpyPanel({
        ...baseProps,
        mihomoStatus: { running: true, enabled: true, config: { mode: "rule" } },
      }),
    );
    harness.render(() =>
      SpyPanel({
        ...baseProps,
        mihomoStatus: { running: false, enabled: true, config: { mode: "rule" } },
      }),
    );

    const stoppedHtml = renderToStaticMarkup(
      React.createElement(MihomoProxiesPanel, {
        ...baseProps,
        mihomoStatus: { running: false, enabled: false, config: { mode: "rule" } },
      }),
    );
    const runningHtml = renderToStaticMarkup(
      React.createElement(MihomoProxiesPanel, {
        ...baseProps,
        mihomoStatus: { running: true, enabled: true, config: { mode: "rule" } },
      }),
    );
    assert.match(stoppedHtml, /mihomoProxies\.disabledTitle/);
    assert.match(runningHtml, /Proxy/);
  });

  it("ignores group header clicks while search filter is active", () => {
    const harness = createHookOrderHarness();
    globalThis.__ANTLANE_HOOK_SPY__ = harness.hooks;
    const { MihomoProxiesPanel: SpyPanel } = require(outSpyFile);

    let overrides = {};
    const onChangeCollapseOverrides = (updater) => {
      overrides = typeof updater === "function" ? updater(overrides) : updater;
    };

    const tree1 = harness.render(() =>
      SpyPanel({
        ...baseProps,
        mihomoStatus: { running: true, enabled: true, config: { mode: "rule" } },
        collapseOverrides: overrides,
        onChangeCollapseOverrides,
      }),
    );

    // Activate search via SearchInput's onChange prop
    const searchEl = findElement(
      tree1,
      (el) => el.props && el.props.className === "mihomo-search-box",
    );
    assert.ok(searchEl, "SearchInput must be rendered");
    searchEl.props.onChange("HK");

    const tree2 = harness.render(() =>
      SpyPanel({
        ...baseProps,
        mihomoStatus: { running: true, enabled: true, config: { mode: "rule" } },
        collapseOverrides: overrides,
        onChangeCollapseOverrides,
      }),
    );

    const headerEl = findElement(
      tree2,
      (el) =>
        el.props &&
        typeof el.props.className === "string" &&
        el.props.className.includes("proxy-group-header"),
    );
    assert.ok(headerEl, "group header must be rendered during search");
    assert.match(headerEl.props.className, /is-search-locked/);
    headerEl.props.onClick();
    assert.deepEqual(
      overrides,
      {},
      "clicking group header during active search must not mutate collapseOverrides",
    );
  });
});

describe("providerHelpers & createProviderUpdateQueue", () => {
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

  it("prevents duplicate/overlapping Update All while a single-item update is in flight", async () => {
    const calls = [];
    let releaseP1;
    const p1Wait = new Promise((r) => {
      releaseP1 = r;
    });
    let latestState;
    const queue = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 1,
        running: true,
      },
      updateProvider: async (name, scope) => {
        calls.push({ name, scope });
        if (name === "p1" && calls.length === 1) {
          await p1Wait;
        }
        return 2;
      },
      onStateChange: (s) => {
        latestState = s;
      },
    });

    const singlePromise = queue.runSingle("p1");
    assert.equal(latestState.hasAnyUpdating, true);
    assert.equal(latestState.updatingNames.p1, true);

    // Concurrent runAll and runSingle must be ignored while p1 is in flight
    await queue.runAll(["p1", "p2", "p3"]);
    await queue.runSingle("p2");

    releaseP1();
    await singlePromise;

    assert.deepEqual(
      calls.map((c) => c.name),
      ["p1"],
    );
    assert.equal(latestState.hasAnyUpdating, false);
  });

  it("aborts remaining batch items and isolates errors when switching profiles mid-batch", async () => {
    const calls = [];
    let releaseFirst;
    const firstGate = new Promise((r) => {
      releaseFirst = r;
    });
    let settledCount = 0;
    let latestState;

    const queue = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 1,
        running: true,
      },
      updateProvider: async (name, scope) => {
        calls.push({ name, profileId: scope.expectedProfileId, gen: scope.expectedRuntimeConfigGeneration });
        if (name === "p1") {
          await firstGate;
        }
        return 2;
      },
      onStateChange: (s) => {
        latestState = s;
      },
      onSettled: (count) => {
        settledCount += count;
      },
    });

    const batchPromise = queue.runAll(["p1", "p2", "p3"]);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].name, "p1");
    assert.equal(calls[0].profileId, "prof-A");

    // Switch to Profile B while p1 is still in flight
    queue.syncScope({
      serviceStartedAtMs: 1000,
      profileId: "prof-B",
      templateId: null,
      profileUpdatedAtMs: 200,
      generation: 3,
      running: true,
    });
    assert.equal(latestState.hasAnyUpdating, false);
    assert.deepEqual(latestState.errors, {});

    releaseFirst();
    await batchPromise;

    // p2 and p3 from Profile A must never execute, and settledCount must remain 0
    assert.deepEqual(
      calls.map((c) => c.name),
      ["p1"],
    );
    assert.equal(settledCount, 0);
  });

  it("chains self-advanced runtime_config_generation across sequential batch items without aborting", async () => {
    const calls = [];
    let settledCount = 0;
    let queue;
    queue = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 1,
        running: true,
      },
      updateProvider: async (name, scope) => {
        calls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        const nextGen = (scope.expectedRuntimeConfigGeneration ?? 0) + 1;
        // Simulate a stale status poll arriving with generation 1 after item 1 bumps to 2
        if (name === "p1") {
          queue.syncScope({
            serviceStartedAtMs: 1000,
            profileId: "prof-A",
            templateId: null,
            profileUpdatedAtMs: 100,
            generation: 1,
            running: true,
          });
        }
        return nextGen;
      },
      onStateChange: () => {},
      onSettled: (count) => {
        settledCount += count;
      },
    });

    await queue.runAll(["p1", "p2"]);
    assert.deepEqual(calls, [
      { name: "p1", gen: 1 },
      { name: "p2", gen: 2 },
    ]);
    assert.equal(settledCount, 2);
  });

  it("continues sequential batch when early status poll observes our own new generation before response arrives", async () => {
    const calls = [];
    let settledCount = 0;
    let releaseP1;
    const p1Gate = new Promise((r) => {
      releaseP1 = r;
    });

    const queue = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 1,
        running: true,
      },
      updateProvider: async (name, scope) => {
        calls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        if (name === "p1") {
          await p1Gate;
          return 2;
        }
        return 2;
      },
      onStateChange: () => {},
      onSettled: (count) => {
        settledCount += count;
      },
    });

    const batchPromise = queue.runAll(["p1", "p2"]);
    assert.equal(calls.length, 1);

    // Status poll arrives with generation 2 while p1 is still waiting for its HTTP response
    queue.syncScope({
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
      generation: 2,
      running: true,
    });

    releaseP1();
    await batchPromise;

    assert.deepEqual(calls, [
      { name: "p1", gen: 1 },
      { name: "p2", gen: 2 },
    ]);
    assert.equal(settledCount, 2);
  });

  it("aborts batch when in-flight poll advances past update response or during errored step", async () => {
    // Subcase A: Poll sees generation 3 while p1 only returned generation 2 -> abort p2, adopt 3
    const callsA = [];
    let releaseA;
    const gateA = new Promise((r) => {
      releaseA = r;
    });
    const queueA = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 1,
        running: true,
      },
      updateProvider: async (name, scope) => {
        callsA.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        if (name === "p1" && callsA.length === 1) {
          await gateA;
          return 2;
        }
        return scope.expectedRuntimeConfigGeneration ?? 3;
      },
      onStateChange: () => {},
    });

    const batchA = queueA.runAll(["p1", "p2"]);
    queueA.syncScope({
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
      generation: 3,
      running: true,
    });
    releaseA();
    await batchA;
    await queueA.runSingle("p2");

    assert.deepEqual(callsA, [
      { name: "p1", gen: 1 },
      { name: "p2", gen: 3 },
    ]);

    // Subcase B: p1 rejects (e.g. response dropped after Mihomo reload bumped generation 1 -> 2)
    const callsB = [];
    let latestStateB;
    let releaseB;
    const gateB = new Promise((r) => {
      releaseB = r;
    });
    const queueB = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 1,
        running: true,
      },
      updateProvider: async (name, scope) => {
        callsB.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        if (callsB.length === 1) {
          await gateB;
          throw new Error("0-byte EOF");
        }
        return 2;
      },
      onStateChange: (s) => {
        latestStateB = s;
      },
    });

    const batchB = queueB.runAll(["p1", "p2"]);
    queueB.syncScope({
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
      generation: 2,
      running: true,
    });
    releaseB();
    await batchB;

    assert.match(latestStateB.errors.p1, /0-byte EOF/);
    await queueB.runSingle("p1");
    assert.deepEqual(callsB, [
      { name: "p1", gen: 1 },
      { name: "p1", gen: 2 },
    ]);
  });

  it("resets queue state and selfAdvancedGeneration across silent service restarts", async () => {
    const calls = [];
    const queue = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 10,
        running: true,
      },
      updateProvider: async (name, scope) => {
        calls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        if (scope.expectedRuntimeConfigGeneration === 10) {
          return 12;
        }
        return scope.expectedRuntimeConfigGeneration ?? 1;
      },
      onStateChange: () => {},
    });

    await queue.runSingle("p1");

    // Silent service restart between polls: serviceStartedAtMs changes and generation resets to 1
    queue.syncScope({
      serviceStartedAtMs: 2000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
      generation: 1,
      running: true,
    });

    await queue.runSingle("p1");
    assert.deepEqual(calls, [
      { name: "p1", gen: 10 },
      { name: "p1", gen: 1 },
    ]);
  });

  it("preserves updating lock across ProxiesPage unmount/remount and disables actions when list is stale/null", async () => {
    const spyMod = require(outSpyFile);
    const SpyProxiesPage = spyMod.ProxiesPage;
    const calls = [];
    let releaseP1;
    const p1Gate = new Promise((r) => {
      releaseP1 = r;
    });
    let queueState = { ...EMPTY_PROVIDER_QUEUE_SNAPSHOT };
    const queue = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 1,
        running: true,
      },
      updateProvider: async (name, scope) => {
        calls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        await p1Gate;
        return 2;
      },
      onStateChange: (next) => {
        queueState = next;
      },
    });

    const providers = [
      {
        name: "p1",
        vehicle_type: "HTTP",
        proxy_count: 5,
        updated_at: "2026-12-14T12:00:00Z",
        subscription_info: null,
      },
    ];
    const mkProps = (list, state) => ({
      status: {
        started_at_ms: 1000,
        config: { proxies: [] },
        mihomo: {
          running: true,
          enabled: true,
          has_profile: true,
          active_profile_id: "prof-A",
          active_routing_template_id: null,
          active_profile_updated_at_ms: 100,
          runtime_config_generation: 1,
          config: { enabled: true, mode: "rule" },
        },
      },
      serviceOffline: false,
      adminUnavailable: false,
      proxySubTab: "providers",
      onSubTabChange: () => {},
      mihomoProxiesSnap: null,
      mihomoProxiesLoading: false,
      proxyProviders: list,
      proxyProvidersLoading: false,
      proxyProviderQueueState: state,
      proxyGroupsDefaultCollapsed: false,
      proxyGroupCollapseOverrides: {},
      onChangeProxyGroupCollapseOverrides: () => {},
      locale: "zh-CN",
      t: (key) => key,
      onRefreshMihomoProxies: async () => {},
      onRefreshProxyProviders: async () => {},
      onUpdateProxyProvider: async (name) => {
        await queue.runSingle(name);
      },
      onUpdateAllProxyProviders: async () => {
        await queue.runAll(
          list ? list.filter((p) => !isInlineProviderVehicle(p.vehicle_type)).map((p) => p.name) : [],
        );
      },
      onSaveMihomoPatch: async () => true,
      onSetMihomoMode: async () => {},
      onRefreshStatus: async () => {},
      onGoProfiles: () => {},
      onScrollTop: () => {},
      onError: () => {},
    });

    const h1 = createHookOrderHarness();
    globalThis.__ANTLANE_HOOK_SPY__ = h1.hooks;
    const tree1 = h1.render(() => SpyProxiesPage(mkProps(providers, queueState)));
    const p1Row = findElement(
      tree1,
      (el) => el.key === "p1",
    );
    assert.ok(p1Row, "provider p1 SettingRow must render");
    const rowUpdateBtn1 = findElement(
      p1Row.props.control,
      (el) => typeof el.props?.onClick === "function",
    );
    assert.ok(rowUpdateBtn1, "row Update button must exist");
    assert.equal(rowUpdateBtn1.props.disabled, false);

    // Start p1 on first mount
    const p1Promise = rowUpdateBtn1.props.onClick();
    assert.equal(queueState.hasAnyUpdating, true);

    // Simulate navigating away and back (new ProxiesPage mount receives lifted queueState)
    const h2 = createHookOrderHarness();
    globalThis.__ANTLANE_HOOK_SPY__ = h2.hooks;
    const tree2 = h2.render(() => SpyProxiesPage(mkProps(providers, queueState)));
    const buttons2 = collectElements(
      tree2,
      (el) => typeof el.props?.onClick === "function" && "disabled" in el.props,
    );
    const updateAllBtn2 = buttons2.find((b) =>
      JSON.stringify(b.props.children).includes("providers.updateAllBtn") ||
      JSON.stringify(b.props.children).includes("providers.updatingBtn"),
    );
    assert.ok(updateAllBtn2, "Update All button must exist after remount");
    assert.equal(updateAllBtn2.props.disabled, true, "Update All must stay disabled across remount");
    const p1Row2 = findElement(tree2, (el) => el.key === "p1");
    const rowUpdateBtn2 = findElement(
      p1Row2.props.control,
      (el) => typeof el.props?.onClick === "function",
    );
    assert.equal(rowUpdateBtn2.props.disabled, true, "row Update must stay disabled across remount");

    // Attempted call through queue remains blocked -> still only 1 request
    await queue.runAll(["p1"]);
    await queue.runSingle("p1");
    releaseP1();
    await p1Promise;
    assert.deepEqual(calls, [{ name: "p1", gen: 1 }]);

    // When proxyProviders is null (stale profile transition), Update All is disabled and no rows render
    const h3 = createHookOrderHarness();
    globalThis.__ANTLANE_HOOK_SPY__ = h3.hooks;
    const staleTree = h3.render(() => SpyProxiesPage(mkProps(null, queueState)));
    assert.equal(findElement(staleTree, (el) => el.key === "p1"), null);
    const staleButtons = collectElements(
      staleTree,
      (el) => typeof el.props?.onClick === "function" && "disabled" in el.props,
    );
    const staleUpdateAll = staleButtons.find((b) =>
      JSON.stringify(b.props.children).includes("providers.updateAllBtn"),
    );
    assert.ok(staleUpdateAll, "Update All button should render in disabled state when list is null");
    assert.equal(staleUpdateAll.props.disabled, true);
  });

  it("invalidates stale provider lists after in-place template edits while keeping active queue updates visible", () => {
    const baseToken = buildProviderListBaseToken({
      running: true,
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      profileUpdatedAtMs: 100,
      templateId: "tpl-1",
      backupRestoreSeq: 0,
    });
    const oldItems = [{ name: "OldRule", vehicle_type: "HTTP" }];

    // Idle with matching generation -> list is usable
    assert.deepEqual(
      resolveEffectiveProviderList({
        items: oldItems,
        loadedVersion: { baseToken, generation: 1 },
        currentBaseToken: baseToken,
        currentGeneration: 1,
        hasAnyUpdating: false,
      }),
      oldItems,
    );

    // Idle after in-place template edit (templateId & profileUpdatedAtMs unchanged, generation 1 -> 2, refresh failed)
    assert.equal(
      resolveEffectiveProviderList({
        items: oldItems,
        loadedVersion: { baseToken, generation: 1 },
        currentBaseToken: baseToken,
        currentGeneration: 2,
        hasAnyUpdating: false,
      }),
      null,
      "old provider list must be invalidated when generation changes externally in-place",
    );

    // During an active update batch where self-update bumped generation 1 -> 2, keep list visible
    assert.deepEqual(
      resolveEffectiveProviderList({
        items: oldItems,
        loadedVersion: { baseToken, generation: 1 },
        currentBaseToken: baseToken,
        currentGeneration: 2,
        hasAnyUpdating: true,
      }),
      oldItems,
    );

    // Once self-update promotes loadedVersion.generation to 2, list stays valid after queue settles
    assert.deepEqual(
      resolveEffectiveProviderList({
        items: oldItems,
        loadedVersion: { baseToken, generation: 2 },
        currentBaseToken: baseToken,
        currentGeneration: 2,
        hasAnyUpdating: false,
      }),
      oldItems,
    );
  });

  it("probes latest scope on error before late status poll arrives, aborts stale batch, and preserves errors", async () => {
    const calls = [];
    const settled = [];
    let latestState;
    const baseScope = {
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
    };

    const queue = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async (name, scope) => {
        calls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        if (calls.length === 1) {
          throw new Error("0-byte EOF");
        }
        return scope.expectedRuntimeConfigGeneration ?? 2;
      },
      refreshScopeOnError: async () => ({
        ...baseScope,
        generation: 2,
        running: true,
      }),
      onStateChange: (s) => {
        latestState = s;
      },
      onSettled: (ok, fail) => {
        settled.push({ ok, fail });
      },
    });

    await queue.runAll(["p1", "p2", "p3"]);

    // p2 and p3 must NOT run with stale generation 1
    assert.deepEqual(calls, [{ name: "p1", gen: 1 }]);
    assert.match(latestState.errors.p1, /0-byte EOF/);
    assert.deepEqual(settled, [{ ok: 0, fail: 1 }]);

    // Delayed status poll arrives later with generation 2 -> must preserve p1 error
    queue.syncScope({ ...baseScope, generation: 2, running: true });
    assert.match(latestState.errors.p1, /0-byte EOF/);

    // Subsequent retry uses confirmed generation 2
    await queue.runSingle("p1");
    assert.deepEqual(calls, [
      { name: "p1", gen: 1 },
      { name: "p1", gen: 2 },
    ]);
  });

  it("runs onSettled and continues batch when error probe confirms generation is unchanged", async () => {
    const baseScope = {
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
      generation: 1,
      running: true,
    };

    // Subcase A: runSingle fails with generation unchanged (1 -> 1) -> onSettled(0, 1) still executes
    const singleSettled = [];
    let singleState;
    const singleQueue = createProviderUpdateQueue({
      initialScope: baseScope,
      updateProvider: async () => {
        throw new Error("network reset");
      },
      refreshScopeOnError: async () => ({ ...baseScope }),
      onStateChange: (s) => {
        singleState = s;
      },
      onSettled: (ok, fail) => {
        singleSettled.push({ ok, fail });
      },
    });
    await singleQueue.runSingle("p1");
    assert.match(singleState.errors.p1, /network reset/);
    assert.deepEqual(singleSettled, [{ ok: 0, fail: 1 }]);

    // Subcase B: runAll(["p1", "p2"]) fails p1 with generation unchanged -> continues to p2 & preserves error
    const batchCalls = [];
    const batchSettled = [];
    let batchState;
    const batchQueue = createProviderUpdateQueue({
      initialScope: baseScope,
      updateProvider: async (name, scope) => {
        batchCalls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        if (name === "p1") {
          throw new Error("p1 timeout");
        }
        return 1;
      },
      refreshScopeOnError: async () => ({ ...baseScope }),
      onStateChange: (s) => {
        batchState = s;
      },
      onSettled: (ok, fail) => {
        batchSettled.push({ ok, fail });
      },
    });
    await batchQueue.runAll(["p1", "p2"]);
    assert.deepEqual(batchCalls, [
      { name: "p1", gen: 1 },
      { name: "p2", gen: 1 },
    ]);
    assert.match(batchState.errors.p1, /p1 timeout/);
    assert.deepEqual(batchSettled, [{ ok: 1, fail: 1 }]);
  });

  it("stops batch safely while preserving errors when refreshScopeOnError itself fails", async () => {
    const calls = [];
    const settled = [];
    let latestState;
    const queue = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 1,
        running: true,
      },
      updateProvider: async (name) => {
        calls.push(name);
        throw new Error("controller unreachable");
      },
      refreshScopeOnError: async () => null,
      onStateChange: (s) => {
        latestState = s;
      },
      onSettled: (ok, fail) => {
        settled.push({ ok, fail });
      },
    });

    await queue.runAll(["p1", "p2"]);
    assert.deepEqual(calls, ["p1"]);
    assert.match(latestState.errors.p1, /controller unreachable/);
    assert.deepEqual(settled, [{ ok: 0, fail: 1 }]);
  });

  it("preserves provider errors on same-scope generation advance and clears them on profile switch", async () => {
    let latestState;
    const queue = createProviderUpdateQueue({
      initialScope: {
        serviceStartedAtMs: 1000,
        profileId: "prof-A",
        templateId: null,
        profileUpdatedAtMs: 100,
        generation: 1,
        running: true,
      },
      updateProvider: async () => {
        throw new Error("bad gateway");
      },
      onStateChange: (s) => {
        latestState = s;
      },
    });

    await queue.runSingle("p1");
    assert.match(latestState.errors.p1, /bad gateway/);

    // Delayed same-profile/same-template generation bump must keep error badge
    queue.syncScope({
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
      generation: 2,
      running: true,
    });
    assert.match(latestState.errors.p1, /bad gateway/);

    // Switching profile must clear errors
    queue.syncScope({
      serviceStartedAtMs: 1000,
      profileId: "prof-B",
      templateId: null,
      profileUpdatedAtMs: 200,
      generation: 3,
      running: true,
    });
    assert.deepEqual(latestState.errors, {});
  });

  it("invokes onSettled on failed runSingle even when refreshScopeOnError fails or detects drift on same base scope", async () => {
    const baseScope = {
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
    };

    // Subcase A: refreshScopeOnError fails (returns null) -> onSettled(0, 1) still runs
    const settledNullProbe = [];
    let stateNullProbe;
    const queueA = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async () => {
        throw new Error("0-byte EOF");
      },
      refreshScopeOnError: async () => null,
      onStateChange: (s) => {
        stateNullProbe = s;
      },
      onSettled: (ok, fail) => {
        settledNullProbe.push({ ok, fail });
      },
    });
    await queueA.runSingle("p1");
    assert.match(stateNullProbe.errors.p1, /0-byte EOF/);
    assert.deepEqual(settledNullProbe, [{ ok: 0, fail: 1 }]);

    // Subcase B: refreshScopeOnError reports same-profile generation drift (1 -> 2) -> onSettled(0, 1) runs
    const settledSameBaseDrift = [];
    let stateDrift;
    const queueB = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async () => {
        throw new Error("socket closed");
      },
      refreshScopeOnError: async () => ({
        ...baseScope,
        generation: 2,
        running: true,
      }),
      onStateChange: (s) => {
        stateDrift = s;
      },
      onSettled: (ok, fail) => {
        settledSameBaseDrift.push({ ok, fail });
      },
    });
    await queueB.runSingle("p1");
    assert.match(stateDrift.errors.p1, /socket closed/);
    assert.deepEqual(settledSameBaseDrift, [{ ok: 0, fail: 1 }]);

    // Subcase C: refreshScopeOnError detects base profile switch (prof-A -> prof-B) -> onSettled must stay skipped
    const settledSwitched = [];
    const queueC = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async () => {
        throw new Error("aborted");
      },
      refreshScopeOnError: async () => ({
        ...baseScope,
        profileId: "prof-B",
        generation: 3,
        running: true,
      }),
      onStateChange: () => {},
      onSettled: (ok, fail) => {
        settledSwitched.push({ ok, fail });
      },
    });
    await queueC.runSingle("p1");
    assert.deepEqual(settledSwitched, []);
  });

  it("keeps self-promoted lists visible while status generation lags behind and still rejects external jumps", () => {
    const baseToken = buildProviderListBaseToken({
      running: true,
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      profileUpdatedAtMs: 100,
      templateId: "tpl-1",
      backupRestoreSeq: 0,
    });
    const proxyItems = [{ name: "p1", vehicle_type: "HTTP" }];
    const ruleItems = [{ name: "r1", vehicle_type: "HTTP" }];

    // Self-promotion advances loadedVersion.generation from 1 -> 2 while keeping minGeneration: 1
    const promotedVersion = {
      baseToken,
      generation: 2,
      minGeneration: 1,
    };

    assert.equal(isProviderListVersionMatching(promotedVersion, baseToken, 1), true);
    assert.equal(isProviderListVersionMatching(promotedVersion, baseToken, 2), true);
    assert.equal(isProviderListVersionMatching(promotedVersion, baseToken, 3), false);

    // While status still reports generation 1, BOTH proxy list (updating) and rule list (idle sibling) stay visible
    assert.deepEqual(
      resolveEffectiveProviderList({
        items: proxyItems,
        loadedVersion: promotedVersion,
        currentBaseToken: baseToken,
        currentGeneration: 1,
        hasAnyUpdating: true,
      }),
      proxyItems,
    );
    assert.deepEqual(
      resolveEffectiveProviderList({
        items: ruleItems,
        loadedVersion: promotedVersion,
        currentBaseToken: baseToken,
        currentGeneration: 1,
        hasAnyUpdating: false,
      }),
      ruleItems,
    );

    // Once status catches up to 2, both remain visible
    assert.deepEqual(
      resolveEffectiveProviderList({
        items: proxyItems,
        loadedVersion: promotedVersion,
        currentBaseToken: baseToken,
        currentGeneration: 2,
        hasAnyUpdating: false,
      }),
      proxyItems,
    );

    // External in-place edit bumps status generation to 3 while idle -> immediately invalidated to null
    assert.equal(
      resolveEffectiveProviderList({
        items: proxyItems,
        loadedVersion: promotedVersion,
        currentBaseToken: baseToken,
        currentGeneration: 3,
        hasAnyUpdating: false,
      }),
      null,
    );
  });

  it("synchronizes sibling queue generations after self-advancement before status polling catches up", async () => {
    const baseScope = {
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
    };
    const proxyCalls = [];
    const ruleCalls = [];

    let ruleQueue;
    const proxyQueue = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async (name, scope) => {
        proxyCalls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        return 2;
      },
      onStateChange: () => {},
      onSelfGenerationAdvanced: (_nextGen, advancedScope) => {
        ruleQueue.adoptSiblingGeneration(advancedScope);
      },
    });
    ruleQueue = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async (name, scope) => {
        ruleCalls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        return scope.expectedRuntimeConfigGeneration ?? 2;
      },
      onStateChange: () => {},
      onSelfGenerationAdvanced: (_nextGen, advancedScope) => {
        proxyQueue.adoptSiblingGeneration(advancedScope);
      },
    });

    // Proxy queue advances runtime generation 1 -> 2 before status poll updates
    await proxyQueue.runSingle("p1");
    assert.deepEqual(proxyCalls, [{ name: "p1", gen: 1 }]);

    // Even if status polling / render still sees generation 1, ruleQueue uses adopted generation 2
    ruleQueue.syncScope({ ...baseScope, generation: 1, running: true });
    await ruleQueue.runAll(["r1", "r2"]);
    assert.deepEqual(ruleCalls, [
      { name: "r1", gen: 2 },
      { name: "r2", gen: 2 },
    ]);

    // Subsequent silent service restart resets ruleQueue generation back to 1
    ruleQueue.syncScope({
      ...baseScope,
      serviceStartedAtMs: 2000,
      generation: 1,
      running: true,
    });
    await ruleQueue.runSingle("r1");
    assert.deepEqual(ruleCalls, [
      { name: "r1", gen: 2 },
      { name: "r2", gen: 2 },
      { name: "r1", gen: 1 },
    ]);
  });

  it("keeps concurrent sibling batch running cleanly when sibling queue advances generation mid-flight", async () => {
    const baseScope = {
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
    };
    const ruleCalls = [];
    let releaseR1;
    const r1Gate = new Promise((r) => {
      releaseR1 = r;
    });

    let proxyQueue;
    const ruleQueue = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async (name, scope) => {
        ruleCalls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        if (name === "r1") {
          await r1Gate;
          return 1;
        }
        return scope.expectedRuntimeConfigGeneration ?? 2;
      },
      onStateChange: () => {},
      onSelfGenerationAdvanced: (_nextGen, advancedScope) => {
        proxyQueue.adoptSiblingGeneration(advancedScope);
      },
    });
    proxyQueue = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async () => 2,
      onStateChange: () => {},
      onSelfGenerationAdvanced: (_nextGen, advancedScope) => {
        ruleQueue.adoptSiblingGeneration(advancedScope);
      },
    });

    const ruleBatchPromise = ruleQueue.runAll(["r1", "r2"]);
    assert.deepEqual(ruleCalls, [{ name: "r1", gen: 1 }]);

    // While r1 is still in flight, proxyQueue advances generation 1 -> 2 and poll reports 2
    await proxyQueue.runSingle("p1");
    ruleQueue.syncScope({ ...baseScope, generation: 2, running: true });

    releaseR1();
    await ruleBatchPromise;

    // r2 must NOT be aborted and must use generation 2
    assert.deepEqual(ruleCalls, [
      { name: "r1", gen: 1 },
      { name: "r2", gen: 2 },
    ]);
  });

  it("blocks sibling queue submissions via shared busy lock while the other provider queue is in flight", async () => {
    const spyMod = require(outSpyFile);
    const SpyProxiesPage = spyMod.ProxiesPage;
    const baseScope = {
      serviceStartedAtMs: 1000,
      profileId: "prof-A",
      templateId: null,
      profileUpdatedAtMs: 100,
    };
    const proxyCalls = [];
    const ruleCalls = [];
    let releaseP1;
    const p1Gate = new Promise((r) => {
      releaseP1 = r;
    });

    let proxyQueue;
    let ruleQueue;
    proxyQueue = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async (name, scope) => {
        proxyCalls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        await p1Gate;
        return 2;
      },
      isExternallyBusy: () => ruleQueue.getSnapshot().hasAnyUpdating,
      onSelfGenerationAdvanced: (_nextGen, advancedScope) => {
        ruleQueue.adoptSiblingGeneration(advancedScope);
      },
      onStateChange: () => {},
    });
    ruleQueue = createProviderUpdateQueue({
      initialScope: { ...baseScope, generation: 1, running: true },
      updateProvider: async (name, scope) => {
        ruleCalls.push({ name, gen: scope.expectedRuntimeConfigGeneration });
        return scope.expectedRuntimeConfigGeneration ?? 2;
      },
      isExternallyBusy: () => proxyQueue.getSnapshot().hasAnyUpdating,
      onSelfGenerationAdvanced: (_nextGen, advancedScope) => {
        proxyQueue.adoptSiblingGeneration(advancedScope);
      },
      onStateChange: () => {},
    });

    const p1Promise = proxyQueue.runSingle("p1");
    assert.equal(proxyQueue.getSnapshot().hasAnyUpdating, true);

    // While proxyQueue is updating, ruleQueue must refuse single & batch submissions
    await ruleQueue.runSingle("r1");
    await ruleQueue.runAll(["r1", "r2"]);
    assert.deepEqual(ruleCalls, []);

    // Sibling UI with shared hasAnyUpdating = true disables Update All & row buttons without fake spinners
    const h = createHookOrderHarness();
    globalThis.__ANTLANE_HOOK_SPY__ = h.hooks;
    const tree = h.render(() =>
      SpyProxiesPage({
        status: {
          started_at_ms: 1000,
          config: { proxies: [] },
          mihomo: {
            running: true,
            enabled: true,
            has_profile: true,
            active_profile_id: "prof-A",
            active_routing_template_id: null,
            active_profile_updated_at_ms: 100,
            runtime_config_generation: 1,
            config: { enabled: true, mode: "rule" },
          },
        },
        serviceOffline: false,
        adminUnavailable: false,
        proxySubTab: "providers",
        onSubTabChange: () => {},
        mihomoProxiesSnap: null,
        mihomoProxiesLoading: false,
        proxyProviders: [
          {
            name: "p1",
            vehicle_type: "HTTP",
            proxy_count: 2,
            updated_at: "2026-12-14T12:00:00Z",
            subscription_info: null,
          },
        ],
        proxyProvidersLoading: false,
        proxyProviderQueueState: {
          ...EMPTY_PROVIDER_QUEUE_SNAPSHOT,
          hasAnyUpdating: true,
        },
        proxyGroupsDefaultCollapsed: false,
        proxyGroupCollapseOverrides: {},
        onChangeProxyGroupCollapseOverrides: () => {},
        locale: "zh-CN",
        t: (key) => key,
        onRefreshMihomoProxies: async () => {},
        onRefreshProxyProviders: async () => {},
        onUpdateProxyProvider: async () => {},
        onUpdateAllProxyProviders: async () => {},
        onSaveMihomoPatch: async () => true,
        onSetMihomoMode: async () => {},
        onRefreshStatus: async () => {},
        onGoProfiles: () => {},
        onScrollTop: () => {},
        onError: () => {},
      }),
    );
    const buttons = collectElements(
      tree,
      (el) => typeof el.props?.onClick === "function" && "disabled" in el.props,
    );
    const updateAllBtn = buttons.find((b) =>
      JSON.stringify(b.props.children).includes("providers.updateAllBtn"),
    );
    assert.ok(updateAllBtn, "Update All must keep idle label while sibling queue is busy");
    assert.equal(updateAllBtn.props.disabled, true);
    const p1Row = findElement(tree, (el) => el.key === "p1");
    assert.ok(p1Row, "provider p1 SettingRow must render");
    const rowBtn = findElement(
      p1Row.props.control,
      (el) => typeof el.props?.onClick === "function",
    );
    assert.ok(rowBtn, "Row button must keep idle label while sibling queue is busy");
    assert.match(JSON.stringify(rowBtn.props.children), /providers\.updateBtn/);
    assert.equal(rowBtn.props.disabled, true);

    // Once p1 completes (advancing generation 1 -> 2), ruleQueue runs cleanly with generation 2
    releaseP1();
    await p1Promise;
    await ruleQueue.runAll(["r1", "r2"]);
    assert.deepEqual(proxyCalls, [{ name: "p1", gen: 1 }]);
    assert.deepEqual(ruleCalls, [
      { name: "r1", gen: 2 },
      { name: "r2", gen: 2 },
    ]);
  });
});
