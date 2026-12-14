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
});
