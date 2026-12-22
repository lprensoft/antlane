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
let mod;
let invokeCalls;
let invokeHandler;
let prevDocument;

before(async () => {
  prevDocument = globalThis.document;
  globalThis.document = {
    documentElement: {
      dataset: { theme: "dark" },
      style: { colorScheme: "dark" },
    },
  };

  invokeCalls = [];
  invokeHandler = async () => null;
  globalThis.__ANTLANE_TEST_INVOKE__ = (cmd, args) => {
    invokeCalls.push({ cmd, args });
    return invokeHandler(cmd, args);
  };

  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-rule-app-icon-theme-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export {
          applyResolvedTheme,
          getResolvedThemeSnapshot,
          subscribeResolvedTheme,
        } from "./src/theme.ts";
        export {
          RuleAppIcon,
          CompactProcessIcon,
          clearAppIconCache,
          getAppIconCacheKey,
          loadAppIcon,
          resolveSyncCachedIcon,
        } from "./src/components/RuleAppIcon.tsx";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    jsx: "automatic",
    plugins: [
      {
        name: "mock-tauri-core",
        setup(build) {
          build.onResolve({ filter: /^@tauri-apps\/api\/core$/ }, () => ({
            path: "mock-tauri-core",
            namespace: "mock",
          }));
          build.onLoad({ filter: /.*/, namespace: "mock" }, () => ({
            contents: `export function invoke(cmd, args) { return globalThis.__ANTLANE_TEST_INVOKE__(cmd, args); }`,
            loader: "js",
          }));
        },
      },
    ],
    outfile: outFile,
  });

  mod = require(outFile);
  React = mod.React;
  renderToStaticMarkup = mod.renderToStaticMarkup;
});

after(() => {
  delete globalThis.__ANTLANE_TEST_INVOKE__;
  if (prevDocument === undefined) {
    delete globalThis.document;
  } else {
    globalThis.document = prevDocument;
  }
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("theme subscription helpers", () => {
  it("updates dataset.theme, snapshot, and notifies subscribers on transitions", () => {
    const notifications = [];
    const unsubscribe = mod.subscribeResolvedTheme(() => {
      notifications.push(mod.getResolvedThemeSnapshot());
    });

    mod.applyResolvedTheme("light");
    assert.equal(globalThis.document.documentElement.dataset.theme, "light");
    assert.equal(globalThis.document.documentElement.style.colorScheme, "light");
    assert.equal(mod.getResolvedThemeSnapshot(), "light");

    mod.applyResolvedTheme("dark");
    assert.equal(globalThis.document.documentElement.dataset.theme, "dark");
    assert.equal(globalThis.document.documentElement.style.colorScheme, "dark");
    assert.equal(mod.getResolvedThemeSnapshot(), "dark");

    unsubscribe();
    mod.applyResolvedTheme("light");
    assert.deepEqual(notifications, ["light", "dark"]);
  });
});

describe("app icon theme cache partitioning and deduplication", () => {
  it("passes theme to invoke, partitions cache keys, and dedupes in-flight per theme", async () => {
    mod.clearAppIconCache();
    invokeCalls = [];

    const resolvers = new Map();
    invokeHandler = (cmd, args) => {
      const key = `${cmd}:${args.theme}:${args.packageFamily ?? args.path}`;
      return new Promise((resolve) => {
        resolvers.set(key, resolve);
      });
    };

    assert.equal(
      mod.getAppIconCacheKey("package", "OpenAI.ChatGPT_2p2nqsd0c76g0", "dark"),
      "pfn:dark:openai.chatgpt_2p2nqsd0c76g0",
    );
    assert.equal(
      mod.getAppIconCacheKey("exe", "C:/App/Foo.EXE", "light"),
      "exe:light:c:\\app\\foo.exe",
    );

    const pDark1 = mod.loadAppIcon("package", "OpenAI.ChatGPT_2p2nqsd0c76g0", "dark");
    const pDark2 = mod.loadAppIcon("package", "OpenAI.ChatGPT_2p2nqsd0c76g0", "dark");
    const pLight = mod.loadAppIcon("package", "OpenAI.ChatGPT_2p2nqsd0c76g0", "light");
    const pExeLight = mod.loadAppIcon("exe", "C:\\App\\Demo.exe", "light");

    assert.equal(invokeCalls.length, 3);
    assert.deepEqual(invokeCalls[0], {
      cmd: "get_package_icon",
      args: { packageFamily: "OpenAI.ChatGPT_2p2nqsd0c76g0", theme: "dark" },
    });
    assert.deepEqual(invokeCalls[1], {
      cmd: "get_package_icon",
      args: { packageFamily: "OpenAI.ChatGPT_2p2nqsd0c76g0", theme: "light" },
    });
    assert.deepEqual(invokeCalls[2], {
      cmd: "get_exe_icon",
      args: { path: "C:\\App\\Demo.exe", theme: "light" },
    });

    const darkIcon = { dataUrl: "data:image/png;base64,DARK", backplate: "none" };
    const lightIcon = { dataUrl: "data:image/png;base64,LIGHT", backplate: "dark" };
    const exeIcon = { dataUrl: "data:image/png;base64,EXE", backplate: "light" };

    resolvers.get("get_package_icon:dark:OpenAI.ChatGPT_2p2nqsd0c76g0")(darkIcon);
    resolvers.get("get_package_icon:light:OpenAI.ChatGPT_2p2nqsd0c76g0")(lightIcon);
    resolvers.get("get_exe_icon:light:C:\\App\\Demo.exe")(exeIcon);

    const [rDark1, rDark2, rLight, rExeLight] = await Promise.all([
      pDark1,
      pDark2,
      pLight,
      pExeLight,
    ]);
    assert.deepEqual(rDark1, darkIcon);
    assert.deepEqual(rDark2, darkIcon);
    assert.deepEqual(rLight, lightIcon);
    assert.deepEqual(rExeLight, exeIcon);

    // Subsequent calls hit cache without extra IPC invocations
    const cachedDark = await mod.loadAppIcon("package", "OpenAI.ChatGPT_2p2nqsd0c76g0", "dark");
    const cachedLight = await mod.loadAppIcon("package", "OpenAI.ChatGPT_2p2nqsd0c76g0", "light");
    assert.equal(invokeCalls.length, 3);
    assert.deepEqual(cachedDark, darkIcon);
    assert.deepEqual(cachedLight, lightIcon);
  });
});

describe("RuleAppIcon and CompactProcessIcon theme switching", () => {
  it("renders theme-specific cached icons and applies backplate classes only when needed", async () => {
    mod.clearAppIconCache();
    invokeCalls = [];

    const pfn = "OpenAI.ChatGPT_2p2nqsd0c76g0";
    invokeHandler = async (_cmd, args) => {
      if (args.theme === "dark") {
        return { dataUrl: "data:image/png;base64,DARK_ICON", backplate: "none" };
      }
      return { dataUrl: "data:image/png;base64,LIGHT_ICON", backplate: "dark" };
    };

    await mod.loadAppIcon("package", pfn, "dark");
    await mod.loadAppIcon("package", pfn, "light");

    mod.applyResolvedTheme("dark");
    const ruleDarkHtml = renderToStaticMarkup(
      React.createElement(mod.RuleAppIcon, {
        matchMode: "package_family",
        pattern: pfn,
        iconTone: "blue",
      }),
    );
    assert.match(ruleDarkHtml, /src="data:image\/png;base64,DARK_ICON"/);
    assert.doesNotMatch(ruleDarkHtml, /icon-backplate-/);

    const compactDarkHtml = renderToStaticMarkup(
      React.createElement(mod.CompactProcessIcon, {
        packageFamily: pfn,
      }),
    );
    assert.match(compactDarkHtml, /src="data:image\/png;base64,DARK_ICON"/);
    assert.doesNotMatch(compactDarkHtml, /icon-backplate-/);

    mod.applyResolvedTheme("light");
    const ruleLightHtml = renderToStaticMarkup(
      React.createElement(mod.RuleAppIcon, {
        matchMode: "package_family",
        pattern: pfn,
        iconTone: "blue",
      }),
    );
    assert.match(ruleLightHtml, /src="data:image\/png;base64,LIGHT_ICON"/);
    assert.match(ruleLightHtml, /icon-backplate-dark/);

    const compactLightHtml = renderToStaticMarkup(
      React.createElement(mod.CompactProcessIcon, {
        packageFamily: pfn,
      }),
    );
    assert.match(compactLightHtml, /src="data:image\/png;base64,LIGHT_ICON"/);
    assert.match(compactLightHtml, /icon-backplate-dark/);
  });

  it("re-renders mounted RuleAppIcon on theme changes and ignores stale delayed responses", async () => {
    function createMountedHarness() {
      const states = [];
      const refs = [];
      const effects = [];
      const stores = [];
      let stateIdx = 0;
      let refIdx = 0;
      let effectIdx = 0;
      let storeIdx = 0;
      let renderFn = null;
      let lastTree = null;
      let isRendering = false;
      let pendingRerender = false;
      let mounted = false;

      function depsChanged(prev, next) {
        if (!prev || !next) return true;
        if (prev.length !== next.length) return true;
        return next.some((v, i) => !Object.is(v, prev[i]));
      }

      function renderNow() {
        if (!renderFn) return null;
        if (isRendering) {
          pendingRerender = true;
          return lastTree;
        }
        isRendering = true;
        try {
          do {
            pendingRerender = false;
            stateIdx = 0;
            refIdx = 0;
            effectIdx = 0;
            storeIdx = 0;
            const pendingEffects = [];
            const prevPending = currentPendingEffects;
            currentPendingEffects = pendingEffects;
            try {
              lastTree = renderFn();
            } finally {
              currentPendingEffects = prevPending;
            }
            for (const run of pendingEffects) {
              run();
            }
          } while (pendingRerender && mounted);
        } finally {
          isRendering = false;
        }
        return lastTree;
      }

      let currentPendingEffects = null;

      const hooks = {
        useState(init) {
          const idx = stateIdx++;
          if (states.length <= idx) {
            states.push(typeof init === "function" ? init() : init);
          }
          const setState = (updater) => {
            const next =
              typeof updater === "function" ? updater(states[idx]) : updater;
            if (!Object.is(states[idx], next)) {
              states[idx] = next;
              if (mounted) {
                renderNow();
              }
            }
          };
          return [states[idx], setState];
        },
        useRef(init) {
          const idx = refIdx++;
          if (refs.length <= idx) {
            refs.push({ current: init });
          }
          return refs[idx];
        },
        useEffect(fn, deps) {
          const idx = effectIdx++;
          const prev = effects[idx];
          if (!prev || depsChanged(prev.deps, deps)) {
            const slot = { deps: deps ? [...deps] : undefined, cleanup: prev?.cleanup };
            effects[idx] = slot;
            currentPendingEffects.push(() => {
              if (typeof slot.cleanup === "function") {
                slot.cleanup();
                slot.cleanup = undefined;
              }
              const ret = fn();
              if (typeof ret === "function") {
                slot.cleanup = ret;
              }
            });
          }
        },
        useSyncExternalStore(subscribe, getSnapshot) {
          const idx = storeIdx++;
          if (stores.length <= idx) {
            const unsub = subscribe(() => {
              if (mounted) {
                renderNow();
              }
            });
            stores.push({ unsub });
          }
          return getSnapshot();
        },
      };

      return {
        hooks,
        mount(fn) {
          renderFn = fn;
          mounted = true;
          return renderNow();
        },
        getTree() {
          return lastTree;
        },
        unmount() {
          mounted = false;
          for (const slot of effects) {
            if (slot && typeof slot.cleanup === "function") {
              slot.cleanup();
              slot.cleanup = undefined;
            }
          }
          for (const store of stores) {
            if (store && typeof store.unsub === "function") {
              store.unsub();
              store.unsub = undefined;
            }
          }
        },
      };
    }

    const harness = createMountedHarness();
    globalThis.__ANTLANE_MOUNT_HOOKS__ = harness.hooks;
    const mountedOutFile = path.join(tmpDir, "mounted-bundle.cjs");
    try {
      await esbuild.build({
        stdin: {
          contents: `
            export {
              applyResolvedTheme,
            } from "./src/theme.ts";
            export {
              RuleAppIcon,
              clearAppIconCache,
            } from "./src/components/RuleAppIcon.tsx";
          `,
          resolveDir: uiRoot,
          loader: "ts",
        },
        bundle: true,
        format: "cjs",
        platform: "node",
        jsx: "automatic",
        plugins: [
          {
            name: "mock-tauri-core",
            setup(build) {
              build.onResolve({ filter: /^@tauri-apps\/api\/core$/ }, () => ({
                path: "mock-tauri-core",
                namespace: "mock-tauri",
              }));
              build.onLoad({ filter: /.*/, namespace: "mock-tauri" }, () => ({
                contents: `export function invoke(cmd, args) { return globalThis.__ANTLANE_TEST_INVOKE__(cmd, args); }`,
                loader: "js",
              }));
            },
          },
          {
            name: "mock-react-hooks",
            setup(build) {
              build.onResolve({ filter: /^react$/ }, () => ({
                path: "mock-react",
                namespace: "mock-react",
              }));
              build.onLoad({ filter: /.*/, namespace: "mock-react" }, () => ({
                contents: `
                  export const useState = (init) => globalThis.__ANTLANE_MOUNT_HOOKS__.useState(init);
                  export const useRef = (init) => globalThis.__ANTLANE_MOUNT_HOOKS__.useRef(init);
                  export const useEffect = (fn, deps) => globalThis.__ANTLANE_MOUNT_HOOKS__.useEffect(fn, deps);
                  export const useSyncExternalStore = (sub, snap) => globalThis.__ANTLANE_MOUNT_HOOKS__.useSyncExternalStore(sub, snap);
                  export function createElement(type, props, ...children) {
                    return { type, props: { ...(props || {}), children } };
                  }
                `,
                loader: "js",
              }));
              build.onResolve({ filter: /^react\/jsx-runtime$/ }, () => ({
                path: "mock-jsx-runtime",
                namespace: "mock-jsx",
              }));
              build.onLoad({ filter: /.*/, namespace: "mock-jsx" }, () => ({
                contents: `
                  export function jsx(type, props) { return { type, props: props || {} }; }
                  export function jsxs(type, props) { return { type, props: props || {} }; }
                  export const Fragment = Symbol("Fragment");
                `,
                loader: "js",
              }));
            },
          },
        ],
        outfile: mountedOutFile,
      });

      const mountedMod = require(mountedOutFile);
      mountedMod.clearAppIconCache();
      invokeCalls = [];

      const resolvers = new Map();
      invokeHandler = (cmd, args) =>
        new Promise((resolve) => {
          resolvers.set(`${cmd}:${args.theme}:${args.packageFamily}`, resolve);
        });

      const flushMicrotasks = async () => {
        for (let i = 0; i < 6; i++) {
          await Promise.resolve();
        }
      };

      const pfn = "OpenAI.ChatGPT_2p2nqsd0c76g0";
      mountedMod.applyResolvedTheme("dark");

      harness.mount(() =>
        mountedMod.RuleAppIcon({
          matchMode: "package_family",
          pattern: pfn,
          iconTone: "blue",
        }),
      );

      assert.equal(invokeCalls.length, 1);
      assert.deepEqual(invokeCalls[0], {
        cmd: "get_package_icon",
        args: { packageFamily: pfn, theme: "dark" },
      });

      // Switch to light theme while dark request is still pending
      mountedMod.applyResolvedTheme("light");
      assert.equal(invokeCalls.length, 2);
      assert.deepEqual(invokeCalls[1], {
        cmd: "get_package_icon",
        args: { packageFamily: pfn, theme: "light" },
      });

      // Resolve light request first
      resolvers.get(`get_package_icon:light:${pfn}`)({
        dataUrl: "data:image/png;base64,LIGHT_MOUNTED",
        backplate: "dark",
      });
      await flushMicrotasks();

      let tree = harness.getTree();
      assert.equal(tree.props.className, "rule-app-icon has-image icon-backplate-dark");
      assert.equal(tree.props.children.props.src, "data:image/png;base64,LIGHT_MOUNTED");

      // Now resolve stale dark request; mounted view must stay on LIGHT_MOUNTED
      resolvers.get(`get_package_icon:dark:${pfn}`)({
        dataUrl: "data:image/png;base64,STALE_DARK",
        backplate: "none",
      });
      await flushMicrotasks();

      tree = harness.getTree();
      assert.equal(tree.props.className, "rule-app-icon has-image icon-backplate-dark");
      assert.equal(tree.props.children.props.src, "data:image/png;base64,LIGHT_MOUNTED");

      // Switching back to dark serves the cached dark icon synchronously
      mountedMod.applyResolvedTheme("dark");
      tree = harness.getTree();
      assert.equal(tree.props.className, "rule-app-icon has-image");
      assert.equal(tree.props.children.props.src, "data:image/png;base64,STALE_DARK");
      assert.equal(invokeCalls.length, 2);
    } finally {
      harness.unmount();
      delete globalThis.__ANTLANE_MOUNT_HOOKS__;
    }
  });
});
