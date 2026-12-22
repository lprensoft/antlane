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
});
