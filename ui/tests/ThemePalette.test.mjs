import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const uiRoot = path.resolve(__dirname, "..");
const require = createRequire(path.join(uiRoot, "package.json"));
const esbuild = require("esbuild");

let tmpDir;
let mod;
let prevDocument;
let prevWindow;

function makeMockDocument() {
  const elements = new Map();
  return {
    documentElement: {
      dataset: { theme: "dark" },
      style: { colorScheme: "dark", setProperty() {} },
    },
    head: {
      appendChild(el) {
        if (el && el.id) {
          elements.set(el.id, el);
        }
      },
    },
    getElementById(id) {
      return elements.get(id) ?? null;
    },
    createElement(tag) {
      const el = {
        tagName: tag.toUpperCase(),
        id: "",
        textContent: "",
        remove() {
          if (el.id) elements.delete(el.id);
        },
      };
      return el;
    },
  };
}

before(async () => {
  prevDocument = globalThis.document;
  prevWindow = globalThis.window;

  globalThis.document = makeMockDocument();
  globalThis.window = {};

  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-theme-palette-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          BUILTIN_THEME_PALETTES,
          CUSTOM_THEME_STYLE_ID,
          DEFAULT_THEME_PALETTE,
          THEME_PALETTE_CSS_ID_STORAGE_KEY,
          THEME_PALETTE_CSS_STORAGE_KEY,
          THEME_PALETTE_STORAGE_KEY,
          THEME_PALETTE_TEXTURE_STORAGE_KEY,
          applyThemePalette,
          getStoredThemePalette,
          isCustomThemePalette,
          isThemePalette,
          normalizeThemePalette,
          readStoredThemePaletteOrNull,
          resolveBackupRestoredPalette,
        } from "./src/theme.ts";
        export { translate } from "./src/i18n.ts";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    plugins: [
      {
        name: "mock-tauri-core",
        setup(build) {
          build.onResolve({ filter: /^@tauri-apps\/api\/core$/ }, () => ({
            path: "mock-tauri-core",
            namespace: "mock",
          }));
          build.onLoad({ filter: /.*/, namespace: "mock" }, () => ({
            contents: `export function invoke() { return Promise.resolve(null); }`,
            loader: "js",
          }));
        },
      },
    ],
    outfile: outFile,
  });

  mod = require(outFile);
});

after(() => {
  if (prevDocument === undefined) {
    delete globalThis.document;
  } else {
    globalThis.document = prevDocument;
  }
  if (prevWindow === undefined) {
    delete globalThis.window;
  } else {
    globalThis.window = prevWindow;
  }
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("theme palette validation and normalization", () => {
  it("accepts built-in and valid custom palettes and rejects malformed values", () => {
    assert.equal(mod.DEFAULT_THEME_PALETTE, "default");
    assert.equal(mod.isThemePalette("default"), true);
    assert.equal(mod.isThemePalette("atelier"), true);
    assert.equal(mod.isThemePalette("spring"), true);
    assert.equal(mod.isThemePalette("eve"), true);
    assert.equal(mod.isCustomThemePalette("spring"), false);
    assert.equal(mod.isCustomThemePalette("eve"), false);
    // Built-in ids live outside the custom: namespace, so existing custom
    // themes that happen to use the same slug keep working.
    assert.equal(mod.isCustomThemePalette("custom:spring"), true);
    assert.equal(mod.isCustomThemePalette("custom:eve"), true);
    assert.equal(mod.isThemePalette("custom:nord-frost"), true);
    assert.equal(mod.isCustomThemePalette("custom:nord-frost"), true);
    assert.equal(mod.isCustomThemePalette("custom:a"), true);
    assert.equal(mod.isCustomThemePalette("custom:0-theme-99"), true);
    assert.equal(mod.isCustomThemePalette("default"), false);
    assert.equal(mod.isCustomThemePalette("atelier"), false);

    for (const bad of [
      "unknown",
      "",
      null,
      undefined,
      "custom:",
      "custom:default",
      "custom:atelier",
      "custom:UPPER",
      "custom:-leading",
      "custom:../evil",
      `custom:${"a".repeat(41)}`,
    ]) {
      assert.equal(mod.isThemePalette(bad), false, `expected invalid: ${String(bad)}`);
      assert.equal(mod.normalizeThemePalette(bad), "default");
    }

    assert.equal(mod.normalizeThemePalette("atelier"), "atelier");
    assert.equal(mod.normalizeThemePalette("spring"), "spring");
    assert.equal(mod.normalizeThemePalette("eve"), "eve");
    assert.equal(mod.normalizeThemePalette("Spring"), "default");
    assert.equal(mod.normalizeThemePalette(" eve "), "default");
    assert.equal(mod.normalizeThemePalette("default"), "default");
    assert.equal(mod.normalizeThemePalette("custom:nord-frost"), "custom:nord-frost");
  });
});

describe("theme palette storage and fallback resolution", () => {
  it("reads localStorage, falls back to __ANTLANE_PALETTE__, and defaults cleanly", () => {
    const createStorage = (map) => ({
      getItem: (key) => (Object.prototype.hasOwnProperty.call(map, key) ? map[key] : null),
    });

    globalThis.window = {};
    assert.equal(mod.readStoredThemePaletteOrNull(createStorage({})), null);
    assert.equal(mod.getStoredThemePalette(createStorage({})), "default");

    assert.equal(
      mod.readStoredThemePaletteOrNull(
        createStorage({ [mod.THEME_PALETTE_STORAGE_KEY]: "atelier" }),
      ),
      "atelier",
    );
    assert.equal(
      mod.getStoredThemePalette(
        createStorage({ [mod.THEME_PALETTE_STORAGE_KEY]: "custom:nord-frost" }),
      ),
      "custom:nord-frost",
    );

    // Invalid stored value falls through to injected native palette or default
    globalThis.window = { __ANTLANE_PALETTE__: "atelier" };
    assert.equal(
      mod.readStoredThemePaletteOrNull(
        createStorage({ [mod.THEME_PALETTE_STORAGE_KEY]: "invalid" }),
      ),
      null,
    );
    assert.equal(
      mod.getStoredThemePalette(
        createStorage({ [mod.THEME_PALETTE_STORAGE_KEY]: "invalid" }),
      ),
      "atelier",
    );

    // Explicit stored "default" overrides injected "atelier"
    assert.equal(
      mod.getStoredThemePalette(
        createStorage({ [mod.THEME_PALETTE_STORAGE_KEY]: "default" }),
      ),
      "default",
    );

    // Invalid injected value falls back to "default"
    globalThis.window = { __ANTLANE_PALETTE__: "evil" };
    assert.equal(mod.getStoredThemePalette(createStorage({})), "default");

    // Storage throwing errors falls back gracefully
    globalThis.window = { __ANTLANE_PALETTE__: "atelier" };
    const throwingStorage = {
      getItem() {
        throw new Error("denied");
      },
    };
    assert.equal(mod.readStoredThemePaletteOrNull(throwingStorage), null);
    assert.equal(mod.getStoredThemePalette(throwingStorage), "atelier");
  });
});

describe("applyThemePalette and DOM coexistence with data-theme", () => {
  it("sets and clears dataset.palette, texture, and custom style tag cleanly", () => {
    const mockDoc = makeMockDocument();
    globalThis.document = mockDoc;
    const root = mockDoc.documentElement;

    mod.applyThemePalette("custom:nord-frost", root, {
      css: `html[data-palette="custom:nord-frost"] { --accent: #88c0d0; }`,
      hasTexture: true,
    });
    assert.equal(root.dataset.palette, "custom:nord-frost");
    assert.equal(root.dataset.paletteTexture, "on");
    assert.equal(root.dataset.theme, "dark");
    assert.ok(mockDoc.getElementById(mod.CUSTOM_THEME_STYLE_ID));

    mod.applyThemePalette("atelier", root);
    assert.equal(root.dataset.palette, "atelier");
    assert.equal("paletteTexture" in root.dataset, false);
    assert.equal(mockDoc.getElementById(mod.CUSTOM_THEME_STYLE_ID), null);

    for (const festive of ["spring", "eve"]) {
      mod.applyThemePalette("custom:nord-frost", root, {
        css: `html[data-palette="custom:nord-frost"] { --accent: #88c0d0; }`,
        hasTexture: true,
      });
      mod.applyThemePalette(festive, root);
      assert.equal(root.dataset.palette, festive);
      assert.equal("paletteTexture" in root.dataset, false);
      assert.equal(mockDoc.getElementById(mod.CUSTOM_THEME_STYLE_ID), null);
      assert.equal(root.dataset.theme, "dark");
    }

    mod.applyThemePalette("default", root);
    assert.equal("palette" in root.dataset, false);
    assert.equal("paletteTexture" in root.dataset, false);
    assert.equal(root.dataset.theme, "dark");

    // Custom palette without CSS falls back cleanly to default
    mod.applyThemePalette("custom:missing", root);
    assert.equal("palette" in root.dataset, false);
    assert.equal("paletteTexture" in root.dataset, false);
  });
});

describe("builtin theme palette catalog and i18n coverage", () => {
  it("lists all built-in palettes and translates all theme manager keys across four locales", () => {
    assert.deepEqual(
      mod.BUILTIN_THEME_PALETTES.map((p) => p.id),
      ["default", "atelier", "spring", "eve"],
    );

    const locales = ["zh-CN", "zh-TW", "en", "ru"];
    const keys = [
      ...mod.BUILTIN_THEME_PALETTES.map((p) => p.labelKey),
      "settings.themeTitle",
      "settings.themeAria",
      "settings.themePaletteTitle",
      "settings.themePaletteDesc",
      "settings.themePaletteAria",
      "themeManager.openBtn",
      "themeManager.title",
      "themeManager.subtitle",
      "themeManager.importBtn",
      "themeManager.exportBtn",
      "themeManager.exportAria",
      "themeManager.exportTemplateHint",
      "themeManager.themeExported",
      "themeManager.templateExported",
      "themeManager.previewTitle",
      "themeManager.newThemeBadge",
      "themeManager.overwriteBadge",
      "themeManager.overwriteWarning",
      "themeManager.overwriteActiveWarning",
      "themeManager.textureBadge",
      "themeManager.textureBadgeShort",
      "themeManager.variantDefined",
      "themeManager.variantInherited",
      "themeManager.warningsTitle",
      "themeManager.importOnlyBtn",
      "themeManager.overwriteAndApplyBtn",
      "themeManager.importAndApplyBtn",
      "themeManager.importedAndApplied",
      "themeManager.importedOnly",
      "themeManager.builtinBadge",
      "themeManager.activeBadge",
      "themeManager.builtinDefaultDesc",
      "themeManager.builtinAtelierDesc",
      "themeManager.builtinSpringDesc",
      "themeManager.builtinEveDesc",
      "themeManager.emptyCustom",
      "themeManager.useBtn",
      "themeManager.inUseBtn",
      "themeManager.deleteBtn",
      "themeManager.deleteAria",
      "themeManager.deleted",
      "themeManager.deletedFallback",
      "themeManager.backupMissingFallback",
      "themeManager.backupVerifyFailed",
      "themeManager.loadingCustom",
      "themeManager.loadError",
      "themeManager.retryLoadBtn",
    ];
    for (const locale of locales) {
      for (const key of keys) {
        const value = mod.translate(locale, key);
        assert.equal(typeof value, "string");
        assert.ok(value.trim().length > 0, `empty translation for ${locale}:${key}`);
        assert.notEqual(value, key, `missing translation for ${locale}:${key}`);
      }
    }
  });
});

describe("index.html pre-paint palette script parity with theme.ts", () => {
  it("matches applyThemePalette(getStoredThemePalette(...)) across built-in and custom palettes", () => {
    const html = fs.readFileSync(path.join(uiRoot, "index.html"), "utf8");
    const match = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(match, "index.html inline pre-paint script must exist");
    const inlineScript = match[1];

    const customCss = `html[data-palette="custom:nord-frost"]{--accent:#88c0d0;}`;
    const cases = [
      {
        name: "invalid localStorage falls back to injected atelier",
        storage: { [mod.THEME_PALETTE_STORAGE_KEY]: "invalid" },
        windowInject: { __ANTLANE_PALETTE__: "atelier" },
        expectedPalette: "atelier",
        expectedTexture: undefined,
        expectedStyle: false,
      },
      {
        name: "explicit default overrides injected atelier",
        storage: { [mod.THEME_PALETTE_STORAGE_KEY]: "default" },
        windowInject: { __ANTLANE_PALETTE__: "atelier" },
        expectedPalette: undefined,
        expectedTexture: undefined,
        expectedStyle: false,
      },
      {
        name: "empty localStorage falls back to injected atelier",
        storage: {},
        windowInject: { __ANTLANE_PALETTE__: "atelier" },
        expectedPalette: "atelier",
        expectedTexture: undefined,
        expectedStyle: false,
      },
      {
        name: "invalid localStorage and invalid injected clear palette",
        storage: { [mod.THEME_PALETTE_STORAGE_KEY]: "invalid" },
        windowInject: { __ANTLANE_PALETTE__: "evil" },
        expectedPalette: undefined,
        expectedTexture: undefined,
        expectedStyle: false,
      },
      {
        name: "stored spring palette renders pre-paint",
        storage: { [mod.THEME_PALETTE_STORAGE_KEY]: "spring" },
        windowInject: { __ANTLANE_PALETTE__: "atelier" },
        expectedPalette: "spring",
        expectedTexture: undefined,
        expectedStyle: false,
      },
      {
        name: "empty localStorage falls back to injected eve",
        storage: {},
        windowInject: { __ANTLANE_PALETTE__: "eve" },
        expectedPalette: "eve",
        expectedTexture: undefined,
        expectedStyle: false,
      },
      {
        name: "stored eve palette drops stale custom cache",
        storage: {
          [mod.THEME_PALETTE_STORAGE_KEY]: "eve",
          [mod.THEME_PALETTE_CSS_ID_STORAGE_KEY]: "custom:nord-frost",
          [mod.THEME_PALETTE_CSS_STORAGE_KEY]: customCss,
          [mod.THEME_PALETTE_TEXTURE_STORAGE_KEY]: "1",
        },
        windowInject: {},
        expectedPalette: "eve",
        expectedTexture: undefined,
        expectedStyle: false,
      },
      {
        name: "custom palette with matching cached CSS and texture renders pre-paint",
        storage: {
          [mod.THEME_PALETTE_STORAGE_KEY]: "custom:nord-frost",
          [mod.THEME_PALETTE_CSS_ID_STORAGE_KEY]: "custom:nord-frost",
          [mod.THEME_PALETTE_CSS_STORAGE_KEY]: customCss,
          [mod.THEME_PALETTE_TEXTURE_STORAGE_KEY]: "1",
        },
        windowInject: {},
        expectedPalette: "custom:nord-frost",
        expectedTexture: "on",
        expectedStyle: true,
      },
      {
        name: "custom palette with injected CSS wins without localStorage cache",
        storage: {},
        windowInject: {
          __ANTLANE_PALETTE__: "custom:nord-frost",
          __ANTLANE_CUSTOM_THEME_CSS__: customCss,
          __ANTLANE_CUSTOM_THEME_HAS_TEXTURE__: true,
        },
        expectedPalette: "custom:nord-frost",
        expectedTexture: "on",
        expectedStyle: true,
      },
      {
        name: "custom palette missing CSS safely falls back to default",
        storage: {
          [mod.THEME_PALETTE_STORAGE_KEY]: "custom:nord-frost",
        },
        windowInject: {},
        expectedPalette: undefined,
        expectedTexture: undefined,
        expectedStyle: false,
      },
      {
        name: "custom palette with mismatched cached CSS id falls back to default",
        storage: {
          [mod.THEME_PALETTE_STORAGE_KEY]: "custom:nord-frost",
          [mod.THEME_PALETTE_CSS_ID_STORAGE_KEY]: "custom:other",
          [mod.THEME_PALETTE_CSS_STORAGE_KEY]: customCss,
        },
        windowInject: {},
        expectedPalette: undefined,
        expectedTexture: undefined,
        expectedStyle: false,
      },
    ];

    for (const tc of cases) {
      const storageApi = {
        getItem: (key) =>
          Object.prototype.hasOwnProperty.call(tc.storage, key)
            ? tc.storage[key]
            : null,
      };
      const htmlDoc = makeMockDocument();
      htmlDoc.documentElement.dataset.palette = "stale";
      htmlDoc.documentElement.dataset.paletteTexture = "on";
      const sandbox = {
        localStorage: storageApi,
        document: htmlDoc,
        window: {
          innerWidth: 1120,
          matchMedia: () => ({ matches: true }),
          ...tc.windowInject,
        },
      };
      vm.runInNewContext(inlineScript, sandbox);

      const prevWin = globalThis.window;
      const prevDoc = globalThis.document;
      const themeDoc = makeMockDocument();
      themeDoc.documentElement.dataset.palette = "stale";
      themeDoc.documentElement.dataset.paletteTexture = "on";
      globalThis.window = { ...tc.windowInject, localStorage: storageApi };
      globalThis.document = themeDoc;
      try {
        mod.applyThemePalette(
          mod.getStoredThemePalette(storageApi),
          themeDoc.documentElement,
        );
      } finally {
        globalThis.window = prevWin;
        globalThis.document = prevDoc;
      }

      assert.equal(htmlDoc.documentElement.dataset.palette, tc.expectedPalette, tc.name);
      assert.equal(themeDoc.documentElement.dataset.palette, tc.expectedPalette, tc.name);
      assert.equal(
        htmlDoc.documentElement.dataset.paletteTexture,
        tc.expectedTexture,
        tc.name,
      );
      assert.equal(
        themeDoc.documentElement.dataset.paletteTexture,
        tc.expectedTexture,
        tc.name,
      );
      assert.equal(
        Boolean(htmlDoc.getElementById(mod.CUSTOM_THEME_STYLE_ID)),
        tc.expectedStyle,
        tc.name,
      );
      assert.equal(
        Boolean(themeDoc.getElementById(mod.CUSTOM_THEME_STYLE_ID)),
        tc.expectedStyle,
        tc.name,
      );
    }
  });

  it("clears stale custom cache when native __ANTLANE_PALETTE_FALLBACK__ is true", () => {
    const html = fs.readFileSync(path.join(uiRoot, "index.html"), "utf8");
    const match = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(match, "index.html inline pre-paint script must exist");
    const inlineScript = match[1];

    const data = new Map([
      [mod.THEME_PALETTE_STORAGE_KEY, "custom:deleted"],
      [mod.THEME_PALETTE_CSS_ID_STORAGE_KEY, "custom:deleted"],
      [mod.THEME_PALETTE_CSS_STORAGE_KEY, 'html[data-palette="custom:deleted"]{--accent:#fff;}'],
      [mod.THEME_PALETTE_TEXTURE_STORAGE_KEY, "1"],
    ]);
    const storageApi = {
      getItem: (key) => (data.has(key) ? data.get(key) : null),
      setItem: (key, val) => data.set(key, String(val)),
      removeItem: (key) => data.delete(key),
    };
    const htmlDoc = makeMockDocument();
    htmlDoc.documentElement.dataset.palette = "custom:deleted";
    htmlDoc.documentElement.dataset.paletteTexture = "on";
    const staleStyle = htmlDoc.createElement("style");
    staleStyle.id = mod.CUSTOM_THEME_STYLE_ID;
    staleStyle.textContent = "stale";
    htmlDoc.head.appendChild(staleStyle);

    vm.runInNewContext(inlineScript, {
      localStorage: storageApi,
      document: htmlDoc,
      window: {
        innerWidth: 1120,
        matchMedia: () => ({ matches: true }),
        __ANTLANE_PALETTE__: "default",
        __ANTLANE_PALETTE_FALLBACK__: true,
      },
    });

    assert.equal(data.get(mod.THEME_PALETTE_STORAGE_KEY), "default");
    assert.equal(data.has(mod.THEME_PALETTE_CSS_ID_STORAGE_KEY), false);
    assert.equal(data.has(mod.THEME_PALETTE_CSS_STORAGE_KEY), false);
    assert.equal(data.has(mod.THEME_PALETTE_TEXTURE_STORAGE_KEY), false);
    assert.equal(htmlDoc.documentElement.dataset.palette, undefined);
    assert.equal(htmlDoc.documentElement.dataset.paletteTexture, undefined);
    assert.equal(Boolean(htmlDoc.getElementById(mod.CUSTOM_THEME_STYLE_ID)), false);

    // Also verify getStoredThemePalette() respects native fallback flag
    const prevWin = globalThis.window;
    globalThis.window = {
      localStorage: {
        getItem: () => "custom:deleted",
      },
      __ANTLANE_PALETTE__: "default",
      __ANTLANE_PALETTE_FALLBACK__: true,
    };
    try {
      assert.equal(mod.getStoredThemePalette(), "default");
    } finally {
      globalThis.window = prevWin;
    }
  });
});

describe("useTheme custom theme loading error resilience", () => {
  it("preserves custom palette on list_custom_themes failure and falls back on confirmed empty list", async () => {
    function createMountedHarness() {
      const states = [];
      const refs = [];
      const effects = [];
      let stateIdx = 0;
      let refIdx = 0;
      let effectIdx = 0;
      let renderFn = null;
      let lastResult = null;
      let isRendering = false;
      let pendingRerender = false;
      let mounted = false;
      let currentPendingEffects = null;

      function depsChanged(prev, next) {
        if (!prev || !next) return true;
        if (prev.length !== next.length) return true;
        return next.some((v, i) => !Object.is(v, prev[i]));
      }

      function renderNow() {
        if (!renderFn) return null;
        if (isRendering) {
          pendingRerender = true;
          return lastResult;
        }
        isRendering = true;
        try {
          do {
            pendingRerender = false;
            stateIdx = 0;
            refIdx = 0;
            effectIdx = 0;
            const pendingEffects = [];
            const prevPending = currentPendingEffects;
            currentPendingEffects = pendingEffects;
            try {
              lastResult = renderFn();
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
        return lastResult;
      }

      return {
        hooks: {
          useState(init) {
            const idx = stateIdx++;
            if (states.length <= idx) {
              states.push(typeof init === "function" ? init() : init);
            }
            const setState = (updater) => {
              const next = typeof updater === "function" ? updater(states[idx]) : updater;
              if (!Object.is(states[idx], next)) {
                states[idx] = next;
                if (mounted) renderNow();
              }
            };
            return [states[idx], setState];
          },
          useRef(init) {
            const idx = refIdx++;
            if (refs.length <= idx) refs.push({ current: init });
            return refs[idx];
          },
          useCallback(fn) {
            return fn;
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
                if (typeof ret === "function") slot.cleanup = ret;
              });
            }
          },
          useSyncExternalStore(_sub, snap) {
            return snap();
          },
        },
        mount(fn) {
          renderFn = fn;
          mounted = true;
          return renderNow();
        },
        getResult: () => lastResult,
        unmount() {
          mounted = false;
          for (const slot of effects) {
            if (slot && typeof slot.cleanup === "function") slot.cleanup();
          }
        },
      };
    }

    const flushMicrotasks = async () => {
      for (let i = 0; i < 8; i++) await Promise.resolve();
    };

    const customCss = 'html[data-palette="custom:nord-frost"]{--accent:#88c0d0;}';
    const makeStore = (initial) => {
      const map = new Map(Object.entries(initial));
      return {
        map,
        api: {
          getItem: (k) => (map.has(k) ? map.get(k) : null),
          setItem: (k, v) => map.set(k, String(v)),
          removeItem: (k) => map.delete(k),
        },
      };
    };

    const hookOutFile = path.join(tmpDir, "use-theme-bundle.cjs");
    await esbuild.build({
      stdin: {
        contents: `export { useTheme } from "./src/theme.ts";`,
        resolveDir: uiRoot,
        loader: "ts",
      },
      bundle: true,
      format: "cjs",
      platform: "node",
      plugins: [
        {
          name: "mock-tauri-core",
          setup(build) {
            build.onResolve({ filter: /^@tauri-apps\/api\/core$/ }, () => ({
              path: "mock-tauri-core",
              namespace: "mock-tauri",
            }));
            build.onLoad({ filter: /.*/, namespace: "mock-tauri" }, () => ({
              contents: `export function invoke(cmd, args) { return globalThis.__ANTLANE_THEME_TEST_INVOKE__(cmd, args); }`,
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
                export const useState = (init) => globalThis.__ANTLANE_THEME_HOOKS__.useState(init);
                export const useRef = (init) => globalThis.__ANTLANE_THEME_HOOKS__.useRef(init);
                export const useEffect = (fn, deps) => globalThis.__ANTLANE_THEME_HOOKS__.useEffect(fn, deps);
                export const useCallback = (fn) => globalThis.__ANTLANE_THEME_HOOKS__.useCallback(fn);
                export const useSyncExternalStore = (sub, snap) => globalThis.__ANTLANE_THEME_HOOKS__.useSyncExternalStore(sub, snap);
              `,
              loader: "js",
            }));
          },
        },
      ],
      outfile: hookOutFile,
    });
    const { useTheme } = require(hookOutFile);

    const prevWin = globalThis.window;
    const prevDoc = globalThis.document;
    const prevStorage = globalThis.localStorage;
    const runScenario = async (shouldFail) => {
      const store = makeStore({
        [mod.THEME_PALETTE_STORAGE_KEY]: "custom:nord-frost",
        [mod.THEME_PALETTE_CSS_ID_STORAGE_KEY]: "custom:nord-frost",
        [mod.THEME_PALETTE_CSS_STORAGE_KEY]: customCss,
      });
      const mockDoc = makeMockDocument();
      const setPaletteCalls = [];
      globalThis.localStorage = store.api;
      globalThis.document = mockDoc;
      globalThis.window = {
        localStorage: store.api,
        matchMedia: () => ({
          matches: true,
          addEventListener() {},
          removeEventListener() {},
        }),
      };
      globalThis.__ANTLANE_THEME_TEST_INVOKE__ = async (cmd, args) => {
        if (cmd === "list_custom_themes") {
          if (shouldFail) throw new Error("IPC timeout");
          return [];
        }
        if (cmd === "set_window_theme_palette") {
          setPaletteCalls.push(args.palette);
          return args.palette;
        }
        if (cmd === "is_window_mica_active") return false;
        if (cmd === "set_window_theme") return "dark";
        return null;
      };
      const harness = createMountedHarness();
      globalThis.__ANTLANE_THEME_HOOKS__ = harness.hooks;
      try {
        harness.mount(() => useTheme());
        await flushMicrotasks();
        return {
          result: harness.getResult(),
          storeMap: store.map,
          setPaletteCalls,
          paletteAttr: mockDoc.documentElement.dataset.palette,
        };
      } finally {
        harness.unmount();
        delete globalThis.__ANTLANE_THEME_HOOKS__;
        delete globalThis.__ANTLANE_THEME_TEST_INVOKE__;
      }
    };

    try {
      const onError = await runScenario(true);
      assert.equal(onError.result.themePalette, "custom:nord-frost");
      assert.equal(onError.result.customThemesLoadState, "error");
      assert.equal(onError.storeMap.get(mod.THEME_PALETTE_STORAGE_KEY), "custom:nord-frost");
      assert.equal(onError.storeMap.get(mod.THEME_PALETTE_CSS_STORAGE_KEY), customCss);
      assert.deepEqual(onError.setPaletteCalls, []);
      assert.equal(onError.paletteAttr, "custom:nord-frost");

      const onEmpty = await runScenario(false);
      assert.equal(onEmpty.result.themePalette, "default");
      assert.equal(onEmpty.result.customThemesLoadState, "loaded");
      assert.equal(onEmpty.storeMap.get(mod.THEME_PALETTE_STORAGE_KEY), "default");
      assert.equal(onEmpty.storeMap.has(mod.THEME_PALETTE_CSS_STORAGE_KEY), false);
      assert.deepEqual(onEmpty.setPaletteCalls, ["default"]);
      assert.equal(onEmpty.paletteAttr, undefined);

      // Optimistic sync scenarios when subsequent list_custom_themes refresh fails
      const runMutationScenario = async (initialStorage, initialThemes, action) => {
        const store = makeStore(initialStorage);
        const mockDoc = makeMockDocument();
        let listCalls = 0;
        const setPaletteCalls = [];
        globalThis.localStorage = store.api;
        globalThis.document = mockDoc;
        globalThis.window = {
          localStorage: store.api,
          matchMedia: () => ({
            matches: true,
            addEventListener() {},
            removeEventListener() {},
          }),
        };
        globalThis.__ANTLANE_THEME_TEST_INVOKE__ = async (cmd, args) => {
          if (cmd === "list_custom_themes") {
            listCalls += 1;
            if (listCalls === 1) return initialThemes;
            throw new Error("refresh failed");
          }
          if (cmd === "set_window_theme_palette") {
            setPaletteCalls.push(args.palette);
            return args.palette;
          }
          if (cmd === "is_window_mica_active") return false;
          if (cmd === "set_window_theme") return "dark";
          return null;
        };
        const harness = createMountedHarness();
        globalThis.__ANTLANE_THEME_HOOKS__ = harness.hooks;
        try {
          harness.mount(() => useTheme());
          await flushMicrotasks();
          await action(harness.getResult());
          await flushMicrotasks();
          return {
            result: harness.getResult(),
            storeMap: store.map,
            setPaletteCalls,
            paletteAttr: mockDoc.documentElement.dataset.palette,
            styleCss: mockDoc.getElementById(mod.CUSTOM_THEME_STYLE_ID)?.textContent ?? null,
          };
        } finally {
          harness.unmount();
          delete globalThis.__ANTLANE_THEME_HOOKS__;
          delete globalThis.__ANTLANE_THEME_TEST_INVOKE__;
        }
      };

      const themeV1 = {
        id: "nord-frost",
        palette_id: "custom:nord-frost",
        name: "Nord Frost",
        has_texture: false,
        css: 'html[data-palette="custom:nord-frost"]{--accent:#88c0d0;}',
      };
      const themeV2 = {
        id: "nord-frost",
        palette_id: "custom:nord-frost",
        name: "Nord Frost v2",
        has_texture: false,
        css: 'html[data-palette="custom:nord-frost"]{--accent:#ff8844;}',
      };
      const newTheme = {
        id: "sunset-amber",
        palette_id: "custom:sunset-amber",
        name: "Sunset Amber",
        has_texture: false,
        css: 'html[data-palette="custom:sunset-amber"]{--accent:#f59e0b;}',
      };

      // 1) Overwrite active theme + refresh fails -> new CSS applied & cached
      const overwritten = await runMutationScenario(
        {
          [mod.THEME_PALETTE_STORAGE_KEY]: "custom:nord-frost",
          [mod.THEME_PALETTE_CSS_ID_STORAGE_KEY]: "custom:nord-frost",
          [mod.THEME_PALETTE_CSS_STORAGE_KEY]: themeV1.css,
        },
        [themeV1],
        async (api) => {
          api.upsertCustomTheme(themeV2);
          api.setThemePalette(themeV2.palette_id);
          await api.refreshCustomThemes();
        },
      );
      assert.equal(overwritten.result.themePalette, "custom:nord-frost");
      assert.equal(overwritten.styleCss, themeV2.css);
      assert.equal(overwritten.storeMap.get(mod.THEME_PALETTE_CSS_STORAGE_KEY), themeV2.css);

      // 2) Import & apply new theme + refresh fails -> new theme active, CSS injected & cached
      const imported = await runMutationScenario(
        { [mod.THEME_PALETTE_STORAGE_KEY]: "custom:nord-frost" },
        [themeV1],
        async (api) => {
          api.upsertCustomTheme(newTheme);
          api.setThemePalette(newTheme.palette_id);
          await api.refreshCustomThemes();
        },
      );
      assert.equal(imported.result.themePalette, "custom:sunset-amber");
      assert.equal(imported.paletteAttr, "custom:sunset-amber");
      assert.equal(imported.styleCss, newTheme.css);
      assert.equal(imported.storeMap.get(mod.THEME_PALETTE_STORAGE_KEY), "custom:sunset-amber");
      assert.equal(imported.storeMap.get(mod.THEME_PALETTE_CSS_STORAGE_KEY), newTheme.css);

      // 3) Delete active theme + refresh fails -> removed & safely on default
      const deleted = await runMutationScenario(
        {
          [mod.THEME_PALETTE_STORAGE_KEY]: "custom:nord-frost",
          [mod.THEME_PALETTE_CSS_ID_STORAGE_KEY]: "custom:nord-frost",
          [mod.THEME_PALETTE_CSS_STORAGE_KEY]: themeV1.css,
        },
        [themeV1],
        async (api) => {
          api.removeCustomTheme("nord-frost");
          api.setThemePalette("default");
          await api.refreshCustomThemes();
        },
      );
      assert.equal(deleted.result.customThemes.length, 0);
      assert.equal(deleted.result.themePalette, "default");
      assert.equal(deleted.paletteAttr, undefined);
      assert.equal(deleted.styleCss, null);
      assert.equal(deleted.storeMap.get(mod.THEME_PALETTE_STORAGE_KEY), "default");

      // 4) Out-of-order async refreshes: stale R1 resolving [A'] after R2 resolved [A', B]
      //    must NOT clobber B or reset persisted palette to default; stale rejecting R0 must
      //    NOT flip customThemesLoadState to error.
      const resolvers = [];
      const storeRace = makeStore({
        [mod.THEME_PALETTE_STORAGE_KEY]: "custom:nord-frost",
        [mod.THEME_PALETTE_CSS_ID_STORAGE_KEY]: "custom:nord-frost",
        [mod.THEME_PALETTE_CSS_STORAGE_KEY]: themeV1.css,
      });
      const mockDocRace = makeMockDocument();
      const raceSetPaletteCalls = [];
      let raceListCount = 0;
      globalThis.localStorage = storeRace.api;
      globalThis.document = mockDocRace;
      globalThis.window = {
        localStorage: storeRace.api,
        matchMedia: () => ({
          matches: true,
          addEventListener() {},
          removeEventListener() {},
        }),
      };
      globalThis.__ANTLANE_THEME_TEST_INVOKE__ = (cmd, args) => {
        if (cmd === "list_custom_themes") {
          raceListCount += 1;
          if (raceListCount === 1) {
            return Promise.resolve([themeV1]);
          }
          return new Promise((resolve, reject) => {
            resolvers.push({ resolve, reject });
          });
        }
        if (cmd === "set_window_theme_palette") {
          raceSetPaletteCalls.push(args.palette);
          return Promise.resolve(args.palette);
        }
        if (cmd === "is_window_mica_active") return Promise.resolve(false);
        if (cmd === "set_window_theme") return Promise.resolve("dark");
        return Promise.resolve(null);
      };
      const raceHarness = createMountedHarness();
      globalThis.__ANTLANE_THEME_HOOKS__ = raceHarness.hooks;
      try {
        raceHarness.mount(() => useTheme());
        await flushMicrotasks();

        // Overwrite A -> start R1 (resolvers[0])
        raceHarness.getResult().upsertCustomTheme(themeV2);
        const r1 = raceHarness.getResult().refreshCustomThemes();
        // Import & apply B -> start R2 (resolvers[1])
        raceHarness.getResult().upsertCustomTheme(newTheme);
        raceHarness.getResult().setThemePalette(newTheme.palette_id);
        const r2 = raceHarness.getResult().refreshCustomThemes();

        // R2 resolves first with [A', B]
        resolvers[1].resolve([themeV2, newTheme]);
        await r2;
        await flushMicrotasks();
        assert.equal(raceHarness.getResult().themePalette, "custom:sunset-amber");
        assert.equal(raceHarness.getResult().customThemesLoadState, "loaded");

        // Stale R1 resolves later with [A'] -> must be ignored completely
        const r1Val = await (async () => {
          resolvers[0].resolve([themeV2]);
          return r1;
        })();
        await flushMicrotasks();
        assert.equal(r1Val, null);
        assert.deepEqual(
          raceHarness.getResult().customThemes.map((t) => t.id),
          ["nord-frost", "sunset-amber"],
        );
        assert.equal(raceHarness.getResult().themePalette, "custom:sunset-amber");
        assert.equal(storeRace.map.get(mod.THEME_PALETTE_STORAGE_KEY), "custom:sunset-amber");
        assert.equal(raceSetPaletteCalls.includes("default"), false);

        // Stale rejecting R3 after newer R4 succeeds must NOT flip state to error
        const r3 = raceHarness.getResult().refreshCustomThemes();
        const r4 = raceHarness.getResult().refreshCustomThemes();
        resolvers[3].resolve([themeV2, newTheme]);
        await r4;
        await flushMicrotasks();
        resolvers[2].reject(new Error("stale failure"));
        await r3;
        await flushMicrotasks();
        assert.equal(raceHarness.getResult().customThemesLoadState, "loaded");
        assert.equal(raceHarness.getResult().themePalette, "custom:sunset-amber");
      } finally {
        raceHarness.unmount();
        delete globalThis.__ANTLANE_THEME_HOOKS__;
        delete globalThis.__ANTLANE_THEME_TEST_INVOKE__;
      }
    } finally {
      globalThis.window = prevWin;
      globalThis.document = prevDoc;
      if (prevStorage === undefined) {
        delete globalThis.localStorage;
      } else {
        globalThis.localStorage = prevStorage;
      }
    }
  });
});

describe("resolveBackupRestoredPalette", () => {
  it("re-verifies custom themes and preserves current palette when verification fails", async () => {
    const installed = [
      {
        id: "nord-frost",
        palette_id: "custom:nord-frost",
        name: "Nord Frost",
        has_texture: false,
        css: "",
      },
    ];
    let fetchCount = 0;

    // Built-in palette does not require refreshing custom themes
    const builtin = await mod.resolveBackupRestoredPalette("atelier", async () => {
      fetchCount += 1;
      return installed;
    });
    assert.deepEqual(builtin, { kind: "apply", palette: "atelier" });
    assert.equal(fetchCount, 0);

    for (const festive of ["spring", "eve"]) {
      const restored = await mod.resolveBackupRestoredPalette(festive, async () => {
        fetchCount += 1;
        return installed;
      });
      assert.deepEqual(restored, { kind: "apply", palette: festive });
    }
    assert.equal(fetchCount, 0);

    // Invalid palette ignored
    const invalid = await mod.resolveBackupRestoredPalette("custom:../bad", async () => {
      fetchCount += 1;
      return installed;
    });
    assert.deepEqual(invalid, { kind: "ignore" });
    assert.equal(fetchCount, 0);

    // Installed custom theme applied
    const found = await mod.resolveBackupRestoredPalette("custom:nord-frost", async () => {
      fetchCount += 1;
      return installed;
    });
    assert.deepEqual(found, { kind: "apply", palette: "custom:nord-frost" });
    assert.equal(fetchCount, 1);

    // Missing custom theme falls back to default when refresh succeeds
    const missing = await mod.resolveBackupRestoredPalette("custom:gone", async () => installed);
    assert.deepEqual(missing, {
      kind: "fallback_missing",
      palette: "default",
      requestedId: "custom:gone",
    });

    // Transient verification error keeps current theme instead of resetting to default
    const unverified = await mod.resolveBackupRestoredPalette("custom:nord-frost", async () => null);
    assert.deepEqual(unverified, {
      kind: "keep_current_unverified",
      requestedId: "custom:nord-frost",
    });
  });
});

describe("custom theme CSS rounded-rectangle compliance", () => {
  it("avoids pill/capsule border-radius values in theme manager styles", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");
    const marker = "/* Theme Style SettingRow control group & Theme Manager modal */";
    const startIdx = css.indexOf(marker);
    assert.ok(startIdx >= 0, "theme manager CSS section must exist");
    const section = css.slice(startIdx);
    assert.equal(
      /border-radius\s*:\s*999\d*px/i.test(section),
      false,
      "theme manager styles must not use pill/capsule border-radius",
    );
  });
});

describe("dropdown and Atelier dark hover highlight contrast", () => {
  it("uses --card-hover for dropdown options and keeps Atelier dark nav tokens distinct", () => {
    const stylesCss = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");
    const optionBlock = stylesCss.match(
      /\.cselect-option:hover:not\(:disabled\),\s*\.cselect-option\.is-highlighted:not\(:disabled\)\s*\{([^}]*)\}/,
    );
    assert.ok(optionBlock, "cselect-option hover block must exist");
    assert.match(optionBlock[1], /background\s*:\s*var\(--card-hover\)\s*;/);

    const atelierCss = fs.readFileSync(path.join(uiRoot, "src/atelier.css"), "utf8");
    const darkBlock = atelierCss.match(
      /html\[data-palette="atelier"\]\[data-theme="dark"\]\s*\{([^}]*)\}/,
    );
    assert.ok(darkBlock, "Atelier dark block must exist");
    const getVar = (name) => {
      const m = darkBlock[1].match(new RegExp(`${name}\\s*:\\s*(#[0-9a-fA-F]{3,8})\\s*;`));
      return m ? m[1].toLowerCase() : null;
    };
    const cardBg = getVar("--card-bg");
    const cardHover = getVar("--card-hover");
    const navHover = getVar("--nav-hover-bg");
    const navActive = getVar("--nav-active-bg");
    assert.ok(cardBg && cardHover && navHover && navActive, "Atelier dark tokens must be defined");
    assert.notEqual(cardHover, cardBg, "--card-hover must differ from --card-bg");
    assert.notEqual(navHover, cardBg, "--nav-hover-bg must differ from --card-bg");
    assert.notEqual(navActive, navHover, "--nav-active-bg must differ from --nav-hover-bg");
  });
});

describe("festive built-in palettes (spring / eve) stylesheet contract", () => {
  const REQUIRED_TOKENS = [
    "--pane-bg", "--card-bg", "--card-hover", "--input-bg", "--icon-badge-bg",
    "--nav-active-bg", "--nav-hover-bg", "--seg-track-bg", "--seg-active-bg",
    "--border", "--border-strong", "--divider", "--text", "--text-secondary",
    "--muted", "--accent", "--accent-hover", "--accent-fg", "--ok", "--info",
    "--warn", "--danger", "--proto-udp", "--target-host", "--toggle-off-bg",
    "--toggle-off-border", "--toggle-off-knob", "--tooltip-bg", "--tooltip-border",
    "--tooltip-text",
  ];

  const luminance = (hex) => {
    let h = hex.replace("#", "");
    if (h.length === 3) h = h.split("").map((c) => c + c).join("");
    const [r, g, b] = [0, 2, 4].map((i) => {
      const c = parseInt(h.slice(i, i + 2), 16) / 255;
      return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const contrast = (a, b) => {
    const [x, y] = [luminance(a), luminance(b)];
    return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
  };
  // Flatten `color-mix(in srgb, fg a%, transparent)` painted over an opaque base.
  const overlay = (fg, base, alpha) =>
    "#" +
    [1, 3, 5]
      .map((i) => {
        const f = parseInt(fg.slice(i, i + 2), 16);
        const b = parseInt(base.slice(i, i + 2), 16);
        return Math.round(f * alpha + b * (1 - alpha)).toString(16).padStart(2, "0");
      })
      .join("");
  // Tinted badge backgrounds: `.badge.ok` mixes 12% inline in styles.css, the
  // rest come from the *-soft tokens defined in each festive stylesheet.
  const BADGE_TINTS = { "--ok": 0.12, "--accent": 0.12, "--info": 0.1, "--warn": 0.1, "--danger": 0.1 };

  for (const id of ["spring", "eve"]) {
    it(`${id}: defines complete, distinct and legible dark/light tokens`, () => {
      const css = fs.readFileSync(path.join(uiRoot, `src/${id}.css`), "utf8");
      for (const mode of ["dark", "light"]) {
        const block = css.match(
          new RegExp(`html\\[data-palette="${id}"\\]\\[data-theme="${mode}"\\]\\s*\\{([^}]*)\\}`),
        );
        assert.ok(block, `${id} ${mode} block must exist`);
        const getVar = (name) => {
          const m = block[1].match(new RegExp(`${name}\\s*:\\s*(#[0-9a-fA-F]{3,8})\\s*;`));
          return m ? m[1].toLowerCase() : null;
        };
        for (const token of REQUIRED_TOKENS) {
          assert.ok(getVar(token), `${id} ${mode} must define ${token}`);
        }
        const label = `${id} ${mode}`;
        assert.notEqual(getVar("--card-hover"), getVar("--card-bg"), `${label} card hover`);
        assert.notEqual(getVar("--nav-hover-bg"), getVar("--card-bg"), `${label} nav hover`);
        assert.notEqual(getVar("--nav-active-bg"), getVar("--nav-hover-bg"), `${label} nav active`);
        assert.notEqual(getVar("--accent"), getVar("--danger"), `${label} accent vs danger`);
        assert.notEqual(getVar("--accent"), getVar("--ok"), `${label} accent vs ok`);

        const card = getVar("--card-bg");
        assert.ok(contrast(getVar("--text"), card) >= 7, `${label} text contrast`);
        assert.ok(contrast(getVar("--muted"), card) >= 4.5, `${label} muted contrast`);
        assert.ok(contrast(getVar("--accent-fg"), getVar("--accent")) >= 4.5, `${label} accent-fg contrast`);
        for (const token of ["--accent", "--ok", "--info", "--warn", "--danger"]) {
          assert.ok(contrast(getVar(token), card) >= 3, `${label} ${token} contrast`);
        }

        // 11px badge text must stay >= 4.5:1 against its own tint, both at rest
        // and over hovered rows or the bare workspace.
        for (const [token, alpha] of Object.entries(BADGE_TINTS)) {
          const fg = getVar(token);
          for (const base of ["--card-bg", "--card-hover", "--pane-bg"]) {
            const ratio = contrast(fg, overlay(fg, getVar(base), alpha));
            assert.ok(
              ratio >= 4.5,
              `${label} ${token} badge over ${base} is ${ratio.toFixed(2)}:1`,
            );
          }
        }
      }
    });

    it(`${id}: keeps decoration out of state semantics and follows geometry rules`, () => {
      const css = fs.readFileSync(path.join(uiRoot, `src/${id}.css`), "utf8");
      for (const [token, alpha] of Object.entries(BADGE_TINTS)) {
        if (token === "--ok") continue;
        const name = `${token}-soft`.replace("--", "");
        assert.match(
          css,
          new RegExp(`--${name}\\s*:\\s*color-mix\\(in srgb, var\\(${token}\\) ${Math.round(alpha * 100)}%, transparent\\)`),
          `${id} ${name} must match the tint used by the badge contrast check`,
        );
      }
      assert.match(css, /--state-color\s*:\s*var\(--ok\)\s*;/);
      assert.doesNotMatch(
        css,
        new RegExp(`--(accent|danger|warn|ok|info|lane-[a-z]+|state-color)\\s*:\\s*var\\(--${id}-decor\\)`),
        "decorative color must never drive semantic tokens",
      );
      assert.equal(/border-radius\s*:\s*(999\d*px|50%)/i.test(css), false, "no pill radius");
      assert.match(css, /prefers-reduced-transparency/);
      assert.equal(/@keyframes|animation\s*:/.test(css), false, "festive palettes stay static");

      for (const m of css.matchAll(/url\("\.\/([^"]+)"\)/g)) {
        assert.ok(fs.existsSync(path.join(uiRoot, "src", m[1])), `missing asset ${m[1]}`);
      }
      const main = fs.readFileSync(path.join(uiRoot, "src/main.tsx"), "utf8");
      assert.match(main, new RegExp(`import "\\./${id}\\.css";`));
    });
  }
});

describe("theme manager built-in list affordances", () => {
  it("keeps the badge tint the contrast check assumes and exposes full built-in descriptions", () => {
    const stylesCss = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");
    assert.match(
      stylesCss,
      /\.badge\.ok\s*\{[^}]*background\s*:\s*color-mix\(in srgb, var\(--ok\) 12%, transparent\)/,
    );
    // Built-in descriptions are single-line ellipsized; long locales need the
    // full text on hover, like custom theme rows already provide.
    const modal = fs.readFileSync(path.join(uiRoot, "src/components/ThemeManagerModal.tsx"), "utf8");
    assert.match(
      modal,
      /<span className="theme-manager-item-sub" title=\{item\.subtitle\}>\s*\{item\.subtitle\}/,
    );
  });
});

describe("theme manager import/export affordances and themed sidebar accent", () => {
  const read = (rel) => fs.readFileSync(path.join(uiRoot, rel), "utf8");

  it("uses download for import, upload for export, and exports from every theme row", () => {
    const modal = read("src/components/ThemeManagerModal.tsx");
    const toolbar = modal.slice(
      modal.indexOf('className="theme-manager-toolbar"'),
      modal.indexOf("{errorMsg &&"),
    );
    assert.match(toolbar, /<DownloadIcon[^>]*\/>\s*\{t\("themeManager\.importBtn"\)\}/);
    assert.doesNotMatch(toolbar, /UploadIcon|handleExportTemplate|exportTemplateLabel/);
    assert.doesNotMatch(modal, /theme-manager-template-/);

    // Built-in rows export a starter template; custom rows export the installed pack.
    // Both place Export (upload icon) immediately before Use.
    for (const handler of [
      /handleExportTemplate\(item\.paletteId\)/,
      /handleExportCustom\(item\)/,
    ]) {
      const at = modal.search(handler);
      assert.ok(at > 0, `missing export handler ${handler}`);
      const after = modal.slice(at, at + 600);
      assert.match(after, /<UploadIcon[^>]*\/>\s*\{t\("themeManager\.exportBtn"\)\}/);
      assert.match(after, /themeManager\.(useBtn|inUseBtn)/);
    }
    assert.doesNotMatch(modal, /<DownloadIcon[^>]*\/>\s*\{t\("themeManager\.exportBtn"\)\}/);

    const api = read("src/api.ts");
    assert.match(api, /exportThemeTemplate: \(base: "default" \| "atelier" \| "spring" \| "eve"\)/);
    assert.match(api, /exportCustomTheme: \(id: string\) =>\s*invoke<string \| null>\("export_custom_theme", \{ id \}\)/);
  });

  it("aligns the manage-themes button height with the palette select", () => {
    const settings = read("src/pages/SettingsPage.tsx");
    const control = settings.slice(settings.indexOf('className="theme-palette-control"'));
    const button = control.match(/<Button([^>]*)onClick=\{\(\) => setShowThemeManagerModal\(true\)\}/);
    assert.ok(button, "manage themes button must exist");
    assert.doesNotMatch(button[1], /size="sm"/, "must use the md height of CustomSelect");
  });

  it("marks the active sidebar item with the palette color instead of the state color", () => {
    const expected = { atelier: "--accent", spring: "--spring-decor", eve: "--eve-decor" };
    for (const [id, token] of Object.entries(expected)) {
      const css = read(`src/${id}.css`);
      assert.match(
        css,
        new RegExp(`html\\[data-palette="${id}"\\] \\.nav-item::before \\{\\s*background: var\\(${token}\\);`),
        `${id} sidebar indicator`,
      );
    }
    // The default palette keeps the ambient protection-state indicator.
    assert.match(read("src/styles.css"), /\.nav-item::before \{[^}]*background: var\(--state-color\);/);
  });
});

describe("theme manager review follow-ups", () => {
  const read = (rel) => fs.readFileSync(path.join(uiRoot, rel), "utf8");
  const hex = (h) => {
    const s = h.replace("#", "");
    return s.length === 3 ? s.split("").map((c) => c + c).join("") : s;
  };
  const lum = (h) => {
    const s = hex(h);
    const [r, g, b] = [0, 2, 4].map((i) => {
      const c = parseInt(s.slice(i, i + 2), 16) / 255;
      return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const ratio = (a, b) => {
    const [x, y] = [lum(a), lum(b)];
    return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
  };

  it("routes solid danger-button labels through --danger-fg with legible built-in values", () => {
    assert.match(
      read("src/styles.css"),
      /\.btn\.is-danger:hover:not\(:disabled\) \{[^}]*color: var\(--danger-fg, #ffffff\);/,
    );
    for (const id of ["atelier", "spring", "eve"]) {
      const css = read(`src/${id}.css`);
      assert.match(css, /--danger-fg: var\(--accent-fg\);/, `${id} sets --danger-fg`);
      assert.doesNotMatch(css, /\.btn\.is-danger:hover/, `${id} must not hard-code the hover label`);
      for (const mode of ["dark", "light"]) {
        const block = css.match(
          new RegExp(`html\\[data-palette="${id}"\\]\\[data-theme="${mode}"\\]\\s*\\{([^}]*)\\}`),
        )[1];
        const v = (n) => block.match(new RegExp(`${n}\\s*:\\s*(#[0-9a-fA-F]{3,6})\\s*;`))[1];
        const r = ratio(v("--accent-fg"), v("--danger"));
        assert.ok(r >= 4.5, `${id} ${mode} danger hover label is ${r.toFixed(2)}:1`);
      }
    }
  });

  it("keeps action feedback pinned and announced, and truncates long theme names", () => {
    const modal = read("src/components/ThemeManagerModal.tsx");
    const feedback = modal.slice(modal.indexOf('className="theme-manager-feedback"'));
    assert.ok(feedback.length > 0, "feedback wrapper must exist");
    assert.match(feedback, /role=\{errorMsg \? "alert" : "status"\}/);
    const wrapper = feedback.slice(0, feedback.indexOf("</div>"));
    assert.ok(wrapper.includes("{errorMsg && ("), "errors live in the pinned wrapper");
    assert.ok(wrapper.includes("{noticeMsg && ("), "notices live in the pinned wrapper");

    const css = read("src/styles.css");
    assert.match(css, /\.theme-manager-feedback \{[^}]*position: sticky;[^}]*top: 0;[^}]*background: var\(--card-bg\);/);
    assert.match(
      css,
      /\.theme-manager-item-name \{[^}]*min-width: 0;[^}]*overflow: hidden;[^}]*text-overflow: ellipsis;[^}]*white-space: nowrap;/,
    );
    const names = modal.match(/<span className="theme-manager-item-name"[^>]*>/g) ?? [];
    assert.equal(names.length, 2, "built-in and custom rows render a name");
    for (const tag of names) {
      assert.match(tag, /title=\{item\.name\}/);
    }
  });

  it("composites danger-soft button backgrounds with color-mix over --input-bg to preserve transitions", () => {
    const css = read("src/styles.css");
    const expectedBg =
      /background:\s*color-mix\(in srgb,\s*var\(--danger\)\s*var\(--danger-soft-pct,\s*10%\),\s*var\(--input-bg\)\);/;
    for (const selector of [
      /\.btn\.is-danger\s*\{([^}]*)\}/,
      /\.btn\.is-warn:hover:not\(:disabled\)\s*\{([^}]*)\}/,
    ]) {
      const match = css.match(selector);
      assert.ok(match, `expected rule matching ${selector}`);
      assert.match(match[1], expectedBg);
      assert.doesNotMatch(match[1], /linear-gradient/);
    }

    const darkBlock = css.match(/:root,\s*\[data-theme="dark"\]\s*\{([^}]*)\}/)[1];
    assert.match(darkBlock, /--danger-soft:\s*rgba\([^)]*,\s*0\.14\);/);
    assert.match(darkBlock, /--danger-soft-pct:\s*14%;/);

    const lightBlock = css.match(/\[data-theme="light"\]\s*\{([^}]*)\}/)[1];
    assert.match(lightBlock, /--danger-soft:\s*rgba\([^)]*,\s*0\.09\);/);
    assert.match(lightBlock, /--danger-soft-pct:\s*9%;/);

    for (const id of ["atelier", "spring", "eve"]) {
      const paletteCss = read(`src/${id}.css`);
      assert.match(
        paletteCss,
        /--danger-soft:\s*color-mix\(in srgb,\s*var\(--danger\)\s*10%,\s*transparent\);/,
      );
      assert.match(paletteCss, /--danger-soft-pct:\s*10%;/);
    }
  });
});
