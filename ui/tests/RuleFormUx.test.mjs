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
let filterSelectOptions;
let deriveTargetDisplayName;
let resolveHighlightedValue;
let shouldIgnoreImeKeyEvent;
let createTargetPickTracker;
let shouldAutofillRuleName;
let detectCliTargetHint;
let resolveInboundAuthPayload;
let PASSWORD_MASK;
let translate;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-rule-form-ux-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          filterSelectOptions,
          deriveTargetDisplayName,
          resolveHighlightedValue,
          shouldIgnoreImeKeyEvent,
          createTargetPickTracker,
          shouldAutofillRuleName,
          detectCliTargetHint,
          resolveInboundAuthPayload,
        } from "./src/ruleFormHelpers.ts";
        export { PASSWORD_MASK } from "./src/types.ts";
        export { translate } from "./src/i18n.ts";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    outfile: outFile,
    plugins: [
      {
        name: "stub-tauri-api",
        setup(build) {
          build.onResolve({ filter: /^\.\/api$/ }, () => ({
            path: "stub-api",
            namespace: "stub-api",
          }));
          build.onLoad({ filter: /.*/, namespace: "stub-api" }, () => ({
            contents: "export const api = { setAppLocale: async () => {} };",
            loader: "js",
          }));
        },
      },
    ],
  });

  const mod = require(outFile);
  filterSelectOptions = mod.filterSelectOptions;
  deriveTargetDisplayName = mod.deriveTargetDisplayName;
  resolveHighlightedValue = mod.resolveHighlightedValue;
  shouldIgnoreImeKeyEvent = mod.shouldIgnoreImeKeyEvent;
  createTargetPickTracker = mod.createTargetPickTracker;
  shouldAutofillRuleName = mod.shouldAutofillRuleName;
  detectCliTargetHint = mod.detectCliTargetHint;
  resolveInboundAuthPayload = mod.resolveInboundAuthPayload;
  PASSWORD_MASK = mod.PASSWORD_MASK;
  translate = mod.translate;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("filterSelectOptions", () => {
  const sampleOptions = [
    { value: "", label: "自动（跟随当前主路由）" },
    {
      value: "antlane-custom-1",
      group: "独立代理服务器",
      label: "Local Socks (SOCKS5 127.0.0.1:1080)",
    },
    { value: "Proxy", group: "策略组与内置分流", label: "Proxy (HK-01)" },
    { value: "Auto", group: "策略组与内置分流", label: "Auto (url-test)" },
    { value: "GLOBAL", group: "策略组与内置分流", label: "GLOBAL" },
    { value: "DIRECT", group: "策略组与内置分流", label: "DIRECT" },
    { value: "REJECT", group: "策略组与内置分流", label: "REJECT" },
    {
      value: "JP-Tokyo-01",
      group: "订阅节点",
      label: "JP-Tokyo-01 (vless · 42ms)",
    },
    {
      value: "US-West-02",
      group: "订阅节点",
      label: "US-West-02 (trojan · 148ms)",
    },
  ];

  it("returns all options in original order when query is empty or whitespace", () => {
    assert.deepEqual(filterSelectOptions(sampleOptions, ""), sampleOptions);
    assert.deepEqual(filterSelectOptions(sampleOptions, "   "), sampleOptions);
  });

  it("matches case-insensitively on label, value, and group while preserving order", () => {
    const byNode = filterSelectOptions(sampleOptions, "tokyo");
    assert.deepEqual(
      byNode.map((o) => o.value),
      ["JP-Tokyo-01"],
    );

    const byGroup = filterSelectOptions(sampleOptions, "策略组");
    assert.deepEqual(
      byGroup.map((o) => o.value),
      ["Proxy", "Auto", "GLOBAL", "DIRECT", "REJECT"],
    );

    const byValue = filterSelectOptions(sampleOptions, "antlane-custom");
    assert.deepEqual(
      byValue.map((o) => o.value),
      ["antlane-custom-1"],
    );
  });

  it("keeps GLOBAL, DIRECT, and REJECT at the end of matching policy groups", () => {
    const matched = filterSelectOptions(sampleOptions, "内置分流");
    assert.deepEqual(matched.slice(-3).map((o) => o.value), [
      "GLOBAL",
      "DIRECT",
      "REJECT",
    ]);
  });

  it("returns an empty list when no options match", () => {
    assert.deepEqual(filterSelectOptions(sampleOptions, "nonexistent-node"), []);
  });
});

describe("deriveTargetDisplayName", () => {
  it("prefers explicit ruleName when non-empty", () => {
    assert.equal(
      deriveTargetDisplayName("  Claude Desktop  ", "package_family", "claude_pzs8sxrjxfjjc"),
      "Claude Desktop",
    );
  });

  it("strips trailing 13-char publisher id for package_family", () => {
    assert.equal(
      deriveTargetDisplayName("", "package_family", "claude_pzs8sxrjxfjjc"),
      "claude",
    );
    assert.equal(
      deriveTargetDisplayName("", "package_family", "Microsoft.WindowsTerminal_8wekyb3d8bbwe"),
      "Microsoft.WindowsTerminal",
    );
  });

  it("extracts executable base name without .exe for executable_path and process_name", () => {
    assert.equal(
      deriveTargetDisplayName("", "executable_path", "C:\\Program Files\\Cursor\\Cursor.exe"),
      "Cursor",
    );
    assert.equal(
      deriveTargetDisplayName("", "process_name", "curl.exe"),
      "curl",
    );
  });

  it("extracts final directory segment for directory_prefix", () => {
    assert.equal(
      deriveTargetDisplayName("", "directory_prefix", "D:\\Apps\\JetBrains\\"),
      "JetBrains",
    );
  });

  it("returns empty string when pattern is empty", () => {
    assert.equal(deriveTargetDisplayName("", "executable_path", "   "), "");
  });
});

describe("resolveHighlightedValue", () => {
  const baseOptions = [
    { value: "us-a", label: "US-A" },
    { value: "us-b", label: "US-B" },
    { value: "jp-c", label: "JP-C", disabled: true },
  ];

  it("retains the current highlighted value across new options array references and reordering", () => {
    const refreshedOptions = baseOptions.map((o) => ({ ...o }));
    assert.equal(
      resolveHighlightedValue(refreshedOptions, "us-b", "us-a", false),
      "us-b",
    );

    const prependedAndReordered = [
      { value: "hk-0", label: "HK-0" },
      { value: "us-a", label: "US-A" },
      { value: "us-b", label: "US-B" },
    ];
    assert.equal(
      resolveHighlightedValue(prependedAndReordered, "us-b", "us-a", false),
      "us-b",
    );
  });

  it("re-initializes to selectedValue or first enabled option when forced or when highlighted disappears/disables", () => {
    assert.equal(
      resolveHighlightedValue(baseOptions, "us-b", "us-a", true),
      "us-a",
    );

    const withoutUsB = [
      { value: "us-a", label: "US-A" },
      { value: "jp-c", label: "JP-C" },
    ];
    assert.equal(
      resolveHighlightedValue(withoutUsB, "us-b", "jp-c", false),
      "jp-c",
    );

    const disabledUsB = [
      { value: "us-a", label: "US-A" },
      { value: "us-b", label: "US-B", disabled: true },
    ];
    assert.equal(
      resolveHighlightedValue(disabledUsB, "us-b", "missing", false),
      "us-a",
    );
    assert.equal(resolveHighlightedValue([], "us-b", "us-a", false), null);
  });
});

describe("shouldIgnoreImeKeyEvent", () => {
  it("returns true while IME composition is active", () => {
    assert.equal(shouldIgnoreImeKeyEvent({ key: "Enter", isComposing: true }), true);
    assert.equal(shouldIgnoreImeKeyEvent({ key: "Process", isComposing: false }), true);
    assert.equal(shouldIgnoreImeKeyEvent({ key: "ArrowDown", keyCode: 229 }), true);
    assert.equal(shouldIgnoreImeKeyEvent({ key: "Enter" }, true), true);
  });

  it("returns false for normal non-composing navigation and commit keys", () => {
    for (const key of ["Enter", "ArrowDown", "ArrowUp", "Escape"]) {
      assert.equal(shouldIgnoreImeKeyEvent({ key, isComposing: false, keyCode: 13 }, false), false);
    }
  });
});

describe("createTargetPickTracker", () => {
  it("tracks picking lock state across begin/finish and blocks concurrent picks", () => {
    const pickingEvents = [];
    const tracker = createTargetPickTracker((p) => pickingEvents.push(p));

    assert.equal(tracker.isPicking(), false);
    const token1 = tracker.begin(1);
    assert.ok(token1);
    assert.equal(tracker.isPicking(), true);
    assert.equal(tracker.isCurrent(token1, 1), true);
    assert.equal(tracker.begin(1), null);
    assert.deepEqual(pickingEvents, [true]);

    tracker.finish(token1);
    assert.equal(tracker.isPicking(), false);
    assert.deepEqual(pickingEvents, [true, false]);
  });

  it("invalidates in-flight picks on target changes (matchMode/pattern edit, suggestion apply, app/process pick) or epoch change without clobbering newer picks", () => {
    const pickingEvents = [];
    const tracker = createTargetPickTracker((p) => pickingEvents.push(p));

    const staleToken = tracker.begin(1);
    assert.ok(staleToken);

    // User changes matchMode, edits target pattern, picks from app list, or clicks smart suggestion.
    tracker.invalidate();
    assert.equal(tracker.isPicking(), false);
    assert.equal(tracker.isCurrent(staleToken, 1), false);

    // A new pick begins before the stale one resolves.
    const newerToken = tracker.begin(1);
    assert.ok(newerToken);
    assert.equal(tracker.isPicking(), true);
    assert.equal(tracker.isCurrent(newerToken, 1), true);

    // Stale pick finishes late: must NOT reset picking or validate stale token.
    tracker.finish(staleToken);
    assert.equal(tracker.isPicking(), true);
    assert.equal(tracker.isCurrent(staleToken, 1), false);
    assert.equal(tracker.isCurrent(newerToken, 1), true);

    // Form epoch changes (user switched to editing another rule).
    assert.equal(tracker.isCurrent(newerToken, 2), false);
    tracker.finish(newerToken);
    assert.equal(tracker.isPicking(), false);
    assert.deepEqual(pickingEvents, [true, false, true, false]);
  });

  it("keeps target pick active and Save locked when user manually edits rule name while pick B is resolving", () => {
    const tracker = createTargetPickTracker();
    const epoch = 1;
    let currentPattern = "C:\\Apps\\AppA.exe";
    let currentRuleName = "AppA";
    let ruleNameManuallyEdited = false;

    // 1. User initiates target pick for package B; Save must remain disabled while B parses.
    const tokenB = tracker.begin(epoch);
    assert.ok(tokenB);
    assert.equal(tracker.isPicking(), true);

    // 2. User manually edits rule name to "Custom B" (does NOT invalidate target pick).
    ruleNameManuallyEdited = true;
    currentRuleName = "Custom B";
    assert.equal(tracker.isPicking(), true);
    assert.equal(tracker.isCurrent(tokenB, epoch), true);

    // 3. Package B finishes resolving: target becomes B, custom name "Custom B" is preserved, Save unlocks.
    assert.equal(tracker.isCurrent(tokenB, epoch), true);
    if (
      shouldAutofillRuleName({
        currentRuleName,
        previousPattern: currentPattern,
        installedApps: [],
        manuallyEdited: ruleNameManuallyEdited,
      })
    ) {
      currentRuleName = "PackageB";
    }
    currentPattern = "packageb_pzs8sxrjxfjjc";
    tracker.finish(tokenB);

    assert.equal(tracker.isPicking(), false);
    assert.equal(currentPattern, "packageb_pzs8sxrjxfjjc");
    assert.equal(currentRuleName, "Custom B");
  });
});

describe("shouldAutofillRuleName", () => {
  const installedApps = [
    {
      display_name: "Claude",
      aliases: ["Claude Desktop"],
      package_family_name: "claude_pzs8sxrjxfjjc",
      exe_path: null,
    },
    {
      display_name: "Cursor",
      aliases: [],
      package_family_name: null,
      exe_path: "C:\\Apps\\Cursor\\Cursor.exe",
    },
  ];

  it("autofills when currentRuleName is empty or matches previous auto-derived/installed app name and manuallyEdited is false", () => {
    assert.equal(
      shouldAutofillRuleName({
        currentRuleName: "   ",
        previousPattern: "C:\\Old\\Old.exe",
        installedApps,
        manuallyEdited: false,
      }),
      true,
    );
    assert.equal(
      shouldAutofillRuleName({
        currentRuleName: "Old",
        previousPattern: "C:\\Old\\Old.exe",
        installedApps,
        manuallyEdited: false,
      }),
      true,
    );
    assert.equal(
      shouldAutofillRuleName({
        currentRuleName: "claude",
        previousPattern: "claude_pzs8sxrjxfjjc",
        installedApps,
        manuallyEdited: false,
      }),
      true,
    );
    assert.equal(
      shouldAutofillRuleName({
        currentRuleName: "Claude Desktop",
        previousPattern: "claude_pzs8sxrjxfjjc",
        installedApps,
        manuallyEdited: false,
      }),
      true,
    );
  });

  it("preserves manual rule name edits (including cleared text or names matching previous target) when manuallyEdited is true", () => {
    assert.equal(
      shouldAutofillRuleName({
        currentRuleName: "My Custom AI Rule",
        previousPattern: "C:\\Old\\Old.exe",
        installedApps,
      }),
      false,
    );
    assert.equal(
      shouldAutofillRuleName({
        currentRuleName: "",
        previousPattern: "C:\\Old\\Old.exe",
        installedApps,
        manuallyEdited: true,
      }),
      false,
    );
    assert.equal(
      shouldAutofillRuleName({
        currentRuleName: "Old",
        previousPattern: "C:\\Old\\Old.exe",
        installedApps,
        manuallyEdited: true,
      }),
      false,
    );
    assert.equal(
      shouldAutofillRuleName({
        currentRuleName: "Claude Desktop",
        previousPattern: "claude_pzs8sxrjxfjjc",
        installedApps,
        manuallyEdited: true,
      }),
      false,
    );
  });
});

describe("rule form i18n keys across all 4 locales", () => {
  const locales = ["zh-CN", "zh-TW", "en", "ru"];
  const newKeys = [
    "rules.stepTargetTitle",
    "rules.stepActionTitle",
    "rules.stepProtectionTitle",
    "rules.pickAppPrimary",
    "rules.pickMoreMenuAria",
    "rules.pickFromFileMenu",
    "rules.pickFromDirMenu",
    "rules.manualTargetMenu",
    "rules.targetEmptyHint",
    "rules.changeAppBtn",
    "rules.adjustTargetBtn",
    "rules.adjustTargetTitle",
    "rules.collapseAdvancedFields",
    "rules.manualEditorTitle",
    "rules.actionProxySeg",
    "rules.actionBlockSeg",
    "rules.actionDirectSeg",
    "rules.proxyTargetSearchPlaceholder",
    "rules.proxyTargetSearchEmpty",
    "rules.advNetTitle",
    "rules.advNetSubtitle",
    "rules.advNetDefault",
    "rules.advNetEnabledSummary",
    "rules.advNetTagQuic",
    "rules.advNetTagTailscale",
    "rules.advNetTagLan",
    "rules.advNetQuicUnavailableBadge",
    "rules.advNetLanEmptyBadge",
    "rules.cliScriptWrapperHint",
    "rules.cliSharedRuntimeHint",
    "rules.cliNpmPackageHint",
  ];

  it("provides non-empty translations for every new key in all 4 locales", () => {
    for (const locale of locales) {
      for (const key of newKeys) {
        const value = translate(locale, key, { items: "QUIC" });
        assert.equal(typeof value, "string", `${locale}:${key} must be a string`);
        assert.ok(value.trim().length > 0, `${locale}:${key} must be non-empty`);
      }
    }
  });

  it("removes stale button wording from rules.processNameHint in all 4 locales", () => {
    const staleTerms = {
      "zh-CN": "选程序",
      "zh-TW": "選擇程式",
      en: "Browse .exe",
      ru: "Выбрать .exe",
    };
    for (const locale of locales) {
      const hint = translate(locale, "rules.processNameHint");
      assert.equal(
        hint.includes(staleTerms[locale]),
        false,
        `${locale} processNameHint should not contain stale term ${staleTerms[locale]}`,
      );
    }
  });
});

describe("detectCliTargetHint", () => {
  it("flags script wrappers in executable_path and process_name including quoted npm shims", () => {
    assert.equal(
      detectCliTargetHint(
        "executable_path",
        '"C:\\Users\\alice\\AppData\\Roaming\\npm\\codex.cmd"',
      ),
      "script_wrapper",
    );
    assert.equal(
      detectCliTargetHint("executable_path", "C:\\Users\\alice\\AppData\\Roaming\\npm\\claude.ps1"),
      "script_wrapper",
    );
    assert.equal(
      detectCliTargetHint("process_name", "cli.js"),
      "script_wrapper",
    );
  });

  it("flags shared runtimes and shells in executable_path and process_name", () => {
    for (const target of [
      "C:\\Program Files\\nodejs\\node.exe",
      "python.exe",
      "C:\\Program Files\\PowerShell\\7\\pwsh.exe",
      "C:\\Windows\\System32\\cmd.exe",
    ]) {
      const mode = target.includes("\\") ? "executable_path" : "process_name";
      assert.equal(detectCliTargetHint(mode, target), "shared_runtime", target);
    }
  });

  it("flags npm and node_modules targets for executable_path and directory_prefix", () => {
    assert.equal(
      detectCliTargetHint(
        "executable_path",
        "C:\\Users\\alice\\AppData\\Roaming\\npm\\node_modules\\@openai\\codex\\vendor\\x86_64-pc-windows-msvc\\codex\\codex.exe",
      ),
      "npm_package_target",
    );
    assert.equal(
      detectCliTargetHint("directory_prefix", "C:\\Users\\alice\\AppData\\Roaming\\npm\\"),
      "npm_package_target",
    );
  });

  it("returns null for native standalone CLIs, desktop apps, package_family, and empty input", () => {
    assert.equal(
      detectCliTargetHint("executable_path", "C:\\Users\\alice\\.local\\bin\\claude.exe"),
      null,
    );
    assert.equal(
      detectCliTargetHint("executable_path", "C:\\Program Files\\Cursor\\Cursor.exe"),
      null,
    );
    assert.equal(
      detectCliTargetHint("package_family", "claude_pzs8sxrjxfjjc"),
      null,
    );
    assert.equal(detectCliTargetHint("executable_path", "   "), null);
  });
});

describe("resolveInboundAuthPayload", () => {
  it("preserves existing password via PASSWORD_MASK when username is kept and password is blank", () => {
    assert.deepEqual(
      resolveInboundAuthPayload("  alice  ", "", true, PASSWORD_MASK),
      { username: "alice", password: PASSWORD_MASK },
    );
  });

  it("uses the new password when provided on an existing authenticated listener", () => {
    assert.deepEqual(
      resolveInboundAuthPayload("alice", "new-secret", true, PASSWORD_MASK),
      { username: "alice", password: "new-secret" },
    );
  });

  it("clears both fields when username is cleared and password is blank", () => {
    assert.deepEqual(
      resolveInboundAuthPayload("   ", "", true, PASSWORD_MASK),
      { username: null, password: null },
    );
  });

  it("does not inject PASSWORD_MASK for a new listener without existing auth", () => {
    assert.deepEqual(
      resolveInboundAuthPayload("alice", "", false, PASSWORD_MASK),
      { username: "alice", password: null },
    );
  });

  it("matches LAN no-auth draft completeness for kept username vs cleared credentials", () => {
    const kept = resolveInboundAuthPayload("alice", "", true, PASSWORD_MASK);
    const cleared = resolveInboundAuthPayload("", "", true, PASSWORD_MASK);
    assert.equal(Boolean(kept.username && kept.password), true);
    assert.equal(Boolean(cleared.username && cleared.password), false);
  });
});

describe("rule split menu sizing and Chinese punctuation conventions", () => {
  it("sizes .rule-split-menu to fit its labels without wrapping the Chinese file picker item", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src", "styles.css"), "utf8");
    const menuMatch = css.match(/\.rule-split-menu\s*\{([^}]*)\}/);
    assert.ok(menuMatch, "Expected .rule-split-menu CSS rule");
    assert.match(menuMatch[1], /width:\s*max-content;/);
    assert.match(menuMatch[1], /min-width:\s*max\(100%,\s*248px\);/);
    assert.match(menuMatch[1], /max-width:\s*min\(380px,\s*calc\(100vw\s*-\s*32px\)\);/);
  });

  it("avoids prose half-width parentheses, colons, trailing ellipses, and single quotes in zh-CN and zh-TW", () => {
    const src = fs.readFileSync(path.join(uiRoot, "src", "i18n.ts"), "utf8");
    const lines = src.split(/\r?\n/);

    const parseBlock = (startLine, endLine) => {
      const entries = [];
      let i = startLine - 1;
      while (i < endLine) {
        const line = lines[i];
        const m1 = line.match(/^\s*"([^"]+)":\s*"((?:[^"\\]|\\.)*)"\s*,?\s*$/);
        if (m1) {
          entries.push({ key: m1[1], val: JSON.parse('"' + m1[2] + '"') });
          i++;
          continue;
        }
        const m2 = line.match(/^\s*"([^"]+)":\s*$/);
        if (m2 && i + 1 < endLine) {
          const mVal = lines[i + 1].match(/^\s*"((?:[^"\\]|\\.)*)"\s*,?\s*$/);
          if (mVal) {
            entries.push({ key: m2[1], val: JSON.parse('"' + mVal[1] + '"') });
            i += 2;
            continue;
          }
        }
        i++;
      }
      return entries;
    };

    const zhCnStart = lines.findIndex((l) => l.startsWith("const zhCN =")) + 1;
    const zhTwStart = lines.findIndex((l) => l.startsWith("const zhTW:")) + 1;
    const enStart = lines.findIndex((l) => l.startsWith("const en:")) + 1;

    const blocks = [
      ["zh-CN", parseBlock(zhCnStart, zhTwStart - 1)],
      ["zh-TW", parseBlock(zhTwStart, enStart - 1)],
    ];

    for (const [locale, entries] of blocks) {
      assert.ok(entries.length > 2000, `Expected parsed entries for ${locale}`);
      for (const { key, val } of entries) {
        if (key !== "customGroups.sourceIncludePlaceholder") {
          assert.equal(
            /[()]/.test(val),
            false,
            `Unexpected half-width parenthesis in ${locale}:${key}: ${val}`,
          );
        }
        const withoutTechPrefixes = val.replace(
          /\b(?:domain|suffix|full|geosite|rule-set):/gi,
          "<PREFIX>",
        );
        assert.equal(
          /:\s/.test(withoutTechPrefixes),
          false,
          `Unexpected prose half-width colon in ${locale}:${key}: ${val}`,
        );
        assert.equal(
          val.endsWith("..."),
          false,
          `Unexpected trailing ASCII ellipsis in ${locale}:${key}: ${val}`,
        );
        assert.equal(
          /'/.test(val),
          false,
          `Unexpected half-width single quote in ${locale}:${key}: ${val}`,
        );
      }
    }
  });
});
