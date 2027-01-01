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
let normalizeTargetKey;
let buildExistingRuleTargetKeySet;
let parseBatchManualTargets;
let cloneSplitLanesWithFreshIds;
let buildBatchRulesFromDraft;
let countActiveAdvancedRuleOptions;
let resolveRuleFormTargets;
let canAddMorePickerTargets;
let insertMultilineProcessPaste;
let MAX_BATCH_RULES;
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
          normalizeTargetKey,
          buildExistingRuleTargetKeySet,
          parseBatchManualTargets,
          cloneSplitLanesWithFreshIds,
          buildBatchRulesFromDraft,
          countActiveAdvancedRuleOptions,
          resolveRuleFormTargets,
          canAddMorePickerTargets,
          insertMultilineProcessPaste,
        } from "./src/ruleFormHelpers.ts";
        export { MAX_BATCH_RULES, PASSWORD_MASK } from "./src/types.ts";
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
  normalizeTargetKey = mod.normalizeTargetKey;
  buildExistingRuleTargetKeySet = mod.buildExistingRuleTargetKeySet;
  parseBatchManualTargets = mod.parseBatchManualTargets;
  cloneSplitLanesWithFreshIds = mod.cloneSplitLanesWithFreshIds;
  buildBatchRulesFromDraft = mod.buildBatchRulesFromDraft;
  countActiveAdvancedRuleOptions = mod.countActiveAdvancedRuleOptions;
  resolveRuleFormTargets = mod.resolveRuleFormTargets;
  canAddMorePickerTargets = mod.canAddMorePickerTargets;
  insertMultilineProcessPaste = mod.insertMultilineProcessPaste;
  MAX_BATCH_RULES = mod.MAX_BATCH_RULES;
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

describe("batch rule target helpers & advanced option counter", () => {
  it("normalizes target keys and detects existing duplicates case-insensitively", () => {
    assert.equal(
      normalizeTargetKey("executable_path", '  "C:/Apps/Cursor/Cursor.exe"  '),
      "executable_path:c:\\apps\\cursor\\cursor.exe",
    );
    assert.equal(
      normalizeTargetKey("directory_prefix", "D:/Tools/Suite///"),
      "directory_prefix:d:\\tools\\suite",
    );
    const existing = buildExistingRuleTargetKeySet([
      { match_mode: "executable_path", pattern: "C:\\Apps\\Cursor\\Cursor.exe" },
      { match_mode: "process_name", pattern: "curl.exe" },
      { match_mode: "package_family", pattern: "Claude_pzs8sxrjxfjjc" },
    ]);
    assert.equal(
      existing.has(normalizeTargetKey("executable_path", "c:/apps/cursor/cursor.exe")),
      true,
    );
    assert.equal(
      existing.has(normalizeTargetKey("process_name", "CURL.EXE")),
      true,
    );
    assert.equal(
      existing.has(normalizeTargetKey("package_family", "claude_pzs8sxrjxfjjc")),
      true,
    );
    assert.equal(
      existing.has(normalizeTargetKey("process_name", "git.exe")),
      false,
    );
  });

  it("parses batch manual process names and paths with deduplication", () => {
    const procs = parseBatchManualTargets(
      "ChatGPT.exe; claude.exe, CURSOR.EXE\nchatgpt.exe；",
      "process_name",
    );
    assert.deepEqual(
      procs.map((t) => [t.name, t.pattern]),
      [
        ["ChatGPT", "ChatGPT.exe"],
        ["claude", "claude.exe"],
        ["CURSOR", "CURSOR.EXE"],
      ],
    );

    const paths = parseBatchManualTargets(
      '"C:\\Apps\\A,1\\a.exe"\nC:/Apps/A,1/a.exe;D:\\Apps\\B.exe',
      "executable_path",
    );
    assert.equal(paths.length, 2);
    assert.equal(paths[0].pattern, "C:\\Apps\\A,1\\a.exe");
    assert.equal(paths[1].pattern, "D:\\Apps\\B.exe");
  });

  it("splits batch draft into independent rules with fresh split-lane UUIDs and stripped incompatible fields", () => {
    let seq = 0;
    const nextId = () => `id-${++seq}`;
    const lanes = [
      {
        id: "orig-lane-1",
        name: "Packages",
        enabled: true,
        criteria: {
          child_processes: ["cargo.exe"],
          domains: ["+.crates.io"],
          domain_presets: ["dev_packages"],
          combine_mode: "any",
        },
        target: { type: "direct" },
      },
    ];
    const cloned = cloneSplitLanesWithFreshIds(lanes, nextId);
    assert.notEqual(cloned[0].id, lanes[0].id);
    cloned[0].criteria.child_processes.push("git.exe");
    assert.deepEqual(lanes[0].criteria.child_processes, ["cargo.exe"]);

    seq = 0;
    const rules = buildBatchRulesFromDraft({
      targets: [
        {
          key: "k1",
          name: "Cursor",
          matchMode: "executable_path",
          pattern: "C:\\Apps\\Cursor.exe",
        },
        {
          key: "k2",
          name: "Claude",
          matchMode: "package_family",
          pattern: "Claude_pzs8sxrjxfjjc",
        },
      ],
      templateRule: {
        enabled: true,
        include_children: true,
        kill_switch: true,
        action: { type: "proxy", proxy_id: "__builtin_mihomo__" },
        mihomo_target: "US-Auto",
        allow_quic: false,
        bypass_tailscale: true,
        bypass_lan_direct: false,
        split_lanes: lanes,
        exit_guard: {
          enabled: true,
          allowed_countries: ["US"],
          required_ai_services: ["chatgpt"],
          pinned_ip: "1.2.3.4",
          pinned_country_code: "US",
          action: { type: "alert_only" },
        },
        process_filter: {
          cmdline_patterns: ["foo"],
          cwd_prefixes: [],
          combine_mode: "all",
        },
      },
      nextId,
    });
    assert.equal(rules.length, 2);
    assert.notEqual(rules[0].id, rules[1].id);
    assert.notEqual(rules[0].split_lanes[0].id, rules[1].split_lanes[0].id);
    assert.equal(rules[0].exit_guard.pinned_ip, null);
    assert.equal(rules[1].exit_guard.pinned_country_code, null);
    assert.ok(rules[0].process_filter);
    assert.equal(rules[1].process_filter, undefined);
  });

  it("counts active advanced rule options accurately across action and batch modes", () => {
    assert.equal(
      countActiveAdvancedRuleOptions({
        actionType: "proxy",
        allowQuic: true,
        bypassTailscale: true,
        bypassLanDirect: false,
        splitLanesCount: 2,
        exitGuardEnabled: true,
        processFilterActiveCount: 3,
        isBatchMode: false,
        matchMode: "process_name",
      }),
      5,
    );
    assert.equal(
      countActiveAdvancedRuleOptions({
        actionType: "proxy",
        allowQuic: false,
        bypassTailscale: false,
        bypassLanDirect: false,
        splitLanesCount: 0,
        exitGuardEnabled: false,
        processFilterActiveCount: 2,
        isBatchMode: true,
        matchMode: "process_name",
      }),
      0,
    );
    assert.equal(
      countActiveAdvancedRuleOptions({
        actionType: "direct",
        allowQuic: true,
        bypassTailscale: true,
        bypassLanDirect: true,
        splitLanesCount: 1,
        exitGuardEnabled: true,
        processFilterActiveCount: 1,
        isBatchMode: false,
        matchMode: "executable_path",
      }),
      1,
    );
  });

  it("provides all new modal and batch-add i18n keys across all 4 locales", () => {
    const locales = ["zh-CN", "zh-TW", "en", "ru"];
    const keys = [
      "rules.formCreateSubtitle",
      "rules.editorTabBasic",
      "rules.editorTabAdvanced",
      "rules.advancedNoneForAction",
      "rules.advancedBatchPfNote",
      "rules.pfJumpAdvancedBtn",
      "rules.batchAddMoreBtn",
      "rules.batchClearAllBtn",
      "rules.batchSelectedTitle",
      "rules.batchSplitSummary",
      "rules.batchSaveAndCreate",
      "rules.batchAlreadyExistsBadge",
      "rules.batchManualMultiHint",
      "rules.batchProcessFilterConflictWarn",
      "rules.batchClearProcessFilterBtn",
      "rules.batchProcessFilterConflictErr",
      "rules.batchMaxExceededErr",
      "rules.pickerMaxReachedTip",
      "rules.pickerSelectedCount",
      "rules.pickerMultiHint",
      "rules.pickerClearSelection",
      "rules.pickerConfirmCount",
      "rules.pickerAlreadyExistsBadge",
      "rules.pickerAlreadyExistsTip",
    ];
    for (const locale of locales) {
      for (const key of keys) {
        const val = translate(locale, key, { count: 3, max: 64 });
        assert.equal(typeof val, "string", `${locale}:${key} must be a string`);
        assert.ok(val.trim().length > 0, `${locale}:${key} must be non-empty`);
      }
    }
  });

  it("resolves rule form targets consistently across deduped single, delimited batch, edit mode, and max batch limit", () => {
    const dedupedSingle = resolveRuleFormTargets({
      editingRule: false,
      batchTargets: [],
      matchMode: "process_name",
      pattern: "foo.exe;FOO.EXE",
      ruleName: "",
    });
    assert.equal(dedupedSingle.isBatch, false);
    assert.equal(dedupedSingle.normalizedSingleFromDelimited, true);
    assert.equal(dedupedSingle.targets.length, 1);
    assert.equal(dedupedSingle.targets[0].pattern, "foo.exe");

    const manualBatch = resolveRuleFormTargets({
      editingRule: false,
      batchTargets: [],
      matchMode: "process_name",
      pattern: "node.exe;python.exe",
      ruleName: "",
    });
    assert.equal(manualBatch.isBatch, true);
    assert.equal(manualBatch.targets.length, 2);
    assert.equal(manualBatch.exceedsMaxBatch, false);

    const tooMany = Array.from({ length: MAX_BATCH_RULES + 1 }, (_, i) => ({
      key: `process_name:app${i}.exe`,
      name: `app${i}`,
      matchMode: "process_name",
      pattern: `app${i}.exe`,
    }));
    const overflow = resolveRuleFormTargets({
      editingRule: false,
      batchTargets: tooMany,
      matchMode: "process_name",
      pattern: "",
      ruleName: "",
    });
    assert.equal(overflow.isBatch, true);
    assert.equal(overflow.exceedsMaxBatch, true);

    const editMode = resolveRuleFormTargets({
      editingRule: true,
      batchTargets: tooMany,
      matchMode: "process_name",
      pattern: "single.exe;other.exe",
      ruleName: "My Rule",
    });
    assert.equal(editMode.isBatch, false);
    assert.equal(editMode.targets.length, 1);
    assert.equal(editMode.targets[0].pattern, "single.exe;other.exe");

    assert.equal(canAddMorePickerTargets(MAX_BATCH_RULES - 1, false), true);
    assert.equal(canAddMorePickerTargets(MAX_BATCH_RULES, false), false);
    assert.equal(canAddMorePickerTargets(MAX_BATCH_RULES, true), true);
    const helpersSrc = fs.readFileSync(
      path.join(uiRoot, "src", "ruleFormHelpers.ts"),
      "utf8",
    );
    assert.match(helpersSrc, /export const MAX_BATCH_RULES = 64;/);
  });

  it("guards Modal Escape handling with defaultPrevented and separates replace vs multi picker flows in RulesPage", () => {
    const modalSrc = fs.readFileSync(
      path.join(uiRoot, "src", "components", "ui", "Modal.tsx"),
      "utf8",
    );
    assert.match(modalSrc, /ev\.key === "Escape" && !ev\.defaultPrevented && !preventClose/);

    const tooltipSrc = fs.readFileSync(
      path.join(uiRoot, "src", "components", "ui", "HelpTooltip.tsx"),
      "utf8",
    );
    assert.match(tooltipSrc, /document\.addEventListener\("keydown", onKeyDown\)/);
    assert.match(tooltipSrc, /e\.preventDefault\(\)/);

    const rulesSrc = fs.readFileSync(
      path.join(uiRoot, "src", "pages", "RulesPage.tsx"),
      "utf8",
    );
    assert.match(rulesSrc, /handleOpenAppPicker\("replace"\)/);
    assert.match(rulesSrc, /handleOpenAppPicker\("multi"\)/);
    assert.match(rulesSrc, /className="rule-editor-error-bar"/);
    assert.match(rulesSrc, /batchProcessFilterConflictErr/);
    assert.doesNotMatch(rulesSrc, /resolvedFormTargets\.targets\.slice\(0, MAX_BATCH_RULES\)/);
    assert.match(rulesSrc, /useMulti && resolvedFormTargets\.exceedsMaxBatch/);
    assert.match(rulesSrc, /customRuleName: effectiveCustomRuleName/);
  });

  it("inserts multiline process pastes at cursor/selection without clobbering existing input", () => {
    assert.equal(insertMultilineProcessPaste("a.exe;", "b.exe", 6, 6), null);
    assert.equal(
      insertMultilineProcessPaste("a.exe;", "b.exe\nc.exe", 6, 6),
      "a.exe; b.exe; c.exe",
    );
    assert.equal(
      insertMultilineProcessPaste("a.exe; ", "b.exe\r\nc.exe", 7, 7),
      "a.exe; b.exe; c.exe",
    );
    assert.equal(
      insertMultilineProcessPaste("a.exe", "b.exe\nc.exe", 5, 5),
      "a.exe; b.exe; c.exe",
    );
    assert.equal(
      insertMultilineProcessPaste("a.exe; old.exe; d.exe", "b.exe\nc.exe", 7, 14),
      "a.exe; b.exe; c.exe; d.exe",
    );
    assert.equal(
      insertMultilineProcessPaste("a.exe; d.exe", "b.exe\nc.exe", 7, 7),
      "a.exe; b.exe; c.exe; d.exe",
    );
    assert.equal(
      insertMultilineProcessPaste("a.exe; old.exe", "  \n  ", 5, 14),
      "a.exe",
    );
  });
});
