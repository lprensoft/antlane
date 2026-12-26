import assert from "node:assert/strict";
import test from "node:test";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const ts = require("typescript");

function loadTsModule(relPath) {
  const fullPath = path.resolve(import.meta.dirname, "..", relPath);
  const src = fs.readFileSync(fullPath, "utf8");
  const { outputText } = ts.transpileModule(src, {
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
    },
    fileName: fullPath,
  });
  const mod = { exports: {} };
  const ctx = {
    module: mod,
    exports: mod.exports,
    require,
    console,
  };
  vm.runInNewContext(outputText, ctx, { filename: fullPath });
  return mod.exports;
}

const pf = loadTsModule("src/processFilterHelpers.ts");
const rf = loadTsModule("src/ruleFormHelpers.ts");

test("isSharedRuntimeTarget recognizes all 10 shared runtimes and excludes native exes", () => {
  const runtimes = [
    "node.exe",
    "python.exe",
    "pythonw.exe",
    "bun.exe",
    "deno.exe",
    "uv.exe",
    "pwsh.exe",
    "powershell.exe",
    "cmd.exe",
    "java.exe",
  ];
  for (const exe of runtimes) {
    assert.equal(pf.isSharedRuntimeTarget("process_name", exe), true, exe);
    assert.equal(
      pf.isSharedRuntimeTarget("executable_path", `C:\\Tools\\${exe}`),
      true,
      exe,
    );
    assert.equal(
      rf.detectCliTargetHint("process_name", exe),
      "shared_runtime",
      `detectCliTargetHint should flag ${exe}`,
    );
  }
  assert.equal(pf.isSharedRuntimeTarget("executable_path", "C:\\Apps\\code.exe"), false);
  assert.equal(pf.isSharedRuntimeTarget("package_family", "node.exe"), false);
});

const norm = (v) => JSON.parse(JSON.stringify(v));

test("normalizeCwdPrefixInput enforces absolute Windows path and trailing backslash", () => {
  assert.deepEqual(norm(pf.normalizeCwdPrefixInput("  C:/Work/MyApp  ")), {
    value: "C:\\Work\\MyApp\\",
  });
  assert.deepEqual(norm(pf.normalizeCwdPrefixInput('"D:\\Projects\\Demo\\"')), {
    value: "D:\\Projects\\Demo\\",
  });
  assert.equal(pf.normalizeCwdPrefixInput("work\\app").error, "not_absolute");
  assert.equal(
    pf.normalizeCwdPrefixInput("C:\\work\\..\\secret").error,
    "path_traversal",
  );
  assert.equal(
    pf.normalizeCwdPrefixInput("C:\\work\\bad\npath").error,
    "control_chars",
  );
});

test("buildAndValidateProcessFilter trims, deduplicates, and enforces limits", () => {
  const ok = pf.buildAndValidateProcessFilter({
    cmdlinePatterns: ["  codex  ", "CODEX", "", "mcp-server-*.js"],
    cwdPrefixes: ["C:/Work/ProjA", "c:\\work\\proja\\"],
    combineMode: "all",
  });
  assert.equal(ok.errorCode, undefined);
  assert.deepEqual(norm(ok.filter), {
    cmdline_patterns: ["codex", "mcp-server-*.js"],
    cwd_prefixes: ["C:\\Work\\ProjA\\"],
    combine_mode: "all",
  });

  const empty = pf.buildAndValidateProcessFilter({
    cmdlinePatterns: ["  "],
    cwdPrefixes: [],
    combineMode: "any",
  });
  assert.equal(empty.errorCode, undefined);
  assert.equal(empty.filter, null);

  const tooLong = pf.buildAndValidateProcessFilter({
    cmdlinePatterns: ["x".repeat(pf.MAX_PROCESS_FILTER_PATTERN_CHARS + 1)],
    cwdPrefixes: [],
    combineMode: "all",
  });
  assert.equal(tooLong.errorCode, "pattern_too_long");

  const tooMany = pf.buildAndValidateProcessFilter({
    cmdlinePatterns: Array.from(
      { length: pf.MAX_PROCESS_FILTER_PATTERNS + 1 },
      (_, i) => `p${i}`,
    ),
    cwdPrefixes: [],
    combineMode: "all",
  });
  assert.equal(tooMany.errorCode, "too_many_patterns");
});

test("suggestProcessFilterFromInstance extracts script name and skips redacted tokens", () => {
  const res1 = pf.suggestProcessFilterFromInstance({
    cmdline_preview:
      '"C:\\Program Files\\nodejs\\node.exe" --api-key *** "C:\\Tools\\mcp-server-github.js" --port 3000',
    cwd: "C:/Users/dev/project",
  });
  assert.deepEqual(norm(res1), {
    cmdlinePattern: "mcp-server-github.js",
    cwdPrefix: "C:\\Users\\dev\\project\\",
  });

  const res2 = pf.suggestProcessFilterFromInstance({
    cmdline_preview: "node.exe --token *** codex --profile dev",
    cwd: null,
  });
  assert.deepEqual(norm(res2), {
    cmdlinePattern: "codex",
    cwdPrefix: null,
  });
});

test("formatProcessFilterSummary summarizes cmdline and cwd with combine operator", () => {
  assert.equal(pf.formatProcessFilterSummary(null), "");
  assert.equal(
    pf.formatProcessFilterSummary({
      cmdline_patterns: ["codex"],
      cwd_prefixes: ["C:\\Work\\"],
      combine_mode: "all",
    }),
    "CMD: codex & CWD: C:\\Work\\",
  );
  assert.equal(
    pf.formatProcessFilterSummary({
      cmdline_patterns: ["codex"],
      cwd_prefixes: ["C:\\Work\\"],
      combine_mode: "any",
    }),
    "CMD: codex | CWD: C:\\Work\\",
  );
});

test("all 4 locales include runtime filter i18n keys", () => {
  const i18nPath = path.resolve(import.meta.dirname, "..", "src/i18n.ts");
  const src = fs.readFileSync(i18nPath, "utf8");
  const requiredKeys = [
    "rules.cliSharedRuntimeFilterBtn",
    "rules.pfTitle",
    "rules.pfRuntimeOnlyHint",
    "rules.pfCmdPickBtn",
    "rules.procPickerExpandInstances",
  ];
  for (const key of requiredKeys) {
    const matches = src.match(new RegExp(`"${key.replace(/\./g, "\\.")}":`, "g")) ?? [];
    assert.equal(matches.length, 4, `expected 4 locale entries for ${key}`);
  }
  const noInstMatches = src.match(/"rules\.procPickerNoInstancesHint":/g) ?? [];
  assert.equal(noInstMatches.length, 4, "expected 4 locale entries for procPickerNoInstancesHint");
});

test("defensive normalization handles cmdline-only, cwd-only, and missing-key legacy shapes", () => {
  assert.deepEqual(norm(pf.normalizeProcessFilterArrays({ cmdline_patterns: ["codex"] })), {
    cmdline_patterns: ["codex"],
    cwd_prefixes: [],
    combine_mode: "all",
  });
  assert.deepEqual(norm(pf.normalizeProcessFilterArrays({ cwd_prefixes: ["C:\\Work\\"] })), {
    cmdline_patterns: [],
    cwd_prefixes: ["C:\\Work\\"],
    combine_mode: "all",
  });
  assert.deepEqual(norm(pf.normalizeProcessFilterArrays({})), {
    cmdline_patterns: [],
    cwd_prefixes: [],
    combine_mode: "all",
  });
  assert.equal(pf.hasActiveProcessFilter({ cmdline_patterns: ["codex"] }), true);
  assert.equal(pf.hasActiveProcessFilter({ cwd_prefixes: ["C:\\Work\\"] }), true);
  assert.equal(pf.hasActiveProcessFilter({}), false);
  assert.equal(pf.formatProcessFilterSummary({ cmdline_patterns: ["codex"] }), "CMD: codex");
  assert.equal(pf.formatProcessFilterSummary({ cwd_prefixes: ["C:\\Work\\"] }), "CWD: C:\\Work\\");
  assert.equal(pf.formatProcessFilterSummary({}), "");
});

test("resolvePickerProcessAction locks down filter-only mode against target overwrite", () => {
  assert.equal(pf.resolvePickerProcessAction(false, 0), "select_target");
  assert.equal(pf.resolvePickerProcessAction(false, 3), "select_target");
  assert.equal(pf.resolvePickerProcessAction(true, 0), "disabled_no_instances");
  assert.equal(pf.resolvePickerProcessAction(true, 2), "toggle_instances");
});

test("computeEffectiveProcessFilter merges pending uncommitted input text live", () => {
  const eff = pf.computeEffectiveProcessFilter({
    cmdlinePatterns: ["codex"],
    cmdlineInput: "  mcp-server-*.js  ",
    cwdPrefixes: [],
    cwdInput: "C:/Work/ProjA",
    combineMode: "any",
  });
  assert.deepEqual(norm(eff), {
    cmdlinePatterns: ["codex", "mcp-server-*.js"],
    cwdPrefixes: ["C:\\Work\\ProjA\\"],
    combineMode: "any",
    activeCount: 3,
    hasBothCategories: true,
    isActive: true,
  });

  // Duplicate pending input does not double-count
  const dedup = pf.computeEffectiveProcessFilter({
    cmdlinePatterns: ["codex"],
    cmdlineInput: "CODEX",
    cwdPrefixes: [],
    cwdInput: "   ",
    combineMode: "all",
  });
  assert.equal(dedup.activeCount, 1);
  assert.equal(dedup.hasBothCategories, false);
  assert.equal(dedup.isActive, true);
});
