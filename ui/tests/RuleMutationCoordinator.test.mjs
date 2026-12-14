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
let createRuleMutationCoordinator;
let stripOuterQuotesIfLocalFilePath;
let looksInspectableRuleTargetPath;
let needsStrictFileResolution;

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeRule(overrides = {}) {
  return {
    id: "rule-1",
    name: "Demo",
    enabled: true,
    match_mode: "executable_path",
    pattern: "C:\\Apps\\Demo.exe",
    include_children: true,
    kill_switch: false,
    action: { type: "proxy", proxy_id: "__builtin_mihomo__" },
    mihomo_target: null,
    allow_quic: false,
    bypass_tailscale: false,
    bypass_lan_direct: false,
    ...overrides,
  };
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-coord-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          createRuleMutationCoordinator,
          stripOuterQuotesIfLocalFilePath,
          looksInspectableRuleTargetPath,
          needsStrictFileResolution,
        } from "./src/ruleMutationCoordinator.ts";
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
  createRuleMutationCoordinator = mod.createRuleMutationCoordinator;
  stripOuterQuotesIfLocalFilePath = mod.stripOuterQuotesIfLocalFilePath;
  looksInspectableRuleTargetPath = mod.looksInspectableRuleTargetPath;
  needsStrictFileResolution = mod.needsStrictFileResolution;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("ruleMutationCoordinator path helpers", () => {
  it("strips quotes and identifies strict/inspectable local rule targets", () => {
    assert.equal(
      stripOuterQuotesIfLocalFilePath('  "C:\\Apps\\Sample.msixbundle"  '),
      "C:\\Apps\\Sample.msixbundle",
    );
    assert.equal(stripOuterQuotesIfLocalFilePath("claude_pzs8sxrjxfjjc"), null);

    assert.equal(needsStrictFileResolution("C:\\B.msix"), true);
    assert.equal(needsStrictFileResolution('"C:\\App.lnk"'), true);
    assert.equal(needsStrictFileResolution("C:\\Apps\\Demo.exe"), false);

    assert.equal(
      looksInspectableRuleTargetPath(
        "C:\\Program Files\\WindowsApps\\Example_1.2.3.0_x64__8wekyb3d8bbwe\\app",
      ),
      true,
    );
    assert.equal(looksInspectableRuleTargetPath("claude_pzs8sxrjxfjjc"), false);
  });
});

describe("createRuleMutationCoordinator concurrency & lifecycle", () => {
  it("blocks Kill Switch, enable toggle, and delete on the same rule while form resolution/save is in flight", async () => {
    const resolveGate = deferred();
    const saveCalls = [];
    const deleteCalls = [];
    const pendingEvents = [];
    let refreshCount = 0;

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => resolveGate.promise,
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          saveCalls.push(rule);
        },
        deleteRule: async (id) => {
          deleteCalls.push(id);
        },
      },
      onRefreshStatus: async () => {
        refreshCount += 1;
      },
      onOptimisticRulePatch: () => {},
      onPendingChange: (id, pending, map) => {
        pendingEvents.push({ id, pending, map });
      },
    });

    const draft = makeRule({ pattern: "C:\\A.msix", kill_switch: false });
    const formSavePromise = coord.saveFormRule({
      rule: draft,
      customRuleName: "",
    });

    assert.equal(coord.isPending("rule-1"), true);
    assert.deepEqual(coord.getPendingMap(), { "rule-1": true });

    // Concurrent Kill Switch toggle, Enable toggle, Delete, and duplicate form submit on same ID must be rejected
    const ksRes = await coord.updateRuleRealtime(draft, { kill_switch: true });
    const enableRes = await coord.updateRuleRealtime(draft, { enabled: false });
    const delRes = await coord.deleteRule("rule-1");
    const dupFormRes = await coord.saveFormRule({
      rule: draft,
      customRuleName: "Duplicate",
    });

    assert.equal(ksRes.status, "busy");
    assert.equal(enableRes.status, "busy");
    assert.equal(delRes.status, "busy");
    assert.equal(dupFormRes.status, "busy");
    assert.equal(saveCalls.length, 0);
    assert.equal(deleteCalls.length, 0);

    resolveGate.resolve({
      kind: "package_family",
      pattern: "example.app_8wekyb3d8bbwe",
      suggested_name: "Example App",
      source: "msix_package_file",
    });

    const outcome = await formSavePromise;
    assert.equal(outcome.status, "ok");
    assert.equal(saveCalls.length, 1);
    assert.equal(saveCalls[0].match_mode, "package_family");
    assert.equal(saveCalls[0].pattern, "example.app_8wekyb3d8bbwe");
    assert.equal(saveCalls[0].name, "Example App");
    assert.equal(refreshCount, 1);
    assert.equal(coord.isPending("rule-1"), false);
    assert.deepEqual(coord.getPendingMap(), {});
    assert.equal(pendingEvents.length, 2);
  });

  it("blocks form save on the same rule while a realtime Kill Switch update is in flight, without blocking other rules", async () => {
    const saveGate = deferred();
    const saveCalls = [];
    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("unexpected resolve");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          saveCalls.push(rule);
          if (rule.id === "rule-1") {
            await saveGate.promise;
          }
        },
        deleteRule: async () => {},
      },
      onRefreshStatus: async () => {},
      onOptimisticRulePatch: () => {},
    });

    const rule1 = makeRule({ id: "rule-1", kill_switch: false });
    const rule2 = makeRule({ id: "rule-2", pattern: "C:\\Apps\\Other.exe" });

    const realtimePromise = coord.updateRuleRealtime(rule1, {
      kill_switch: true,
    });

    // Same rule ID cannot start form save
    const blockedForm = await coord.saveFormRule({
      rule: rule1,
      customRuleName: "Demo",
    });
    assert.equal(blockedForm.status, "busy");

    // Different rule ID proceeds independently
    const otherOutcome = await coord.saveFormRule({
      rule: rule2,
      customRuleName: "Other",
    });
    assert.equal(otherOutcome.status, "ok");

    saveGate.resolve();
    const rtOutcome = await realtimePromise;
    assert.equal(rtOutcome.status, "ok");
    assert.deepEqual(
      saveCalls.map((r) => r.id),
      ["rule-1", "rule-2"],
    );
  });

  it("aborts pre-save commit when unmounted during resolution and preserves lock across page remount once save starts", async () => {
    const resolveGate = deferred();
    const saveGate = deferred();
    const saveStarted = deferred();
    const saveCalls = [];
    let isMounted = true;

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => resolveGate.promise,
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          saveCalls.push(rule);
          saveStarted.resolve();
          await saveGate.promise;
        },
        deleteRule: async () => {},
      },
      onRefreshStatus: async () => {},
      onOptimisticRulePatch: () => {},
    });

    // Case A: Unmounted BEFORE pre-save resolution finishes -> must abort before api.saveRule
    const abortedUiCalls = [];
    const abortedPromise = coord.saveFormRule({
      rule: makeRule({ id: "rule-abort", pattern: "C:\\A.msix" }),
      customRuleName: "",
      shouldCommit: () => isMounted,
      shouldUpdateUi: () => isMounted,
      onSuccess: () => abortedUiCalls.push("success"),
    });
    isMounted = false;
    resolveGate.resolve({
      kind: "package_family",
      pattern: "a_8wekyb3d8bbwe",
      suggested_name: "A",
      source: "msix_package_file",
    });
    const abortedOutcome = await abortedPromise;
    assert.equal(abortedOutcome.status, "aborted");
    assert.equal(saveCalls.length, 0);
    assert.equal(abortedUiCalls.length, 0);
    assert.equal(coord.isPending("rule-abort"), false);

    // Case B: Unmounted AFTER api.saveRule already started -> App coordinator retains lock across remount
    isMounted = true;
    const remountSuccessCalls = [];
    const inflightPromise = coord.saveFormRule({
      rule: makeRule({ id: "rule-remount", pattern: "C:\\Apps\\A.exe" }),
      customRuleName: "A",
      shouldCommit: () => isMounted,
      shouldUpdateUi: () => isMounted,
      onSuccess: () => remountSuccessCalls.push("old-page"),
    });

    await saveStarted.promise;

    // Switch away (unmount old RulesPage) and come back (remount new RulesPage)
    isMounted = false;
    assert.equal(coord.isPending("rule-remount"), true);

    const secondAttemptOnRemount = await coord.saveFormRule({
      rule: makeRule({ id: "rule-remount", pattern: "C:\\Apps\\B.exe" }),
      customRuleName: "B",
      shouldCommit: () => true,
      shouldUpdateUi: () => true,
    });
    assert.equal(secondAttemptOnRemount.status, "busy");
    assert.equal(saveCalls.length, 1);

    saveGate.resolve();
    const inflightOutcome = await inflightPromise;
    assert.equal(inflightOutcome.status, "ok");
    assert.equal(remountSuccessCalls.length, 0);
    assert.equal(coord.isPending("rule-remount"), false);
  });

  it("releases lock and surfaces error when resolution or save fails", async () => {
    const errors = [];
    let refreshCount = 0;

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("Invalid bundle");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async () => {
          throw new Error("IPC failed");
        },
        deleteRule: async () => {
          throw new Error("Delete failed");
        },
      },
      onRefreshStatus: async () => {
        refreshCount += 1;
      },
      onOptimisticRulePatch: () => {},
    });

    const err1 = await coord.saveFormRule({
      rule: makeRule({ id: "r1", pattern: "C:\\Broken.msix" }),
      customRuleName: "",
      onError: (e) => errors.push(String(e)),
    });
    assert.equal(err1.status, "error");
    assert.equal(coord.isPending("r1"), false);
    assert.equal(refreshCount, 0);

    const err2 = await coord.saveFormRule({
      rule: makeRule({ id: "r2", pattern: "C:\\Apps\\Valid.exe" }),
      customRuleName: "Valid",
      onError: (e) => errors.push(String(e)),
    });
    assert.equal(err2.status, "error");
    assert.equal(coord.isPending("r2"), false);
    assert.equal(refreshCount, 1);

    const err3 = await coord.deleteRule("r3", {
      onError: (e) => errors.push(String(e)),
    });
    assert.equal(err3.status, "error");
    assert.equal(coord.isPending("r3"), false);
    assert.equal(refreshCount, 2);
    assert.equal(errors.length, 3);
  });
});
