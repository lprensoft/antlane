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

  it("failed realtime toggle rolls back optimistic list patch without syncing form, and success syncs scoped patch after save", async () => {
    const initialRule = makeRule({ id: "r1", enabled: true, kill_switch: true });
    let rulesState = [initialRule];
    const events = [];
    let shouldFailSave = true;

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("not expected");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          events.push({ type: "saveApi", rule });
          if (shouldFailSave) {
            throw new Error("save failed");
          }
        },
        deleteRule: async () => {},
      },
      onRefreshStatus: async () => {
        events.push({ type: "refresh" });
      },
      onOptimisticRulePatch: (updated) => {
        events.push({ type: "optimisticPatch", kill_switch: updated.kill_switch, enabled: updated.enabled });
        rulesState = rulesState.map((item) => (item.id === updated.id ? updated : item));
      },
    });

    const formState = {
      enabled: true,
      kill_switch: true,
    };

    const failedOutcome = await coord.updateRuleRealtime(
      initialRule,
      { kill_switch: false },
      {
        onAppliedToForm: (updated, patch) => {
          events.push({ type: "appliedToForm", updated, patch });
          if ("enabled" in patch && patch.enabled !== undefined) {
            formState.enabled = updated.enabled;
          }
          if ("kill_switch" in patch && patch.kill_switch !== undefined) {
            formState.kill_switch = updated.kill_switch;
          }
        },
        onError: (err) => {
          events.push({ type: "error", message: String(err) });
        },
      },
    );

    assert.equal(failedOutcome.status, "error");
    assert.equal(rulesState[0].kill_switch, true);
    assert.equal(formState.kill_switch, true);
    assert.equal(events.some((e) => e.type === "appliedToForm"), false);

    // Next save succeeds: form only syncs the patched field (enabled), preserving unsaved kill_switch edits.
    shouldFailSave = false;
    formState.kill_switch = false;
    events.length = 0;

    const okOutcome = await coord.updateRuleRealtime(
      initialRule,
      { enabled: false },
      {
        onAppliedToForm: (updated, patch) => {
          events.push({ type: "appliedToForm", patch });
          if ("enabled" in patch && patch.enabled !== undefined) {
            formState.enabled = updated.enabled;
          }
          if ("kill_switch" in patch && patch.kill_switch !== undefined) {
            formState.kill_switch = updated.kill_switch;
          }
        },
      },
    );

    assert.equal(okOutcome.status, "ok");
    assert.equal(formState.enabled, false);
    assert.equal(formState.kill_switch, false);
    const saveIdx = events.findIndex((e) => e.type === "saveApi");
    const formIdx = events.findIndex((e) => e.type === "appliedToForm");
    assert.ok(saveIdx >= 0 && formIdx > saveIdx);
  });

  it("treats persisted rules with WFP apply_error as partial success without rolling back persisted state", async () => {
    const rule1 = makeRule({ id: "r1", enabled: true, kill_switch: false });
    let localRules = [rule1];
    const events = [];
    const formState = {
      open: true,
      editingRule: true,
      ruleId: "r1",
      enabled: false, // unsaved form edit on unrelated field
      kill_switch: false,
    };

    const wfpSaveErr = "规则已保存，但 WFP 内核网络锁应用失败: mock wfp";
    const wfpDelErr = "规则已删除，但 WFP 内核同步失败: mock wfp";
    const refreshDel = deferred();

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("not expected");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          if (rule.id === "r2") {
            const normalized = { ...rule, pattern: "normalized.exe", name: "normalized.exe" };
            return { persisted: true, rule: normalized, apply_error: wfpSaveErr };
          }
          return { persisted: true, rule, apply_error: wfpSaveErr };
        },
        deleteRule: async (ruleId) => {
          return { persisted: true, rule_id: ruleId, apply_error: wfpDelErr };
        },
      },
      onRefreshStatus: async () => {
        if (events.includes("deleteLocal")) {
          await refreshDel.promise;
        }
      },
      onOptimisticRulePatch: (updated) => {
        localRules = localRules.map((item) => (item.id === updated.id ? updated : item));
      },
      onRuleSavedLocal: (saved) => {
        events.push(`savedLocal:${saved.id}`);
        const exists = localRules.some((item) => item.id === saved.id);
        localRules = exists
          ? localRules.map((item) => (item.id === saved.id ? saved : item))
          : [...localRules, saved];
      },
      onRuleDeletedLocal: (ruleId) => {
        events.push("deleteLocal");
        events.push(`deletedLocal:${ruleId}`);
        localRules = localRules.filter((item) => item.id !== ruleId);
      },
    });

    // 1. Realtime Kill Switch toggle succeeds in config but fails WFP apply.
    const rtOutcome = await coord.updateRuleRealtime(
      rule1,
      { kill_switch: true },
      {
        onAppliedToForm: (updated, patch) => {
          if ("enabled" in patch && patch.enabled !== undefined) {
            formState.enabled = updated.enabled;
          }
          if ("kill_switch" in patch && patch.kill_switch !== undefined) {
            formState.kill_switch = updated.kill_switch;
          }
        },
        onError: (err) => {
          events.push(`rtError:${String(err)}`);
        },
      },
    );
    assert.deepEqual(rtOutcome, { status: "partial", error: wfpSaveErr });
    assert.equal(localRules.find((r) => r.id === "r1")?.kill_switch, true);
    assert.equal(formState.kill_switch, true);
    assert.equal(formState.enabled, false);
    assert.ok(events.includes(`rtError:${wfpSaveErr}`));

    // 2. Form save succeeds in config (and normalizes rule) while WFP fails: closes form and keeps warning.
    const r2Input = makeRule({ id: "r2", pattern: "  Raw.exe ", name: "" });
    const formOutcome = await coord.saveFormRule({
      rule: r2Input,
      customRuleName: "",
      onSuccess: () => {
        events.push("formSuccess");
        formState.open = false;
      },
      onError: (err) => {
        events.push(`formError:${String(err)}`);
      },
    });
    assert.deepEqual(formOutcome, { status: "partial", error: wfpSaveErr });
    assert.equal(localRules.find((r) => r.id === "r2")?.pattern, "normalized.exe");
    assert.equal(formState.open, false);
    const formSuccessIdx = events.indexOf("formSuccess");
    const formErrorIdx = events.indexOf(`formError:${wfpSaveErr}`);
    assert.ok(formSuccessIdx >= 0 && formErrorIdx > formSuccessIdx);

    // 3. Delete succeeds in config while WFP fails: removes locally before refresh, closes form, and warns.
    const delPromise = coord.deleteRule("r1", {
      onDeleted: () => {
        events.push("delClosedForm");
        formState.editingRule = false;
      },
      onError: (err) => {
        events.push(`delError:${String(err)}`);
      },
    });
    await new Promise((r) => setImmediate(r));
    assert.equal(localRules.some((r) => r.id === "r1"), false);
    assert.equal(formState.editingRule, false);
    assert.ok(events.includes(`delError:${wfpDelErr}`));
    refreshDel.resolve();

    const delOutcome = await delPromise;
    assert.deepEqual(delOutcome, { status: "partial", error: wfpDelErr });
  });

  it("deleteRule syncs local removal before refresh and keeps deletion across superseded refresh", async () => {
    const ruleA = makeRule({ id: "rule-a", name: "A" });
    const ruleB = makeRule({ id: "rule-b", name: "B", enabled: true });
    let backendRules = [ruleA, ruleB];
    let localRules = [ruleA, ruleB];
    let statusSeq = 0;

    const deleteApiGate = deferred();
    const refreshA = deferred();
    const refreshB = deferred();
    let refreshCount = 0;

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("not expected");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          backendRules = backendRules.map((r) => (r.id === rule.id ? rule : r));
          return { persisted: true, rule, apply_error: null };
        },
        deleteRule: async (ruleId) => {
          await deleteApiGate.promise;
          backendRules = backendRules.filter((r) => r.id !== ruleId);
          return { persisted: true, rule_id: ruleId, apply_error: null };
        },
      },
      onRefreshStatus: async () => {
        const idx = ++refreshCount;
        const reqSeq = ++statusSeq;
        if (idx === 1) {
          const staleSnapshot = await refreshA.promise;
          if (reqSeq !== statusSeq) return;
          localRules = staleSnapshot;
        } else {
          const nextSnapshot = await refreshB.promise;
          if (reqSeq !== statusSeq) return;
          localRules = nextSnapshot;
        }
      },
      onOptimisticRulePatch: (updated) => {
        statusSeq += 1;
        localRules = localRules.map((item) => (item.id === updated.id ? updated : item));
      },
      onRuleSavedLocal: (saved) => {
        statusSeq += 1;
        localRules = localRules.map((item) => (item.id === saved.id ? saved : item));
      },
      onRuleDeletedLocal: (ruleId) => {
        statusSeq += 1;
        localRules = localRules.filter((item) => item.id !== ruleId);
      },
    });

    const delPromise = coord.deleteRule("rule-a");
    deleteApiGate.resolve();
    await new Promise((r) => setImmediate(r));

    // Before refreshA completes, rule-a must already be gone from local state.
    assert.equal(refreshCount, 1);
    assert.equal(localRules.some((r) => r.id === "rule-a"), false);

    // Concurrent rule-b update supersedes refreshA (statusSeq increments).
    const updPromise = coord.updateRuleRealtime(ruleB, { enabled: false });
    await new Promise((r) => setImmediate(r));

    // Stale refreshA resolves with snapshot containing rule-a while refreshB is still pending.
    refreshA.resolve([ruleA, ruleB]);
    const delOutcome = await delPromise;
    assert.equal(delOutcome.status, "ok");
    assert.equal(coord.isPending("rule-a"), false);
    // Still absent after rule-a lock releases and before refreshB completes.
    assert.equal(localRules.some((r) => r.id === "rule-a"), false);

    refreshB.resolve(backendRules);
    const updOutcome = await updPromise;
    assert.equal(updOutcome.status, "ok");
    assert.equal(localRules.some((r) => r.id === "rule-a"), false);
    assert.equal(localRules.find((r) => r.id === "rule-b")?.enabled, false);
  });

  it("updateRuleRealtime syncs persisted rule locally even when stale concurrent refreshes interleave and supersede its refresh", async () => {
    const ruleA = makeRule({ id: "rule-a", name: "A", kill_switch: false });
    const ruleB = makeRule({ id: "rule-b", name: "B", enabled: true });
    let backendRules = [ruleA, ruleB];
    let localRules = [ruleA, ruleB];
    let statusSeq = 0;

    const saveAGate = deferred();
    const refreshA = deferred();
    const refreshB = deferred();
    let refreshCount = 0;

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("not expected");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          if (rule.id === "rule-a") {
            await saveAGate.promise;
          }
          backendRules = backendRules.map((r) => (r.id === rule.id ? rule : r));
          return { persisted: true, rule, apply_error: null };
        },
        deleteRule: async (ruleId) => ({ persisted: true, rule_id: ruleId, apply_error: null }),
      },
      onRefreshStatus: async () => {
        const idx = ++refreshCount;
        const reqSeq = ++statusSeq;
        if (idx === 1) {
          await refreshA.promise;
          if (reqSeq !== statusSeq) return;
          localRules = [...backendRules];
        } else {
          await refreshB.promise;
          if (reqSeq !== statusSeq) return;
          localRules = [...backendRules];
        }
      },
      onOptimisticRulePatch: (updated) => {
        statusSeq += 1;
        localRules = localRules.map((item) => (item.id === updated.id ? updated : item));
      },
      onRuleSavedLocal: (saved) => {
        statusSeq += 1;
        localRules = localRules.map((item) => (item.id === saved.id ? saved : item));
      },
    });

    const rtAPromise = coord.updateRuleRealtime(ruleA, { kill_switch: true });
    await new Promise((r) => setImmediate(r));

    // Simulate an in-flight refresh from another rule completing while saveA is still pending and clobbering local ruleA with stale kill_switch=false.
    localRules = [ruleA, { ...ruleB, enabled: false }];

    saveAGate.resolve();
    await new Promise((r) => setImmediate(r));
    assert.equal(refreshCount, 1);

    // Concurrent rule-b update supersedes refreshA (statusSeq increments).
    const rtBPromise = coord.updateRuleRealtime(ruleB, { enabled: false });
    await new Promise((r) => setImmediate(r));

    // refreshA resolves while refreshB is still pending (dropped due to statusSeq mismatch).
    refreshA.resolve();
    const resA = await rtAPromise;
    assert.equal(resA.status, "ok");
    assert.equal(coord.isPending("rule-a"), false);
    assert.equal(localRules.find((r) => r.id === "rule-a")?.kill_switch, true);

    refreshB.resolve();
    const resB = await rtBPromise;
    assert.equal(resB.status, "ok");
    assert.equal(localRules.find((r) => r.id === "rule-a")?.kill_switch, true);
  });

  it("saveFormRule syncs persisted rule locally before status refresh resolves", async () => {
    const ruleA = makeRule({ id: "rule-a", name: "A" });
    let localRules = [ruleA];
    const saveCGate = deferred();
    const refreshC = deferred();
    let refreshStarted = false;

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("not expected");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          await saveCGate.promise;
          return { persisted: true, rule, apply_error: null };
        },
        deleteRule: async (ruleId) => ({ persisted: true, rule_id: ruleId, apply_error: null }),
      },
      onRefreshStatus: async () => {
        refreshStarted = true;
        await refreshC.promise;
      },
      onOptimisticRulePatch: () => {},
      onRuleSavedLocal: (saved) => {
        const exists = localRules.some((item) => item.id === saved.id);
        localRules = exists
          ? localRules.map((item) => (item.id === saved.id ? saved : item))
          : [...localRules, saved];
      },
    });

    const savePromise = coord.saveFormRule({
      rule: makeRule({ id: "rule-c", name: "Rule C", pattern: "C:\\Apps\\c.exe" }),
      customRuleName: "Rule C",
    });

    saveCGate.resolve();
    await new Promise((r) => setImmediate(r));
    assert.equal(refreshStarted, true);
    assert.equal(localRules.some((r) => r.id === "rule-c"), true);

    refreshC.resolve();
    const outcome = await savePromise;
    assert.equal(outcome.status, "ok");
  });

  it("reports saveFormRule errors and apply_error globally even when shouldUpdateUi becomes false after page navigation", async () => {
    const globalErrors = [];
    const paramErrors = [];
    const successCalls = [];
    let isMounted = true;
    const errGate = deferred();
    const partialGate = deferred();

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("not expected");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          if (rule.id === "rule-err") {
            await errGate.promise;
            throw new Error("IPC save failed after navigation");
          }
          await partialGate.promise;
          return {
            persisted: true,
            rule,
            apply_error: "WFP apply failed after navigation",
          };
        },
        deleteRule: async (ruleId) => ({ persisted: true, rule_id: ruleId, apply_error: null }),
      },
      onRefreshStatus: async () => {},
      onOptimisticRulePatch: () => {},
      onError: (err) => globalErrors.push(String(err)),
    });

    const errPromise = coord.saveFormRule({
      rule: makeRule({ id: "rule-err" }),
      customRuleName: "Err",
      shouldCommit: () => true,
      shouldUpdateUi: () => isMounted,
      onSuccess: () => successCalls.push("err-success"),
      onError: (err) => paramErrors.push(String(err)),
    });

    const partialPromise = coord.saveFormRule({
      rule: makeRule({ id: "rule-partial" }),
      customRuleName: "Partial",
      shouldCommit: () => true,
      shouldUpdateUi: () => isMounted,
      onSuccess: () => successCalls.push("partial-success"),
      onError: (err) => paramErrors.push(String(err)),
    });

    // Simulate user navigating away from RulesPage while IPC calls are in flight.
    isMounted = false;
    errGate.resolve();
    partialGate.resolve();

    const [errOutcome, partialOutcome] = await Promise.all([errPromise, partialPromise]);
    assert.equal(errOutcome.status, "error");
    assert.equal(partialOutcome.status, "partial");
    assert.deepEqual(successCalls, []);
    assert.deepEqual(globalErrors, [
      "Error: IPC save failed after navigation",
      "WFP apply failed after navigation",
    ]);
    assert.deepEqual(paramErrors, [
      "Error: IPC save failed after navigation",
      "WFP apply failed after navigation",
    ]);
  });

  it("reports updateRuleRealtime and deleteRule errors and apply_error to deps.onError without component hooks", async () => {
    const globalErrors = [];
    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("not expected");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          if (rule.id === "rt-fail") {
            throw new Error("realtime save failed");
          }
          return {
            persisted: true,
            rule,
            apply_error: "realtime wfp partial error",
          };
        },
        deleteRule: async (ruleId) => {
          if (ruleId === "del-fail") {
            throw new Error("delete failed");
          }
          return {
            persisted: true,
            rule_id: ruleId,
            apply_error: "delete wfp partial error",
          };
        },
      },
      onRefreshStatus: async () => {},
      onOptimisticRulePatch: () => {},
      onError: (err) => globalErrors.push(String(err)),
    });

    const rtFail = await coord.updateRuleRealtime(makeRule({ id: "rt-fail" }), { enabled: false });
    const rtPartial = await coord.updateRuleRealtime(makeRule({ id: "rt-partial" }), {
      kill_switch: true,
    });
    const delFail = await coord.deleteRule("del-fail");
    const delPartial = await coord.deleteRule("del-partial");

    assert.equal(rtFail.status, "error");
    assert.equal(rtPartial.status, "partial");
    assert.equal(delFail.status, "error");
    assert.equal(delPartial.status, "partial");
    assert.deepEqual(globalErrors, [
      "Error: realtime save failed",
      "realtime wfp partial error",
      "Error: delete failed",
      "delete wfp partial error",
    ]);
  });

  it("threads expectedPresetId and expectedRevision tokens into saveRule and deleteRule", async () => {
    const tokens = [];
    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("not expected");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule, token) => {
          tokens.push({ op: "save", id: rule.id, token });
          return { persisted: true, rule, apply_error: null };
        },
        deleteRule: async (ruleId, token) => {
          tokens.push({ op: "delete", id: ruleId, token });
          return { persisted: true, rule_id: ruleId, apply_error: null };
        },
      },
      getPresetToken: () => ({ expectedPresetId: "preset-live", expectedRevision: 9 }),
      onRefreshStatus: async () => {},
      onOptimisticRulePatch: () => {},
    });

    await coord.saveFormRule({
      rule: makeRule({ id: "r-form" }),
      customRuleName: "Form Rule",
      presetToken: { expectedPresetId: "preset-open", expectedRevision: 4 },
    });
    await coord.updateRuleRealtime(makeRule({ id: "r-rt" }), { enabled: false });
    await coord.deleteRule("r-del");

    assert.deepEqual(tokens, [
      {
        op: "save",
        id: "r-form",
        token: { expectedPresetId: "preset-open", expectedRevision: 4 },
      },
      {
        op: "save",
        id: "r-rt",
        token: { expectedPresetId: "preset-live", expectedRevision: 9 },
      },
      {
        op: "delete",
        id: "r-del",
        token: { expectedPresetId: "preset-live", expectedRevision: 9 },
      },
    ]);
  });
});

describe("saveBatchFormRules", () => {
  it("saves a batch via saveRulesBatch, notifies local callback per rule, refreshes once, and reports partial apply_error", async () => {
    const batchCalls = [];
    const savedLocalIds = [];
    const pendingEvents = [];
    const errors = [];
    let refreshCount = 0;
    let successCalled = 0;

    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("unexpected resolve");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async () => {
          throw new Error("unexpected single save");
        },
        saveRulesBatch: async (rules, token) => {
          batchCalls.push({ rules, token });
          return {
            persisted: true,
            rules: rules.map((r) => ({ ...r, pattern: r.pattern.toLowerCase() })),
            apply_error: "mock wfp partial",
          };
        },
        deleteRule: async (id) => ({ persisted: true, rule_id: id }),
      },
      onRefreshStatus: async () => {
        refreshCount += 1;
      },
      onOptimisticRulePatch: () => {},
      onRuleSavedLocal: (saved) => savedLocalIds.push(saved.id),
      onError: (err) => errors.push(String(err)),
      onPendingChange: (_id, _pending, map) => pendingEvents.push(map),
    });

    const rules = [
      makeRule({ id: "b1", name: "ChatGPT", match_mode: "process_name", pattern: "ChatGPT.exe" }),
      makeRule({ id: "b2", name: "Claude", match_mode: "process_name", pattern: "Claude.exe" }),
      makeRule({ id: "b3", name: "Cursor", match_mode: "process_name", pattern: "Cursor.exe" }),
    ];

    const outcome = await coord.saveBatchFormRules({
      rules,
      presetToken: { expectedPresetId: "p1", expectedRevision: 3 },
      onSuccess: () => {
        successCalled += 1;
      },
      onError: (err) => errors.push(`hook:${String(err)}`),
    });

    assert.deepEqual(outcome, { status: "partial", error: "mock wfp partial" });
    assert.equal(batchCalls.length, 1);
    assert.deepEqual(batchCalls[0].token, { expectedPresetId: "p1", expectedRevision: 3 });
    assert.deepEqual(savedLocalIds, ["b1", "b2", "b3"]);
    assert.equal(refreshCount, 1);
    assert.equal(successCalled, 1);
    assert.deepEqual(errors, ["mock wfp partial", "hook:mock wfp partial"]);
    assert.deepEqual(pendingEvents[0], { b1: true, b2: true, b3: true });
    assert.deepEqual(pendingEvents[1], {});
  });

  it("refuses non-atomic sequential fallback for multi-rule batches when saveRulesBatch is unavailable", async () => {
    const singleCalls = [];
    const savedLocalIds = [];
    const errors = [];
    const coord = createRuleMutationCoordinator({
      api: {
        resolveRuleTargetFile: async () => {
          throw new Error("unexpected resolve");
        },
        inspectRuleTargetPath: async () => null,
        saveRule: async (rule) => {
          singleCalls.push(rule.id);
          return { persisted: true, rule, apply_error: null };
        },
        deleteRule: async (id) => ({ persisted: true, rule_id: id }),
      },
      onRefreshStatus: async () => {},
      onOptimisticRulePatch: () => {},
      onRuleSavedLocal: (saved) => savedLocalIds.push(saved.id),
      onError: (err) => errors.push(String(err)),
    });

    const multiOutcome = await coord.saveBatchFormRules({
      rules: [
        makeRule({ id: "s1", match_mode: "process_name", pattern: "a.exe" }),
        makeRule({ id: "s2", match_mode: "process_name", pattern: "b.exe" }),
      ],
    });
    assert.equal(multiOutcome.status, "error");
    assert.deepEqual(singleCalls, []);
    assert.deepEqual(savedLocalIds, []);
    assert.equal(errors.length, 1);
    assert.equal(coord.isPending("s1"), false);
    assert.equal(coord.isPending("s2"), false);

    // Single-rule invocation still works via saveRule when saveRulesBatch is omitted.
    const singleOutcome = await coord.saveBatchFormRules({
      rules: [makeRule({ id: "s3", match_mode: "process_name", pattern: "c.exe" })],
    });
    assert.equal(singleOutcome.status, "ok");
    assert.deepEqual(singleCalls, ["s3"]);
    assert.deepEqual(savedLocalIds, ["s3"]);
  });
});
