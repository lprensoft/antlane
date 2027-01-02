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
let MAX_CONSECUTIVE_POLL_ERRORS;
let isValidSha256Hex;
let getActiveCheckResult;
let buildCoreUpdateTarget;
let canSubmitCoreUpdate;
let advancePollFailureCount;
let computeCoreMissingStates;
let resolveModalCurrentCoreState;
let formatDownloadProxyError;
let translate;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-mihomo-core-modal-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          MAX_CONSECUTIVE_POLL_ERRORS,
          isValidSha256Hex,
          getActiveCheckResult,
          buildCoreUpdateTarget,
          canSubmitCoreUpdate,
          advancePollFailureCount,
          computeCoreMissingStates,
          resolveModalCurrentCoreState,
          formatDownloadProxyError,
        } from "./src/mihomoCoreUpdateHelpers.ts";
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
  MAX_CONSECUTIVE_POLL_ERRORS = mod.MAX_CONSECUTIVE_POLL_ERRORS;
  isValidSha256Hex = mod.isValidSha256Hex;
  getActiveCheckResult = mod.getActiveCheckResult;
  buildCoreUpdateTarget = mod.buildCoreUpdateTarget;
  canSubmitCoreUpdate = mod.canSubmitCoreUpdate;
  advancePollFailureCount = mod.advancePollFailureCount;
  computeCoreMissingStates = mod.computeCoreMissingStates;
  resolveModalCurrentCoreState = mod.resolveModalCurrentCoreState;
  formatDownloadProxyError = mod.formatDownloadProxyError;
  translate = mod.translate;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

const VALID_SHA = "A".repeat(64);

function makeCheckResult(overrides = {}) {
  return {
    channel: "stable",
    current_version: "v1.19.34",
    current_source: "bundled",
    bundled_version: "v1.19.34",
    managed_core: null,
    latest_version: "v1.19.35",
    latest_tag: "v1.19.35",
    published_at: "2026-03-01T00:00:00Z",
    release_notes: "notes",
    html_url: "https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35",
    asset_name: "mihomo-windows-amd64-compatible-v1.19.35.zip",
    asset_size: 10240000,
    asset_sha256: VALID_SHA,
    has_update: true,
    ...overrides,
  };
}

function makeEngineStatus(mihomoOverrides = {}) {
  return {
    mihomo: {
      installed: true,
      running: true,
      pid: 1234,
      binary_path: "C:\\ProgramData\\Antlane\\mihomo\\core\\mihomo-managed.exe",
      binary_exists: true,
      bundled_binary_exists: true,
      has_custom_binary: false,
      core_source: "managed",
      bundled_version: "v1.19.34",
      managed_core: {
        version: "v1.19.35",
        channel: "stable",
        asset_name: "mihomo-windows-amd64-compatible-v1.19.35.zip",
        sha256: VALID_SHA.toLowerCase(),
        updated_at_ms: 1700000000000,
      },
      version: "v1.19.35",
      config: {
        enabled: true,
        custom_binary_path: null,
        bundled_binary_name: null,
      },
      ...mihomoOverrides,
    },
  };
}

describe("mihomoCoreUpdateHelpers", () => {
  it("pins target payload and fails closed when SHA-256 digest is missing or malformed", () => {
    const valid = makeCheckResult({
      channel: "alpha",
      latest_tag: "Prerelease-Alpha",
      latest_version: "alpha-1234abcd",
      asset_name: "mihomo-windows-amd64-compatible-alpha-1234abcd.zip",
      asset_sha256: VALID_SHA,
    });
    assert.deepEqual(buildCoreUpdateTarget(valid), {
      tag: "Prerelease-Alpha",
      version: "alpha-1234abcd",
      asset_name: "mihomo-windows-amd64-compatible-alpha-1234abcd.zip",
      sha256: VALID_SHA.toLowerCase(),
    });
    assert.equal(
      canSubmitCoreUpdate({
        activeResult: valid,
        busy: false,
        controlUnavailable: false,
        checking: false,
      }),
      true,
    );

    for (const badSha of [null, undefined, "", "abc", "g".repeat(64)]) {
      const noSha = makeCheckResult({ asset_sha256: badSha });
      assert.equal(isValidSha256Hex(badSha), false);
      assert.equal(buildCoreUpdateTarget(noSha), null);
      assert.equal(
        canSubmitCoreUpdate({
          activeResult: noSha,
          busy: false,
          controlUnavailable: false,
          checking: false,
        }),
        false,
      );
    }
  });

  it("isolates check results strictly by active channel to prevent cross-channel submission", () => {
    const stableResult = makeCheckResult({ channel: "stable", latest_tag: "v1.19.35" });
    assert.equal(getActiveCheckResult(stableResult, "stable"), stableResult);
    assert.equal(getActiveCheckResult(stableResult, "alpha"), null);
    assert.equal(
      canSubmitCoreUpdate({
        activeResult: getActiveCheckResult(stableResult, "alpha"),
        busy: false,
        controlUnavailable: false,
        checking: false,
      }),
      false,
    );
  });

  it("exposes bundled repair independently of managed core source", () => {
    const managedMissingBundled = makeEngineStatus({
      core_source: "managed",
      binary_exists: true,
      bundled_binary_exists: false,
    });
    const states = computeCoreMissingStates(managedMissingBundled);
    assert.equal(states.coreSource, "managed");
    assert.equal(states.activeCoreMissing, false);
    assert.equal(states.bundledSourceMissing, true);
    assert.equal(states.managedWorkingWithoutBundledSource, true);
    assert.equal(states.showRepairButton, true);

    // Custom binary mode must NOT show bundled repair button
    const customStatus = makeEngineStatus({
      core_source: "custom",
      has_custom_binary: true,
      bundled_binary_exists: false,
      config: { enabled: true, custom_binary_path: "C:\\custom\\mihomo.exe" },
    });
    const customStates = computeCoreMissingStates(customStatus);
    assert.equal(customStates.isUsingCustomBinary, true);
    assert.equal(customStates.showRepairButton, false);
  });

  it("prefers live status over stale check result after resetting to bundled", () => {
    const liveBundledStatus = makeEngineStatus({
      core_source: "bundled",
      managed_core: null,
      version: "v1.19.34",
      bundled_version: "v1.19.34",
    });
    const staleManagedCheckResult = makeCheckResult({
      current_source: "managed",
      current_version: "v1.19.35",
      managed_core: {
        version: "v1.19.35",
        channel: "stable",
        asset_name: "mihomo-windows-amd64-compatible-v1.19.35.zip",
        sha256: VALID_SHA.toLowerCase(),
        updated_at_ms: 1700000000000,
      },
    });
    const state = resolveModalCurrentCoreState(
      liveBundledStatus,
      staleManagedCheckResult,
    );
    assert.equal(state.currentSource, "bundled");
    assert.equal(state.currentVersion, "v1.19.34");
    assert.equal(state.managedCore, null);
    assert.equal(state.canResetManaged, false);

    // Without live daemon status, fall back to check result metadata
    const fallbackState = resolveModalCurrentCoreState(
      null,
      staleManagedCheckResult,
    );
    assert.equal(fallbackState.currentSource, "managed");
    assert.equal(fallbackState.currentVersion, "v1.19.35");
    assert.equal(fallbackState.canResetManaged, true);
  });

  it("exposes reset action when core_recovery_pending is true even if managed_core is null", () => {
    const recoveryPendingStatus = makeEngineStatus({
      core_source: "bundled",
      managed_core: null,
      core_recovery_pending: true,
      version: null,
      running: false,
    });
    const state = resolveModalCurrentCoreState(recoveryPendingStatus, null);
    assert.equal(state.coreRecoveryPending, true);
    assert.equal(state.managedCore, null);
    assert.equal(state.canResetManaged, true);

    // Custom binary mode still exposes recovery banner + reset AND repair when bundled source is unavailable
    const customPendingStatus = makeEngineStatus({
      core_source: "custom",
      has_custom_binary: true,
      managed_core: null,
      core_recovery_pending: true,
      bundled_binary_exists: false,
      config: { enabled: true, custom_binary_path: "C:\\custom\\mihomo.exe" },
    });
    const customPendingState = resolveModalCurrentCoreState(
      customPendingStatus,
      null,
    );
    assert.equal(customPendingState.coreRecoveryPending, true);
    assert.equal(customPendingState.canResetManaged, true);
    assert.equal(customPendingState.bundledBinaryMissing, true);
    const customPendingMissingStates = computeCoreMissingStates(customPendingStatus);
    assert.equal(customPendingMissingStates.bundledSourceMissing, true);
    assert.equal(customPendingMissingStates.showRepairButton, true);

    // Non-custom recovery pending + corrupt/unavailable bundled binary exposes repair in both helpers
    const corruptBundledPendingStatus = makeEngineStatus({
      core_source: "bundled",
      managed_core: null,
      core_recovery_pending: true,
      bundled_binary_exists: false,
      binary_exists: false,
      version: null,
      running: false,
      config: { enabled: true, custom_binary_path: null, bundled_binary_name: "alias.exe" },
    });
    const corruptModalState = resolveModalCurrentCoreState(corruptBundledPendingStatus, null);
    assert.equal(corruptModalState.canResetManaged, true);
    assert.equal(corruptModalState.bundledBinaryMissing, true);
    const corruptMissingStates = computeCoreMissingStates(corruptBundledPendingStatus);
    assert.equal(corruptMissingStates.bundledSourceMissing, true);
    assert.equal(corruptMissingStates.showRepairButton, true);

    // Custom binary mode keeps reset & repair disabled when no recovery is pending
    const customCleanStatus = makeEngineStatus({
      core_source: "custom",
      has_custom_binary: true,
      managed_core: null,
      core_recovery_pending: false,
      bundled_binary_exists: false,
      config: { enabled: true, custom_binary_path: "C:\\custom\\mihomo.exe" },
    });
    const customCleanState = resolveModalCurrentCoreState(
      customCleanStatus,
      null,
    );
    assert.equal(customCleanState.coreRecoveryPending, false);
    assert.equal(customCleanState.canResetManaged, false);
    assert.equal(computeCoreMissingStates(customCleanStatus).showRepairButton, false);
  });

  it("caps consecutive poll failures and triggers disconnect at threshold", () => {
    assert.equal(MAX_CONSECUTIVE_POLL_ERRORS, 10);
    let count = 0;
    for (let i = 1; i < MAX_CONSECUTIVE_POLL_ERRORS; i += 1) {
      const step = advancePollFailureCount(count);
      count = step.nextCount;
      assert.equal(step.nextCount, i);
      assert.equal(step.disconnected, false);
    }
    const finalStep = advancePollFailureCount(count);
    assert.equal(finalStep.nextCount, MAX_CONSECUTIVE_POLL_ERRORS);
    assert.equal(finalStep.disconnected, true);
  });

  it("provides all mihomoCore i18n keys across all 4 locales", () => {
    const keys = [
      "mihomoCore.missingDigestError",
      "mihomoCore.pollDisconnectedError",
      "mihomoCore.reconnectPollBtn",
      "mihomoCore.resetNeedsBundledRepairHint",
      "mihomoCore.managedWorkingWithoutBundledHint",
      "mihomoCore.recoveryPendingTitle",
      "mihomoCore.recoveryPendingDesc",
      "mihomoCore.recoveryPendingSettingsHint",
      "mihomoCore.phaseVerifying",
      "mihomoCore.sourceManagedStable",
      "mihomoCore.sourceManagedAlpha",
      "mihomoCore.updateNowBtn",
      "mihomoCore.resetBundledBtn",
      "settings.updateUseProxyTitle",
      "settings.updateUseProxyDesc",
      "settings.downloadProxyUnavailableError",
      "settings.mihomoInboundsSummaryTitle",
      "settings.mihomoInboundsSummaryDesc",
      "settings.mihomoInboundsCustomBadge",
    ];
    for (const locale of ["zh-CN", "zh-TW", "en", "ru"]) {
      for (const key of keys) {
        const text = translate(locale, key);
        assert.equal(typeof text, "string");
        assert.notEqual(text.trim(), "", `${locale}:${key} should not be empty`);
        assert.notEqual(text, key, `${locale}:${key} should not fall back to raw key`);
      }
    }
  });

  it("removes duplicate settings controls and shares updateUseProxy across Geo and core updates", () => {
    const settingsSrc = fs.readFileSync(
      path.join(uiRoot, "src/pages/SettingsPage.tsx"),
      "utf8",
    );
    const modalSrc = fs.readFileSync(
      path.join(uiRoot, "src/components/MihomoCoreUpdateModal.tsx"),
      "utf8",
    );

    // Duplicate rows removed from SettingsPage
    for (const removedKey of [
      "settings.privilegeTitle",
      "settings.mihomoModeTitle",
      "settings.mihomoProfileTitle",
      "settings.geoUseProxyTitle",
      "settings.mihomoMixedAllowLanTitle",
    ]) {
      assert.equal(
        settingsSrc.includes(removedKey),
        false,
        `SettingsPage should no longer render ${removedKey}`,
      );
    }

    // Consolidated inbounds summary row present
    assert.equal(settingsSrc.includes("settings.mihomoInboundsSummaryTitle"), true);
    assert.equal(settingsSrc.includes("settings.mihomoManageInboundsBtn"), true);

    // Unified updateUseProxy wired into Geo and MihomoCoreUpdateModal
    assert.match(settingsSrc, /api\.updateGeoAsset\(name,\s*updateUseProxy\)/);
    assert.match(settingsSrc, /updateUseProxy=\{updateUseProxy\}/);
    assert.equal(modalSrc.includes("useState(true)"), false);
    assert.equal(modalSrc.includes("mihomoCore.useProxyLabel"), false);
    assert.match(modalSrc, /updateUseProxy\?:\s*boolean/);
    assert.match(
      modalSrc,
      /api\.startMihomoCoreUpdate\(\s*channel,\s*updateUseProxy,\s*pinnedTarget,?\s*\)/,
    );
  });

  it("localizes DOWNLOAD_PROXY_UNAVAILABLE across all 4 locales and passes through other errors", () => {
    for (const locale of ["zh-CN", "zh-TW", "en", "ru"]) {
      const t = (key) => translate(locale, key);
      assert.equal(
        formatDownloadProxyError(
          "DOWNLOAD_PROXY_UNAVAILABLE: no proxy available",
          t,
        ),
        translate(locale, "settings.downloadProxyUnavailableError"),
      );
      assert.equal(
        formatDownloadProxyError(new Error("timeout"), t),
        "timeout",
      );
    }
  });
});
