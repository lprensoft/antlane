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
let computeMainMixedInboundState;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-mixed-inbound-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export { computeMainMixedInboundState } from "./src/mixedInboundStatus.ts";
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
  computeMainMixedInboundState = mod.computeMainMixedInboundState;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function makeMihomo(overrides = {}, configOverrides = {}) {
  return {
    running: true,
    mixed_port: 7897,
    mixed_listen_addr: "127.0.0.1:7897",
    mixed_firewall_rule_synced: true,
    lan_guard_active: false,
    lan_guard_reason: null,
    config: {
      mixed_port_enabled: false,
      mixed_port: 7897,
      mixed_allow_lan: false,
      ...configOverrides,
    },
    ...overrides,
  };
}

describe("computeMainMixedInboundState", () => {
  it("reports disabled when off and not listening", () => {
    const state = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo({ mixed_port: null, mixed_listen_addr: null }),
    });
    assert.equal(state.stateKind, "disabled");
    assert.equal(state.stateLabelKey, "rules.mixedStateDisabled");
    assert.equal(state.stateTone, "neutral");
    assert.equal(state.iconTone, "neutral");
    assert.equal(state.runtimeListening, false);
    assert.equal(state.staleLanExposure, false);
  });

  it("reports listening loopback when enabled and core running", () => {
    const state = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo({}, { mixed_port_enabled: true }),
    });
    assert.equal(state.stateKind, "listening");
    assert.equal(state.stateLabelKey, "rules.mixedStateEnabled");
    assert.equal(state.stateTone, "accent");
    assert.equal(state.iconTone, "accent");
    assert.equal(state.addrLabel, "127.0.0.1:7897");
    assert.equal(state.runtimeListening, true);
    assert.equal(state.firewallWarn, false);
  });

  it("flags firewallWarn and warn iconTone when LAN listener rule is unsynced", () => {
    const state = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo(
        { mixed_listen_addr: "0.0.0.0:7897", mixed_firewall_rule_synced: false },
        { mixed_port_enabled: true, mixed_allow_lan: true },
      ),
    });
    assert.equal(state.stateKind, "listening");
    assert.equal(state.stateTone, "accent");
    assert.equal(state.firewallWarn, true);
    assert.equal(state.iconTone, "warn");
    assert.equal(state.runtimeIsLan, true);
  });

  it("distinguishes core_stopped when enabled but core is stopped", () => {
    const state = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo(
        { running: false, mixed_port: null, mixed_listen_addr: null },
        { mixed_port_enabled: true },
      ),
    });
    assert.equal(state.stateKind, "core_stopped");
    assert.equal(state.stateLabelKey, "rules.mixedStateCoreStopped");
    assert.equal(state.stateTone, "warn");
    assert.equal(state.iconTone, "warn");
    assert.equal(state.runtimeListening, false);
  });

  it("distinguishes core_stopped when serviceOffline is true", () => {
    const state = computeMainMixedInboundState({
      serviceOffline: true,
      mihomo: makeMihomo({}, { mixed_port_enabled: true }),
    });
    assert.equal(state.stateKind, "core_stopped");
    assert.equal(state.coreRunning, false);
    assert.equal(state.runtimeListening, false);
    assert.equal(state.stateTone, "warn");
  });

  it("distinguishes not_listening when core is running but port is absent", () => {
    const state = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo(
        { running: true, mixed_port: null, mixed_listen_addr: null },
        { mixed_port_enabled: true },
      ),
    });
    assert.equal(state.stateKind, "not_listening");
    assert.equal(state.stateLabelKey, "rules.mixedStateNotListening");
    assert.equal(state.stateTone, "warn");
    assert.equal(state.iconTone, "warn");
    assert.equal(state.notListening, true);
  });

  it("flags staleLanExposure as danger when config disabled but 0.0.0.0 still listening", () => {
    const state = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo(
        { running: true, mixed_port: 7897, mixed_listen_addr: "0.0.0.0:7897" },
        { mixed_port_enabled: false, mixed_allow_lan: false },
      ),
    });
    assert.equal(state.stateKind, "drift");
    assert.equal(state.stateLabelKey, "rules.mixedStateDriftListening");
    assert.equal(state.configSyncing, true);
    assert.equal(state.staleLanExposure, true);
    assert.equal(state.stateTone, "danger");
    assert.equal(state.iconTone, "danger");
  });

  it("flags loopback port drift as warn without staleLanExposure", () => {
    const state = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo(
        { running: true, mixed_port: 7897, mixed_listen_addr: "127.0.0.1:7897" },
        { mixed_port_enabled: true, mixed_port: 7898 },
      ),
    });
    assert.equal(state.stateKind, "drift");
    assert.equal(state.configSyncing, true);
    assert.equal(state.staleLanExposure, false);
    assert.equal(state.stateTone, "warn");
    assert.equal(state.iconTone, "warn");
  });

  it("reports clampedByGuard and maps lanGuardReasonKey when LAN guard narrows listener", () => {
    const state = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo(
        {
          running: true,
          mixed_port: 7897,
          mixed_listen_addr: "127.0.0.1:7897",
          lan_guard_active: true,
          lan_guard_reason: "public_network",
        },
        { mixed_port_enabled: true, mixed_allow_lan: true },
      ),
    });
    assert.equal(state.clampedByGuard, true);
    assert.equal(state.lanGuardReasonKey, "automation.lanGuardReasonShortPublic");
    assert.equal(state.stateKind, "listening");
    assert.equal(state.iconTone, "warn");
    assert.equal(state.staleLanExposure, false);
  });

  it("does not report clampedByGuard when listener is disabled or not listening", () => {
    const disabledState = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo(
        {
          running: true,
          mixed_port: null,
          mixed_listen_addr: null,
          lan_guard_active: true,
          lan_guard_reason: "public_network",
        },
        { mixed_port_enabled: false, mixed_allow_lan: true },
      ),
    });
    assert.equal(disabledState.stateKind, "disabled");
    assert.equal(disabledState.clampedByGuard, false);
    assert.equal(disabledState.iconTone, "neutral");

    const notListeningState = computeMainMixedInboundState({
      serviceOffline: false,
      mihomo: makeMihomo(
        {
          running: true,
          mixed_port: null,
          mixed_listen_addr: null,
          lan_guard_active: true,
          lan_guard_reason: "public_network",
        },
        { mixed_port_enabled: true, mixed_allow_lan: true },
      ),
    });
    assert.equal(notListeningState.stateKind, "not_listening");
    assert.equal(notListeningState.clampedByGuard, false);
    assert.equal(notListeningState.iconTone, "warn");
  });

  it("is shared by both RulesPage and SettingsPage", () => {
    const rulesSrc = fs.readFileSync(
      path.join(uiRoot, "src/pages/RulesPage.tsx"),
      "utf8",
    );
    const settingsSrc = fs.readFileSync(
      path.join(uiRoot, "src/pages/SettingsPage.tsx"),
      "utf8",
    );
    assert.match(rulesSrc, /computeMainMixedInboundState/);
    assert.match(settingsSrc, /computeMainMixedInboundState/);
    assert.match(settingsSrc, /mainMixed\.stateLabelKey/);
  });
});
