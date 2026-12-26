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
let diag;
let lineage;
let connLog;
let relaunch;
let processFilter;
let splitLaneMod;
let pollSchedulerMod;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-lineage-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as diag from "./src/connectionDiagnostics.ts";
        export * as lineage from "./src/lineageHelpers.ts";
        export * as connLog from "./src/connectionLogHelpers.ts";
        export * as relaunch from "./src/relaunchViewState.ts";
        export * as processFilter from "./src/processFilterHelpers.ts";
        export * as splitLaneMod from "./src/splitLaneHelpers.ts";
        export { createLineagePollScheduler } from "./src/components/ProcessLineagePanel.tsx";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    jsx: "automatic",
    outfile: outFile,
  });

  const mod = require(outFile);
  diag = mod.diag;
  lineage = mod.lineage;
  connLog = mod.connLog;
  relaunch = mod.relaunch;
  processFilter = mod.processFilter;
  splitLaneMod = mod.splitLaneMod;
  pollSchedulerMod = mod;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("connectionDiagnostics", () => {
  const activePresetId = "preset-active";
  const otherPresetId = "preset-other";
  const baseEv = {
    id: 1,
    timestamp_ms: 1700000000000,
    pid: 4242,
    process_name: "chrome.exe",
    process_path: "C:\\Program Files\\Google\\Chrome\\chrome.exe",
    protocol: "UDP",
    dst_ip: "1.1.1.1",
    dst_port: 443,
    decision: "QUIC_FALLBACK_DROP",
    rule_id: "rule-1",
    rule_name: "Chrome",
    preset_id: activePresetId,
  };

  const httpProxyId = "11111111-1111-1111-1111-111111111111";
  const noUdpProxyId = "22222222-2222-2222-2222-222222222222";
  const udpProxyId = "33333333-3333-3333-3333-333333333333";
  const baseStatus = {
    active_preset_id: activePresetId,
    config: {
      block_ipv6_on_proxy: true,
      proxies: [
        { id: httpProxyId, protocol: "http", udp_enabled: false },
        { id: noUdpProxyId, protocol: "socks5", udp_enabled: false },
        { id: udpProxyId, protocol: "socks5", udp_enabled: true },
      ],
      rules: [
        {
          id: "rule-1",
          name: "Chrome",
          enabled: true,
          allow_quic: false,
          action: { type: "proxy", proxy_id: "builtin" },
        },
        {
          id: "rule-http",
          name: "HttpApp",
          enabled: true,
          allow_quic: false,
          mihomo_target: `antlane-custom-${httpProxyId.replace(/-/g, "")}`,
          action: { type: "proxy", proxy_id: "builtin" },
        },
        {
          id: "rule-no-udp",
          name: "NoUdpApp",
          enabled: true,
          allow_quic: false,
          mihomo_target: `antlane-custom-${noUdpProxyId.replace(/-/g, "")}`,
          action: { type: "proxy", proxy_id: "builtin" },
        },
        {
          id: "rule-udp",
          name: "UdpApp",
          enabled: true,
          allow_quic: false,
          mihomo_target: `antlane-custom-${udpProxyId.replace(/-/g, "")}`,
          action: { type: "proxy", proxy_id: "builtin" },
        },
        {
          id: "rule-split-http",
          name: "SplitHttpApp",
          enabled: true,
          allow_quic: false,
          mihomo_target: null,
          action: { type: "proxy", proxy_id: "builtin" },
          split_lanes: [
            {
              id: "lane-1",
              name: "HttpLane",
              enabled: true,
              target: {
                type: "proxy",
                mihomo_target: `antlane-custom-${httpProxyId.replace(/-/g, "")}`,
              },
            },
          ],
        },
        {
          id: "rule-http-split-auto",
          name: "HttpWithAutoLane",
          enabled: true,
          allow_quic: false,
          mihomo_target: `antlane-custom-${httpProxyId.replace(/-/g, "")}`,
          action: { type: "proxy", proxy_id: "builtin" },
          split_lanes: [
            {
              id: "lane-auto",
              name: "AutoLane",
              enabled: true,
              target: { type: "builtin_auto" },
            },
          ],
        },
        {
          id: "rule-split-direct",
          name: "SplitDirectApp",
          enabled: true,
          allow_quic: false,
          mihomo_target: null,
          action: { type: "proxy", proxy_id: "builtin" },
          split_lanes: [
            {
              id: "lane-direct",
              name: "DirectLane",
              enabled: true,
              target: { type: "direct" },
            },
          ],
        },
        {
          id: "rule-dup-lane-name",
          name: "DupLaneApp",
          enabled: true,
          allow_quic: false,
          mihomo_target: `antlane-custom-${httpProxyId.replace(/-/g, "")}`,
          action: { type: "proxy", proxy_id: "builtin" },
          split_lanes: [
            {
              id: "lane-disabled-http",
              name: "Shared",
              enabled: false,
              target: {
                type: "proxy",
                mihomo_target: `antlane-custom-${httpProxyId.replace(/-/g, "")}`,
              },
            },
            {
              id: "lane-enabled-auto",
              name: "Shared",
              enabled: true,
              target: { type: "builtin_auto" },
            },
          ],
        },
      ],
    },
    mihomo: { running: false },
  };

  it("diagnoses all 12 ConnectionDiagnosticCode values with appropriate actions", () => {
    const cases = [
      { code: "quic_fallback_drop", tone: "info", expectAction: "allow_quic" },
      { code: "upstream_udp_unsupported", tone: "warn", expectAction: "edit_rule" },
      { code: "ipv6_anti_leak_drop", tone: "warn", expectAction: "disable_block_ipv6" },
      { code: "ipv6_dns_redirect_drop", tone: "info", forbidAction: "disable_block_ipv6" },
      { code: "ipv6_strict_session_drop", tone: "warn", forbidAction: "disable_block_ipv6" },
      { code: "kill_switch_core_offline", tone: "danger", expectAction: "start_mihomo" },
      { code: "kill_switch_direct_blocked", tone: "danger", expectAction: "edit_rule" },
      { code: "stale_cross_profile_target", tone: "warn", expectAction: "edit_rule" },
      { code: "exit_guard_tripped", tone: "danger", expectAction: "accept_exit_baseline" },
      { code: "upstream_proxy_error", tone: "danger", expectAction: "edit_rule" },
      { code: "dns_fail_closed_drop", tone: "danger", expectAction: "start_mihomo" },
      { code: "unmatched_direct", tone: "info", expectAction: "create_rule" },
    ];

    for (const c of cases) {
      const res = diag.diagnoseConnectionEvent(
        { ...baseEv, diagnostic_code: c.code },
        baseStatus,
        activePresetId,
      );
      assert.ok(res, `expected diagnosis for ${c.code}`);
      assert.equal(res.code, c.code);
      assert.equal(res.tone, c.tone);
      if (c.expectAction) {
        assert.ok(
          res.actions.some((a) => a.kind === c.expectAction),
          `expected action ${c.expectAction} for ${c.code}, got ${JSON.stringify(res.actions)}`,
        );
      }
      if (c.forbidAction) {
        assert.ok(
          !res.actions.some((a) => a.kind === c.forbidAction),
          `must NOT offer ${c.forbidAction} for ${c.code}`,
        );
      }
    }
  });

  it("P1-1: suppresses ALL rule-mutating actions on cross-preset and legacy events", () => {
    const mutatingKinds = new Set([
      "allow_quic",
      "accept_exit_baseline",
      "pause_exit_guard",
      "edit_rule",
    ]);
    const codes = [
      "quic_fallback_drop",
      "upstream_udp_unsupported",
      "exit_guard_tripped",
      "stale_cross_profile_target",
      "kill_switch_core_offline",
      "kill_switch_direct_blocked",
      "upstream_proxy_error",
    ];
    for (const code of codes) {
      const cross = diag.diagnoseConnectionEvent(
        { ...baseEv, preset_id: otherPresetId, rule_id: "rule-1", diagnostic_code: code },
        baseStatus,
        activePresetId,
      );
      assert.ok(cross);
      assert.equal(cross.readOnlyHintKey, "conn.diag.crossPresetReadOnly");
      assert.ok(
        !cross.actions.some((a) => mutatingKinds.has(a.kind)),
        `cross-preset event for ${code} must not expose mutating actions: ${JSON.stringify(cross.actions)}`,
      );

      const legacyNoPreset = diag.diagnoseConnectionEvent(
        { ...baseEv, preset_id: null, rule_id: "rule-1", diagnostic_code: code },
        baseStatus,
        activePresetId,
      );
      assert.ok(legacyNoPreset);
      assert.equal(legacyNoPreset.readOnlyHintKey, "conn.diag.legacyReadOnly");
      assert.ok(!legacyNoPreset.actions.some((a) => mutatingKinds.has(a.kind)));

      const legacyNameOnly = diag.diagnoseConnectionEvent(
        { ...baseEv, preset_id: activePresetId, rule_id: null, rule_name: "Chrome", diagnostic_code: code },
        baseStatus,
        activePresetId,
      );
      assert.ok(legacyNameOnly);
      assert.ok(!legacyNameOnly.actions.some((a) => mutatingKinds.has(a.kind)));
    }
  });

  it("P1-3 & P2-6 & P2-7: classifies IPv6 DNS/strict, TCP/53 DNS Fail-Closed, and QUIC vs UDP-unsupported", () => {
    // IPv6 DNS port 53 never offers disable_block_ipv6
    const ipv6Dns = diag.diagnoseConnectionEvent(
      { ...baseEv, decision: "IPV6_BLOCK", dst_port: 53, error: "IPv6 DNS (53) blocked to force IPv4 transparent DNS proxy" },
      baseStatus,
      activePresetId,
    );
    assert.equal(ipv6Dns.code, "ipv6_dns_redirect_drop");
    assert.ok(!ipv6Dns.actions.some((a) => a.kind === "disable_block_ipv6"));

    // Strict session IPv6 block never offers disable_block_ipv6
    const ipv6Strict = diag.diagnoseConnectionEvent(
      { ...baseEv, decision: "IPV6_BLOCK", dst_port: 443, error: "IPv6 blocked to enforce strict CLI session IPv4 proxy fallback" },
      baseStatus,
      activePresetId,
    );
    assert.equal(ipv6Strict.code, "ipv6_strict_session_drop");
    assert.ok(!ipv6Strict.actions.some((a) => a.kind === "disable_block_ipv6"));

    // Global anti-leak offers disable_block_ipv6 only when block_ipv6_on_proxy === true
    const ipv6Off = diag.diagnoseConnectionEvent(
      { ...baseEv, decision: "IPV6_BLOCK", dst_port: 443, diagnostic_code: "ipv6_anti_leak_drop" },
      { ...baseStatus, config: { ...baseStatus.config, block_ipv6_on_proxy: false } },
      activePresetId,
    );
    assert.ok(!ipv6Off.actions.some((a) => a.kind === "disable_block_ipv6"));

    // Legacy TCP/53 DNS Fail-Closed KILL_SWITCH_DROP -> dns_fail_closed_drop
    assert.equal(
      diag.inferDiagnosticCodeFromLegacyEvent({
        decision: "KILL_SWITCH_DROP",
        dst_port: 53,
        rule_name: "System DNS",
        error: "TCP/53 DNS blocked by Fail-Closed DNS Kill Switch",
      }),
      "dns_fail_closed_drop",
    );

    // UDP/123 QUIC_FALLBACK_DROP never offers allow_quic
    const udp123 = diag.diagnoseConnectionEvent(
      { ...baseEv, dst_port: 123, decision: "QUIC_FALLBACK_DROP", diagnostic_code: null },
      baseStatus,
      activePresetId,
    );
    assert.equal(udp123.code, "upstream_udp_unsupported");
    assert.ok(!udp123.actions.some((a) => a.kind === "allow_quic"));

    // HTTP proxy and UDP-disabled proxy never offer allow_quic
    for (const rid of ["rule-http", "rule-no-udp"]) {
      const res = diag.diagnoseConnectionEvent(
        { ...baseEv, rule_id: rid, dst_port: 443, diagnostic_code: "quic_fallback_drop" },
        baseStatus,
        activePresetId,
      );
      assert.ok(!res.actions.some((a) => a.kind === "allow_quic"), `must not offer allow_quic for ${rid}`);
    }

    // UDP-enabled custom proxy on UDP/443 with allow_quic=false DOES offer allow_quic
    const udpOk = diag.diagnoseConnectionEvent(
      { ...baseEv, rule_id: "rule-udp", dst_port: 443, diagnostic_code: "quic_fallback_drop" },
      baseStatus,
      activePresetId,
    );
    assert.ok(udpOk.actions.some((a) => a.kind === "allow_quic"));

    // Round 2 P2-3: DNS_PROXY returns null (never diagnosed as dns_fail_closed_drop)
    assert.equal(
      diag.diagnoseConnectionEvent(
        { ...baseEv, decision: "DNS_PROXY", rule_name: "System DNS", dst_port: 53, error: null, diagnostic_code: null },
        baseStatus,
        activePresetId,
      ),
      null,
    );

    // Round 3 P2-4: non-strict CLI/shim session with backend ipv6_anti_leak_drop stays anti-leak & offers disable_block_ipv6
    const nonStrictShimV6 = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        decision: "IPV6_BLOCK",
        dst_port: 443,
        diagnostic_code: "ipv6_anti_leak_drop",
        inheritance_source: "cli_run_session",
        shim_name: "codex",
      },
      baseStatus,
      activePresetId,
    );
    assert.equal(nonStrictShimV6.code, "ipv6_anti_leak_drop");
    assert.ok(nonStrictShimV6.actions.some((a) => a.kind === "disable_block_ipv6"));

    // Backend ipv6_strict_session_drop (and legacy error with "strict CLI session") stays strict without disable_block_ipv6
    const strictBackendV6 = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        decision: "IPV6_BLOCK",
        dst_port: 443,
        diagnostic_code: "ipv6_strict_session_drop",
        inheritance_source: "shim_session",
        shim_name: "codex",
      },
      baseStatus,
      activePresetId,
    );
    assert.equal(strictBackendV6.code, "ipv6_strict_session_drop");
    assert.ok(!strictBackendV6.actions.some((a) => a.kind === "disable_block_ipv6"));

    const strictLegacyV6 = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        decision: "IPV6_BLOCK",
        dst_port: 443,
        diagnostic_code: null,
        error: "IPv6 blocked to enforce strict CLI session IPv4 proxy fallback",
      },
      baseStatus,
      activePresetId,
    );
    assert.equal(strictLegacyV6.code, "ipv6_strict_session_drop");
    assert.ok(!strictLegacyV6.actions.some((a) => a.kind === "disable_block_ipv6"));

    // Round 2 P2-7: split-lane HTTP proxy on UDP/443 (main rule auto-route, allow_quic=false) does NOT offer allow_quic
    const splitHttp = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        rule_id: "rule-split-http",
        split_lane_name: "HttpLane",
        dst_port: 443,
        protocol: "UDP",
        diagnostic_code: "quic_fallback_drop",
      },
      baseStatus,
      activePresetId,
    );
    assert.ok(!splitHttp.actions.some((a) => a.kind === "allow_quic"));

    // Round 3 P2-5: reverse split-lane QUIC test (main rule HTTP, split lane builtin_auto) DOES offer allow_quic with quic desc
    const splitAuto = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        rule_id: "rule-http-split-auto",
        split_lane_name: "AutoLane",
        dst_port: 443,
        protocol: "UDP",
        diagnostic_code: "quic_fallback_drop",
      },
      baseStatus,
      activePresetId,
    );
    assert.ok(splitAuto.actions.some((a) => a.kind === "allow_quic"));
    assert.equal(splitAuto.descKey, "conn.diag.quic.desc");

    // Round 3 P2-5: direct split lane does not offer allow_quic and does not misreport upstream UDP unsupported
    const splitDirect = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        rule_id: "rule-split-direct",
        split_lane_name: "DirectLane",
        dst_port: 443,
        protocol: "UDP",
        diagnostic_code: "quic_fallback_drop",
      },
      baseStatus,
      activePresetId,
    );
    assert.ok(!splitDirect.actions.some((a) => a.kind === "allow_quic"));
    assert.equal(splitDirect.descKey, "conn.diag.quic.desc");

    // Round 4 P2-4 parity: HTTP main + enabled builtin_auto split lane -> getRuleQuicUnsupportedReason returns null;
    // disabling that lane or having only HTTP split lanes -> returns "http".
    const httpMainWithAutoLane = baseStatus.config.rules.find((r) => r.id === "rule-http-split-auto");
    assert.equal(diag.getRuleQuicUnsupportedReason(httpMainWithAutoLane, baseStatus.config.proxies), null);
    assert.equal(
      diag.getRuleQuicUnsupportedReason(
        {
          ...httpMainWithAutoLane,
          split_lanes: httpMainWithAutoLane.split_lanes.map((l) => ({ ...l, enabled: false })),
        },
        baseStatus.config.proxies,
      ),
      "http",
    );
    assert.equal(
      diag.getRuleQuicUnsupportedReason(
        {
          ...httpMainWithAutoLane,
          split_lanes: [
            {
              id: "lane-http-only",
              name: "HttpOnly",
              enabled: true,
              target: {
                type: "proxy",
                mihomo_target: `antlane-custom-${httpProxyId.replace(/-/g, "")}`,
              },
            },
          ],
        },
        baseStatus.config.proxies,
      ),
      "http",
    );

    // Round 4 P2-5 duplicate lane name: disabled HTTP "Shared" placed BEFORE enabled builtin_auto "Shared"
    const dupById = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        rule_id: "rule-dup-lane-name",
        split_lane_id: "lane-enabled-auto",
        split_lane_name: "Shared",
        dst_port: 443,
        protocol: "UDP",
        diagnostic_code: "quic_fallback_drop",
      },
      baseStatus,
      activePresetId,
    );
    assert.ok(dupById.actions.some((a) => a.kind === "allow_quic"));
    assert.equal(dupById.descKey, "conn.diag.quic.desc");

    // Legacy fallback without split_lane_id skips disabled HTTP "Shared" and matches enabled builtin_auto "Shared"
    const dupLegacy = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        rule_id: "rule-dup-lane-name",
        split_lane_name: "Shared",
        dst_port: 443,
        protocol: "UDP",
        diagnostic_code: "quic_fallback_drop",
      },
      baseStatus,
      activePresetId,
    );
    assert.ok(dupLegacy.actions.some((a) => a.kind === "allow_quic"));
    assert.equal(dupLegacy.descKey, "conn.diag.quic.desc");

    // Round 5 P2-2: stale/disabled split lane & disabled/non-proxy rules never offer allow_quic (keep edit_rule)
    const disabledAutoStatus = {
      ...baseStatus,
      config: {
        ...baseStatus.config,
        rules: [
          ...baseStatus.config.rules,
          {
            id: "rule-http-disabled-auto",
            name: "HttpDisabledAuto",
            enabled: true,
            allow_quic: false,
            mihomo_target: `antlane-custom-${httpProxyId.replace(/-/g, "")}`,
            action: { type: "proxy", proxy_id: "builtin" },
            split_lanes: [
              { id: "lane-auto-off", name: "AutoOff", enabled: false, target: { type: "builtin_auto" } },
            ],
          },
          {
            id: "rule-direct-now",
            name: "NowDirect",
            enabled: true,
            allow_quic: false,
            action: { type: "direct" },
          },
          {
            id: "rule-disabled-now",
            name: "NowDisabled",
            enabled: false,
            allow_quic: false,
            mihomo_target: null,
            action: { type: "proxy", proxy_id: "builtin" },
          },
        ],
      },
    };
    const disabledAutoRes = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        rule_id: "rule-http-disabled-auto",
        split_lane_id: "lane-auto-off",
        split_lane_name: "AutoOff",
        dst_port: 443,
        protocol: "UDP",
        diagnostic_code: "quic_fallback_drop",
      },
      disabledAutoStatus,
      activePresetId,
    );
    assert.ok(!disabledAutoRes.actions.some((a) => a.kind === "allow_quic"));
    assert.ok(disabledAutoRes.actions.some((a) => a.kind === "edit_rule"));

    const deletedLaneRes = diag.diagnoseConnectionEvent(
      {
        ...baseEv,
        rule_id: "rule-1",
        split_lane_id: "lane-deleted-uuid",
        split_lane_name: "Deleted",
        dst_port: 443,
        protocol: "UDP",
        diagnostic_code: "quic_fallback_drop",
      },
      disabledAutoStatus,
      activePresetId,
    );
    assert.ok(!deletedLaneRes.actions.some((a) => a.kind === "allow_quic"));
    assert.ok(deletedLaneRes.actions.some((a) => a.kind === "edit_rule"));

    for (const rid of ["rule-direct-now", "rule-disabled-now"]) {
      const res = diag.diagnoseConnectionEvent(
        {
          ...baseEv,
          rule_id: rid,
          dst_port: 443,
          protocol: "UDP",
          diagnostic_code: "quic_fallback_drop",
        },
        disabledAutoStatus,
        activePresetId,
      );
      assert.ok(!res.actions.some((a) => a.kind === "allow_quic"), `must not offer allow_quic for ${rid}`);
      assert.ok(res.actions.some((a) => a.kind === "edit_rule"), `should keep edit_rule for ${rid}`);
    }

    // Round 5 P2-3: draft-merge save chain (HTTP main + sole enabled builtin_auto lane + allowQuic=true)
    const httpTarget = `antlane-custom-${httpProxyId.replace(/-/g, "")}`;
    const existingLanes = [
      {
        id: "lane-sole-auto",
        name: "Auto",
        enabled: true,
        child_processes: ["node.exe"],
        domains: [],
        combine_mode: "any",
        target: { type: "builtin_auto" },
      },
    ];
    const draftToHttp = splitLaneMod.resolveSplitLanesForRuleSave(
      existingLanes,
      {
        id: "lane-sole-auto",
        name: "Auto",
        enabled: true,
        childProcessesText: "node.exe",
        domainsText: "",
        domainPresets: [],
        combineMode: "any",
        targetType: "proxy",
        proxyTarget: httpTarget,
      },
      { parentKillSwitch: false, preserveExistingEnabled: true },
    );
    assert.equal(draftToHttp.ok, true);
    assert.equal(
      diag.resolveFinalAllowQuicForRuleSave({
        actionType: "proxy",
        allowQuic: true,
        mihomoTarget: httpTarget,
        splitLanes: draftToHttp.lanes,
        proxies: baseStatus.config.proxies,
      }),
      false,
    );
    assert.equal(
      diag.resolveFinalAllowQuicForRuleSave({
        actionType: "proxy",
        allowQuic: true,
        mihomoTarget: httpTarget,
        splitLanes: existingLanes,
        proxies: baseStatus.config.proxies,
      }),
      true,
    );
  });

  it("falls back to inferring diagnostic code for legacy events without diagnostic_code", () => {
    assert.equal(
      diag.inferDiagnosticCodeFromLegacyEvent({ decision: "QUIC_FALLBACK_DROP", dst_port: 443 }),
      "quic_fallback_drop",
    );
    assert.equal(
      diag.inferDiagnosticCodeFromLegacyEvent({ decision: "IPV6_BLOCK", dst_port: 443 }),
      "ipv6_anti_leak_drop",
    );
    assert.equal(
      diag.inferDiagnosticCodeFromLegacyEvent({ decision: "EXIT_GUARD_BLOCK" }),
      "exit_guard_tripped",
    );
    assert.equal(
      diag.inferDiagnosticCodeFromLegacyEvent({
        decision: "KILL_SWITCH_DROP",
        error: "节点选择为直连，已阻断",
      }),
      "kill_switch_direct_blocked",
    );
    assert.equal(
      diag.inferDiagnosticCodeFromLegacyEvent({ decision: "PROXY" }),
      null,
    );
  });
});

describe("lineageHelpers & P1-2 cmdline sanitization", () => {
  const sampleSnapshot = {
    generated_at_ms: 1700000000000,
    truncated: false,
    trees: [
      {
        id: "rule:r1",
        kind: "app_rule",
        label: "Code",
        rule_id: "r1",
        effective_action: "proxy",
        effective_target: "HK",
        kill_switch: true,
        total_live_processes: 2,
        total_active_connections: 3,
        total_recent_blocked: 1,
        roots: [
          {
            pid: 100,
            ppid: 4,
            name: "Code.exe",
            exe_path: "C:\\Apps\\Code.exe",
            alive: false,
            inheritance_source: "direct_match",
            effective_rule_id: "r1",
            effective_rule_name: "Code",
            effective_action: "proxy",
            kill_switch: true,
            active_connections: 0,
            recent_blocked: 0,
            recent_domains: [],
            children: [
              {
                pid: 200,
                ppid: 100,
                name: "node.exe",
                exe_path: "C:\\Program Files\\nodejs\\node.exe",
                alive: true,
                cmdline_redacted: "node.exe --token *** worker.js",
                cwd: "C:\\repo\\api",
                inheritance_source: "tombstone_bridge",
                effective_rule_id: "r1",
                effective_rule_name: "Code",
                effective_action: "proxy",
                kill_switch: true,
                active_connections: 3,
                recent_blocked: 1,
                recent_domains: ["api.openai.com"],
                children: [],
              },
            ],
          },
        ],
      },
      {
        id: "shim:s1",
        kind: "shim_session",
        label: "git",
        rule_id: "s1",
        shim_name: "git",
        effective_action: "proxy",
        effective_target: "JP",
        kill_switch: false,
        total_live_processes: 1,
        total_active_connections: 0,
        total_recent_blocked: 0,
        roots: [
          {
            pid: 300,
            ppid: 4,
            name: "git.exe",
            exe_path: "C:\\Program Files\\Git\\cmd\\git.exe",
            alive: true,
            inheritance_source: "shim_session",
            effective_rule_id: "s1",
            effective_rule_name: "git",
            effective_action: "proxy",
            shim_name: "git",
            kill_switch: false,
            active_connections: 0,
            recent_blocked: 0,
            recent_domains: ["github.com"],
            children: [],
          },
        ],
      },
    ],
  };

  it("never suggests *** or pure wildcards as cmdline pattern", () => {
    assert.equal(lineage.extractSuggestedCmdPattern("node.exe --token *** worker.js"), "worker.js");
    assert.equal(lineage.extractSuggestedCmdPattern("node.exe --token ***"), undefined);
    assert.equal(lineage.extractSuggestedCmdPattern("node.exe *"), undefined);
    assert.equal(
      processFilter.suggestProcessFilterFromInstance({
        cmdline_preview: "node.exe --token *** worker.js",
        cwd: null,
      }).cmdlinePattern,
      "worker.js",
    );
    assert.equal(
      processFilter.suggestProcessFilterFromInstance({
        cmdline_preview: "node.exe --token ***",
        cwd: null,
      }).cmdlinePattern,
      null,
    );
    assert.equal(
      processFilter.suggestProcessFilterFromInstance({
        cmdline_preview: "node.exe *** [REDACTED] **",
        cwd: null,
      }).cmdlinePattern,
      null,
    );
  });

  it("filters by scope, activeOnly, and query while keeping tombstone ancestors", () => {
    const controlled = lineage.filterLineageSnapshot(sampleSnapshot, {
      scope: "controlled",
      activeOnly: true,
      query: "openai",
    });
    assert.equal(controlled.length, 1);
    assert.equal(controlled[0].roots[0].pid, 100);
    assert.equal(controlled[0].roots[0].alive, false);
    assert.equal(controlled[0].roots[0].children[0].pid, 200);

    const sessions = lineage.filterLineageSnapshot(sampleSnapshot, {
      scope: "sessions",
      activeOnly: false,
      query: "",
    });
    assert.equal(sessions.length, 1);
    assert.equal(sessions[0].shim_name, "git");
  });

  it("builds shared-runtime rule prefill and child split-lane drafts", () => {
    const node = sampleSnapshot.trees[0].roots[0].children[0];
    const prefill = lineage.buildRuleCreatePrefillFromNode(node);
    assert.equal(prefill.isSharedRuntime, true);
    assert.equal(prefill.suggestedPattern, "worker.js");
    assert.equal(prefill.suggestedCwd, "C:\\repo\\api");

    const draft = lineage.buildChildSplitLaneDraftFromNode(
      node,
      sampleSnapshot.trees[0],
    );
    assert.deepEqual(draft, { ruleId: "r1", childProcess: "node.exe" });

    assert.equal(
      lineage.buildChildSplitLaneDraftFromNode(
        sampleSnapshot.trees[0].roots[0],
        sampleSnapshot.trees[0],
      ),
      null,
    );
  });
});

describe("P2-8 createLineagePollScheduler", () => {
  it("does not wedge loading=true on slow (>2.5s) initial fetch and never overlaps polls", async () => {
    let resolveFirst;
    let fetchCount = 0;
    const loadingStates = [];
    const received = [];
    const timers = [];

    const scheduler = pollSchedulerMod.createLineagePollScheduler({
      intervalMs: 2500,
      fetchFn: () => {
        fetchCount += 1;
        if (fetchCount === 1) {
          return new Promise((res) => {
            resolveFirst = res;
          });
        }
        return Promise.resolve({ generated_at_ms: 2, trees: [], truncated: false });
      },
      onData: (d) => received.push(d),
      onError: () => assert.fail("unexpected error"),
      onLoadingChange: (l) => loadingStates.push(l),
      isLiveEnabled: () => true,
      setTimer: (cb, ms) => {
        const entry = { cb, ms, cleared: false };
        timers.push(entry);
        return entry;
      },
      clearTimer: (entry) => {
        entry.cleared = true;
      },
    });

    scheduler.start();
    // While slow initial request is still in-flight, NO overlapping timer is scheduled.
    assert.equal(fetchCount, 1);
    assert.equal(timers.length, 0);
    assert.deepEqual(loadingStates, [true]);

    // Triggering manual while in-flight is safely ignored (no overlap)
    await scheduler.triggerManual();
    assert.equal(fetchCount, 1);

    // Resolve slow initial request (>2.5s later)
    resolveFirst({ generated_at_ms: 1, trees: [], truncated: false });
    await new Promise((r) => setImmediate(r));

    assert.deepEqual(loadingStates, [true, false]);
    assert.equal(received.length, 1);
    assert.equal(received[0].generated_at_ms, 1);
    // Next poll is only scheduled AFTER the slow request settled
    assert.equal(timers.length, 1);
    assert.equal(timers[0].ms, 2500);

    scheduler.stop();
    assert.equal(timers[0].cleared, true);
  });
});

describe("connectionLogHelpers & relaunchViewState", () => {
  it("separates compacted events when split_lane_name, shim_name, or diagnostic_code differ", () => {
    const base = {
      id: 1,
      timestamp_ms: 1000,
      pid: 10,
      process_name: "node.exe",
      process_path: "C:\\node.exe",
      protocol: "TCP",
      dst_ip: "1.1.1.1",
      dst_port: 443,
      decision: "PROXY",
      rule_name: "Dev",
    };
    const rows = connLog.compactConnectionEvents([
      { ...base, id: 1, split_lane_id: "lane-1", split_lane_name: "OpenAI" },
      { ...base, id: 2, split_lane_id: "lane-2", split_lane_name: "OpenAI" },
      { ...base, id: 3, split_lane_id: "lane-2", split_lane_name: "GitHub" },
      { ...base, id: 4, split_lane_id: "lane-2", split_lane_name: "GitHub", shim_name: "git" },
      { ...base, id: 5, split_lane_id: "lane-2", split_lane_name: "GitHub", shim_name: "git", diagnostic_code: "upstream_proxy_error" },
      { ...base, id: 6, preset_id: "preset-a", rule_id: "r1", root_pid: 100, inheritance_source: "direct_match" },
      { ...base, id: 7, preset_id: "preset-b", rule_id: "r1", root_pid: 100, inheritance_source: "direct_match" },
      { ...base, id: 8, preset_id: "preset-b", rule_id: "r2", root_pid: 100, inheritance_source: "direct_match" },
      { ...base, id: 9, preset_id: "preset-b", rule_id: "r2", root_pid: 200, inheritance_source: "parent_chain" },
    ]);
    assert.equal(rows.length, 9);
  });

  it("preserves connections_sub_tab in relaunchViewState", () => {
    const state = relaunch.buildRelaunchViewState({
      page: "connections",
      connectionsSubTab: "lineage",
      scrollTop: 180,
    });
    assert.deepEqual(state, {
      page: "connections",
      connections_sub_tab: "lineage",
      scroll_top: 180,
    });
    assert.deepEqual(relaunch.sanitizeRelaunchViewState(state), state);
    assert.equal(
      relaunch.buildRelaunchViewState({
        page: "rules",
        connectionsSubTab: "lineage",
      }).connections_sub_tab,
      undefined,
    );
  });
});

describe("UI conventions (CSS geometry & 4-locale i18n)", () => {
  it("uses no 999px/9999px pill radii in Module C styles", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");
    const marker = "Process Lineage Inspector & Connection Diagnostics";
    const idx = css.indexOf(marker);
    assert.ok(idx > 0, "expected Module C CSS section marker");
    const slice = css.slice(idx);
    assert.ok(!/9999?px/.test(slice), "Module C styles must not use pill radii");
  });

  it("defines all new lineage/diagnostic keys across all 4 locales", () => {
    const i18nSrc = fs.readFileSync(path.join(uiRoot, "src/i18n.ts"), "utf8");
    const requiredKeys = [
      "conn.tab.logs",
      "conn.tab.lineage",
      "conn.detailSplitLane",
      "conn.detailShim",
      "conn.detailRootPath",
      "conn.detailInheritanceSource",
      "conn.diag.quic.title",
      "conn.diag.upstreamUdp.title",
      "conn.diag.upstreamUdp.desc",
      "conn.diag.ipv6.title",
      "conn.diag.ipv6DnsRedirect.title",
      "conn.diag.ipv6DnsRedirect.desc",
      "conn.diag.ipv6StrictSession.title",
      "conn.diag.ipv6StrictSession.desc",
      "conn.diag.crossPresetReadOnly",
      "conn.diag.legacyReadOnly",
      "conn.diag.ksCoreOffline.title",
      "conn.diag.ksDirectBlocked.title",
      "conn.diag.staleTarget.title",
      "conn.diag.exitGuard.title",
      "conn.diag.upstreamError.title",
      "conn.diag.dnsFailClosed.title",
      "conn.diag.unmatchedDirect.title",
      "lineage.adminLockedTitle",
      "lineage.scopeControlled",
      "lineage.scopeSessions",
      "lineage.scopeAll",
      "lineage.liveRefresh",
      "lineage.paused",
      "lineage.refresh",
      "lineage.exitedTag",
      "lineage.src.direct",
      "lineage.src.tombstone",
      "lineage.src.job",
      "lineage.src.shim",
      "lineage.src.cli",
      "lineage.src.parent",
      "dash.openLineageBtn",
    ];
    for (const key of requiredKeys) {
      const escaped = key.replace(/\./g, "\\.");
      const matches = i18nSrc.match(new RegExp(`"${escaped}":`, "g")) ?? [];
      assert.equal(
        matches.length,
        4,
        `expected key "${key}" in all 4 locales, found ${matches.length}`,
      );
    }
  });
});
