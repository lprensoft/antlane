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
  diag = mod.diag;
  lineage = mod.lineage;
  connLog = mod.connLog;
  relaunch = mod.relaunch;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("connectionDiagnostics", () => {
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
  };

  const baseStatus = {
    config: {
      block_ipv6_on_proxy: true,
      rules: [
        {
          id: "rule-1",
          name: "Chrome",
          allow_quic: false,
          action: { type: "proxy", proxy_id: "builtin" },
        },
      ],
    },
    mihomo: { running: false },
  };

  it("diagnoses all 9 ConnectionDiagnosticCode values with appropriate actions", () => {
    const cases = [
      { code: "quic_fallback_drop", tone: "info", expectAction: "allow_quic" },
      { code: "ipv6_anti_leak_drop", tone: "warn", expectAction: "disable_block_ipv6" },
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
      );
      assert.ok(res, `expected diagnosis for ${c.code}`);
      assert.equal(res.code, c.code);
      assert.equal(res.tone, c.tone);
      assert.ok(
        res.actions.some((a) => a.kind === c.expectAction),
        `expected action ${c.expectAction} for ${c.code}, got ${JSON.stringify(res.actions)}`,
      );
    }
  });

  it("falls back to inferring diagnostic code for legacy events without diagnostic_code", () => {
    assert.equal(
      diag.inferDiagnosticCodeFromLegacyEvent({ decision: "QUIC_FALLBACK_DROP" }),
      "quic_fallback_drop",
    );
    assert.equal(
      diag.inferDiagnosticCodeFromLegacyEvent({ decision: "IPV6_BLOCK" }),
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

describe("lineageHelpers", () => {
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
                cmdline_redacted: "node.exe server.js --token=[REDACTED]",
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
    assert.equal(prefill.suggestedPattern, "server.js");
    assert.equal(prefill.suggestedCwd, "C:\\repo\\api");

    const draft = lineage.buildChildSplitLaneDraftFromNode(
      node,
      sampleSnapshot.trees[0],
    );
    assert.deepEqual(draft, { ruleId: "r1", childProcess: "node.exe" });

    // Root direct match node should not generate a child split-lane draft.
    assert.equal(
      lineage.buildChildSplitLaneDraftFromNode(
        sampleSnapshot.trees[0].roots[0],
        sampleSnapshot.trees[0],
      ),
      null,
    );
  });

  it("finds nodes by pid, ruleId, and query", () => {
    assert.equal(
      lineage.findLineageNodeByFocus(sampleSnapshot.trees, { pid: 200 })?.node.pid,
      200,
    );
    assert.equal(
      lineage.findLineageNodeByFocus(sampleSnapshot.trees, { ruleId: "s1" })?.node.pid,
      300,
    );
    assert.equal(
      lineage.findLineageNodeByFocus(sampleSnapshot.trees, { query: "git" })?.node.pid,
      300,
    );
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
      { ...base, id: 1, split_lane_name: "OpenAI" },
      { ...base, id: 2, split_lane_name: "GitHub" },
      { ...base, id: 3, split_lane_name: "GitHub", shim_name: "git" },
      { ...base, id: 4, split_lane_name: "GitHub", shim_name: "git", diagnostic_code: "upstream_proxy_error" },
    ]);
    assert.equal(rows.length, 4);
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
      "conn.diag.ipv6.title",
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
