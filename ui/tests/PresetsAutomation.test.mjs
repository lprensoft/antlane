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
let React;
let renderToStaticMarkup;
let mod;
let invokeCalls = [];

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-presets-ui-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");

  const mockTauriPlugin = {
    name: "mock-tauri-core",
    setup(build) {
      build.onResolve({ filter: /^@tauri-apps\/api\/core$/ }, () => ({
        path: "mock-tauri-core",
        namespace: "mock-tauri",
      }));
      build.onLoad({ filter: /.*/, namespace: "mock-tauri" }, () => ({
        contents: `
          export function invoke(cmd, args) {
            globalThis.__antlaneInvokeCalls.push({ cmd, args });
            return Promise.resolve(null);
          }
        `,
        loader: "js",
      }));
    },
  };

  globalThis.__antlaneInvokeCalls = invokeCalls;

  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export { api } from "./src/api.ts";
        export { translate } from "./src/i18n.ts";
        export {
          isPresetChangedConflict,
          isPendingRecoveryRequired,
          isWifiPermissionRequired,
          extractConflictPresetName,
          formatPresetConflictError,
          getStatusPresetToken,
        } from "./src/presetConflict.ts";
        export {
          resolveSidebarAutomationState,
          Sidebar,
        } from "./src/components/Sidebar.tsx";
        export { computeLaneCardPosition, LaneMap } from "./src/components/LaneMap.tsx";
        export { TitleBar } from "./src/components/TitleBar.tsx";
        export {
          DashboardPage,
          orderLanesForDisplay,
          resolveDirectLaneSubKey,
          resolveLiveLaneConnectionSplit,
        } from "./src/pages/DashboardPage.tsx";
        export {
          hasBuiltinCoreKillSwitchProtection,
          resolveProtectState,
        } from "./src/protectState.ts";
        export { PresetsPage } from "./src/pages/PresetsPage.tsx";
        export {
          AutomationPage,
          matchNetworkCondition,
          formatNetworkConditionTarget,
        } from "./src/pages/AutomationPage.tsx";
        export { RulesPage } from "./src/pages/RulesPage.tsx";
        export { ConnectionsPage } from "./src/pages/ConnectionsPage.tsx";
        export { SystemLogsPage } from "./src/pages/SystemLogsPage.tsx";
        export { TrafficStatsPage } from "./src/pages/TrafficStatsPage.tsx";
        export {
          BUILTIN_MIHOMO_PROXY_ID,
          DEFAULT_PRESET_ID,
          getEffectiveAutomationRules,
        } from "./src/types.ts";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    jsx: "automatic",
    plugins: [mockTauriPlugin],
    outfile: outFile,
  });

  mod = require(outFile);
  React = mod.React;
  renderToStaticMarkup = mod.renderToStaticMarkup;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function makeStatus(overrides = {}) {
  return {
    service_running: true,
    engine_enabled: true,
    windivert_loaded: true,
    windivert_error: null,
    config_error: null,
    wfp_active: true,
    persistent_kill_switch_rules: 2,
    wfp_error: null,
    upstream_health: {},
    active_tracked_pids: 3,
    active_connections: 6,
    active_apps: 2,
    rules_count: 5,
    enabled_rules_count: 5,
    total_connections: 100,
    total_proxied: 80,
    total_blocked: 0,
    started_at_ms: Date.now() - 600_000,
    active_preset_id: mod.DEFAULT_PRESET_ID,
    active_preset_name: "Default",
    presets_revision: 4,
    active_default_policy: { type: "direct" },
    presets_count: 2,
    automation: {
      enabled: false,
      wlan_state: null,
      current_ssids: [],
      last_triggered_rule: null,
      last_error: null,
    },
    config: {
      engine_enabled: true,
      default_proxy_id: null,
      default_app_policy: { type: "direct" },
      proxies: [],
      rules: [],
      block_ipv6_on_proxy: true,
      scan_app_dir_for_kill_switch: true,
    },
    mihomo: {
      enabled: true,
      running: true,
      binary_exists: true,
      has_profile: true,
      active_profile_id: "prof-1",
      active_profile_name: "MainSub",
      profiles_count: 1,
      config: {
        enabled: true,
        mode: "rule",
        mixed_port_enabled: true,
        mixed_port: 7897,
        mixed_default_policy: "rule",
        delay_test_url: "https://www.gstatic.com/generate_204",
        delay_test_timeout_ms: 5000,
      },
    },
    ...overrides,
  };
}

function findSingleButtonByText(html, labelText) {
  const buttons = html.match(/<button\b[^>]*>(?:(?!<\/button>)[\s\S])*?<\/button>/g) ?? [];
  const matches = buttons.filter((btn) => {
    const plain = btn.replace(/<[^>]+>/g, "").trim();
    return plain === labelText || plain.includes(labelText);
  });
  assert.equal(
    matches.length,
    1,
    `Expected exactly 1 <button> matching "${labelText}", found ${matches.length}: ${JSON.stringify(matches)}`,
  );
  return matches[0];
}

function makePreset(overrides = {}) {
  return {
    id: mod.DEFAULT_PRESET_ID,
    name: "Default",
    is_builtin: true,
    is_active: true,
    default_app_policy: { type: "direct" },
    rules_count: 2,
    enabled_rules_count: 2,
    active_profile_id: "prof-1",
    active_profile_name: "MainSub",
    active_routing_template_id: null,
    active_routing_template_name: null,
    mihomo_mode: "rule",
    group_selections_count: 3,
    group_selections_state: "snapshot",
    allow_standard_user_switch: false,
    profile_valid: true,
    template_valid: true,
    proxies_valid: true,
    reference_errors: [],
    created_at_ms: 0,
    updated_at_ms: 0,
    ...overrides,
  };
}

describe("presetConflict helpers", () => {
  it("detects IPC error codes and extracts preset conflict names", () => {
    const msg =
      'PRESET_CHANGED_CONFLICT: 当前激活方案已变更为「Work」(id=123, revision=5)，请刷新页面后重试';
    assert.equal(mod.isPresetChangedConflict(msg), true);
    assert.equal(mod.isPresetChangedConflict("other error"), false);
    assert.equal(mod.extractConflictPresetName(msg), "Work");
    assert.equal(
      mod.isPendingRecoveryRequired("PENDING_RECOVERY_REQUIRED: busy"),
      true,
    );
    assert.equal(
      mod.isWifiPermissionRequired("wifi_permission_required: access denied"),
      true,
    );

    const status = makeStatus({
      active_preset_id: "preset-abc",
      presets_revision: 12,
    });
    assert.deepEqual(mod.getStatusPresetToken(status), {
      expectedPresetId: "preset-abc",
      expectedRevision: 12,
    });
    assert.equal(mod.getStatusPresetToken(null), undefined);

    for (const locale of ["zh-CN", "zh-TW", "en", "ru"]) {
      const t = (k, p) => mod.translate(locale, k, p);
      const formatted = mod.formatPresetConflictError(msg, t);
      assert.ok(formatted.includes("Work"), `missing preset name for ${locale}`);
      assert.ok(!formatted.includes("PRESET_CHANGED_CONFLICT"));
    }
  });
});

describe("i18n terminology and new keys across all 4 locales", () => {
  const newKeys = [
    "sidebar.navPresets",
    "sidebar.navAutomation",
    "titlebar.stateOk",
    "titlebar.stateLocked",
    "titlebar.stateCoreDown",
    "titlebar.stateDegraded",
    "titlebar.statePaused",
    "titlebar.stateStarting",
    "titlebar.stateOffline",
    "sidebar.protectTooltipOk",
    "sidebar.protectTooltipLocked",
    "sidebar.protectTooltipCoreDown",
    "sidebar.protectTooltipDegraded",
    "sidebar.protectTooltipPaused",
    "sidebar.protectTooltipStarting",
    "sidebar.protectTooltipOffline",
    "sidebar.protectTooltipWithAction",
    "sidebar.automationTooltipActive",
    "sidebar.automationTooltipWarn",
    "titlebar.minimize",
    "titlebar.maximize",
    "titlebar.restore",
    "titlebar.close",
    "presetConflict.bannerWithName",
    "presetConflict.bannerGeneric",
    "presetConflict.refreshBtn",
    "dash.statusPausedPill",
    "dash.statusDriverDegradedPill",
    "dash.statusOfflinePill",
    "dash.presetsCardTitle",
    "dash.automationCardTitle",
    "dash.automationStateOff",
    "dash.automationStateDisconnected",
    "dash.automationStatePermRequired",
    "dash.defaultPolicyDirectBadge",
    "dash.defaultPolicyProxyBadge",
    "dash.defaultPolicyBlockBadge",
    "dash.laneNoActiveDescNoRules",
    "rules.colOutbound",
    "rules.headerSummary",
    "rules.headerSummaryNoPid",
    "rules.otherChannelsSection",
    "rules.blockViaWfp",
    "rules.blockViaService",
    "rules.blockViaServiceTip",
    "rules.directBypassAdminOnlyBadge",
    "common.adminRequiredTip",
    "conn.diagSummary",
    "conn.userDiagSummary",
    "presets.title",
    "presets.headerSummary",
    "presets.headerSummaryNoActive",
    "presets.colName",
    "presets.colPolicy",
    "presets.colProfileRouting",
    "presets.colStatus",
    "presets.newBtn",
    "presets.badgeMissingProfile",
    "presets.ipv6WarnHint",
    "presets.systemExemptionHint",
    "presets.allowStandardDesc",
    "automation.title",
    "automation.addRuleBtn",
    "automation.permRequiredHint",
    "automation.fallbackKeep",
    "automation.fallbackDefault",
    "automation.fallbackRestore",
    "automation.lanGuardGroupTitle",
    "automation.lanGuardEnableTitle",
    "automation.lanGuardModeTitle",
    "automation.lanGuardModePublic",
    "automation.lanGuardModeStrict",
    "automation.lanGuardActiveBadge",
    "automation.lanGuardStatusApplyError",
    "automation.lanGuardApplyErrorTitle",
    "automation.lanGuardApplyErrorDesc",
    "automation.badgeMatched",
    "automation.badgeLanTrusted",
    "automation.condWifiSsid",
    "automation.condDefaultGateway",
    "automation.condLocalSubnet",
    "automation.condAdapter",
    "automation.condDnsSuffix",
    "automation.condNetworkCategory",
    "dash.mixedOnLanClampedHint",
    "dash.automationLanGuardBadge",
    "traffic.defaultPolicyLabel",
    "dash.heroCoreDownNoKsDesc",
  ];

  it("provides non-empty translations for all new keys in zh-CN, zh-TW, en, ru", () => {
    for (const locale of ["zh-CN", "zh-TW", "en", "ru"]) {
      for (const key of newKeys) {
        const val = mod.translate(locale, key, {
          name: "Work",
          count: 1,
          ssid: "Office-5G",
          reason: "test",
          mode: "Rule",
          time: "12:00",
          warnings: "w",
          error: "e",
        });
        assert.equal(
          typeof val === "string" && val.trim().length > 0,
          true,
          `Missing translation for ${locale}:${key}`,
        );
      }
    }
  });

  it("unifies subscription terminology in zh-CN, zh-TW, en, ru", () => {
    assert.equal(mod.translate("zh-CN", "sidebar.navProfiles"), "订阅管理");
    assert.equal(mod.translate("zh-CN", "dash.activeProfileLabel"), "当前订阅");
    assert.equal(mod.translate("zh-CN", "dash.metricProfiles"), "订阅");

    assert.equal(mod.translate("zh-TW", "sidebar.navProfiles"), "訂閱管理");
    assert.equal(mod.translate("zh-TW", "dash.activeProfileLabel"), "目前訂閱");
    assert.equal(mod.translate("zh-TW", "dash.metricProfiles"), "訂閱");

    assert.equal(mod.translate("en", "sidebar.navProfiles"), "Subscriptions");
    assert.equal(mod.translate("en", "dash.activeProfileLabel"), "Subscription");
    assert.equal(mod.translate("en", "dash.metricProfiles"), "Subscriptions");
  });
});

describe("api.ts preset/automation wrappers and concurrency tokens", () => {
  it("invokes all new Tauri commands and threads expectedPresetId/expectedRevision", async () => {
    invokeCalls.length = 0;
    const token = { expectedPresetId: "preset-1", expectedRevision: 7 };

    await mod.api.listPresets();
    await mod.api.switchPreset("preset-2");
    await mod.api.savePreset({
      preset: {
        id: null,
        name: "Work",
        default_app_policy: { type: "direct" },
        mihomo_mode: "rule",
        allow_standard_user_switch: false,
      },
      cloneFromId: "preset-1",
      ...token,
    });
    await mod.api.duplicatePreset("preset-1", "Copy");
    await mod.api.deletePreset("preset-2");
    await mod.api.setDefaultAppPolicy({ type: "block" }, token);
    await mod.api.getAutomationStatus();
    await mod.api.saveAutomationConfig({
      enabled: true,
      fallback: "switch_to_default",
      wifi_rules: [],
    });
    await mod.api.refreshWifiStatus();

    await mod.api.saveRule({ id: "r1" }, token);
    await mod.api.deleteRule("r1", token);
    await mod.api.saveMihomoConfig({ enabled: true }, false, token);
    await mod.api.saveUserMihomoConfig({ mode: "global" }, token);
    await mod.api.selectMihomoProxy("Proxy", "HK", token);
    await mod.api.setMihomoMode("rule", token);
    await mod.api.activateMihomoProfile("prof-1", token);
    await mod.api.applyRoutingTemplate("tpl-1", token);
    await mod.api.addRemoteMihomoProfile({
      name: "RemoteSub",
      url: "https://example.com/sub",
      userAgent: "clash.meta/v1.19.34",
      updateIntervalMinutes: 720,
      useProxyForUpdate: false,
      activate: true,
      ...token,
    });
    await mod.api.pickAndImportMihomoYaml(token);
    await mod.api.importMihomoShareLinks({
      name: "ShareSub",
      linksText: "ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#Node1",
      activate: true,
      ...token,
    });

    const byCmd = Object.fromEntries(invokeCalls.map((c) => [c.cmd, c.args]));
    assert.ok("list_presets" in byCmd);
    assert.deepEqual(byCmd.switch_preset, { presetId: "preset-2" });
    assert.equal(byCmd.save_preset.cloneFromId, "preset-1");
    assert.equal(byCmd.save_preset.expectedPresetId, "preset-1");
    assert.equal(byCmd.save_preset.expectedRevision, 7);
    assert.deepEqual(byCmd.duplicate_preset, {
      sourcePresetId: "preset-1",
      name: "Copy",
    });
    assert.deepEqual(byCmd.delete_preset, { presetId: "preset-2" });
    assert.equal(byCmd.set_default_app_policy.expectedPresetId, "preset-1");
    assert.equal(byCmd.set_default_app_policy.expectedRevision, 7);
    assert.ok("get_automation_status" in byCmd);
    assert.equal(byCmd.save_automation_config.config.enabled, true);
    assert.ok("refresh_wifi_status" in byCmd);

    for (const cmd of [
      "save_rule",
      "delete_rule",
      "save_mihomo_config",
      "save_user_mihomo_config",
      "select_mihomo_proxy",
      "set_mihomo_mode",
      "activate_mihomo_profile",
      "apply_routing_template",
      "add_remote_mihomo_profile",
      "pick_and_import_mihomo_yaml",
      "import_mihomo_share_links",
    ]) {
      assert.equal(byCmd[cmd].expectedPresetId, "preset-1", `${cmd} missing expectedPresetId`);
      assert.equal(byCmd[cmd].expectedRevision, 7, `${cmd} missing expectedRevision`);
    }

    invokeCalls.length = 0;
    await mod.api.addRemoteMihomoProfile({
      name: null,
      url: "https://example.com/sub",
      userAgent: null,
      updateIntervalMinutes: 60,
      useProxyForUpdate: false,
      activate: false,
    });
    await mod.api.pickAndImportMihomoYaml();
    await mod.api.importMihomoShareLinks({
      name: "ShareSub2",
      linksText: "ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#Node1",
      activate: false,
    });
    const noTokenByCmd = Object.fromEntries(invokeCalls.map((c) => [c.cmd, c.args]));
    for (const cmd of [
      "add_remote_mihomo_profile",
      "pick_and_import_mihomo_yaml",
      "import_mihomo_share_links",
    ]) {
      assert.equal(noTokenByCmd[cmd].expectedPresetId, null, `${cmd} expected null expectedPresetId`);
      assert.equal(noTokenByCmd[cmd].expectedRevision, null, `${cmd} expected null expectedRevision`);
    }
  });
});

describe("Sidebar, DashboardPage, PresetsPage, and AutomationPage rendering", () => {
  const t = (k, p) => mod.translate("zh-CN", k, p);

  it("Sidebar renders 6 items under Config with presets badge, clean automation item, and compact 2-row footer", () => {
    const baseProps = {
      page: "presets",
      onSelectPage: () => {},
      protectState: "ok",
      isElevated: true,
      proxiesCount: 10,
      rulesCount: 5,
      routingRulesCount: 100,
      customRulesCount: 0,
      profilesCount: 2,
      presetsCount: 4,
      mihomoProxiesSnap: null,
      hasUpdate: false,
      relaunchingAdmin: false,
      relaunchingStandard: false,
      onRelaunchAsAdmin: () => {},
      onRelaunchAsStandardUser: () => {},
      t,
    };
    const html = renderToStaticMarkup(
      React.createElement(mod.Sidebar, baseProps),
    );

    assert.ok(html.includes("订阅管理"));
    assert.ok(html.includes("配置方案"));
    assert.ok(html.includes(">4<"));
    assert.ok(html.includes("自动化"));
    assert.ok(!html.includes("订阅配置"));
    assert.ok(!html.includes("sidebar-service-status"));
    assert.ok(!html.includes("sidebar-priv-label"));
    assert.ok(!html.includes("sidebar-priv-sub"));
    assert.ok(html.includes("sidebar-protect-status is-ok"));
    assert.ok(html.includes("status-dot is-state"));
    assert.ok(!html.includes("status-dot is-state is-live"));
    assert.ok(html.includes("正在保护"));
    assert.ok(html.includes('title="代理引擎与驱动运行正常，点击查看仪表盘"'));
    assert.ok(!html.includes('title="仪表盘"'));
    assert.ok(html.includes("sidebar-priv-mode"));
    assert.ok(html.includes("管理员模式"));
    assert.ok(html.includes("sidebar-priv-action"));
    assert.ok(html.includes("返回普通模式"));
    assert.ok(!html.includes("管理员模式 · 返回普通模式"));
    // Automation button must have no .nav-count, .nav-update-dot, or .nav-status-dot when off
    const autoBtnMatch =
      /<button[^>]*>(?:(?!<\/button>)[\s\S])*?自动化(?:(?!<\/button>)[\s\S])*?<\/button>/.exec(
        html,
      );
    assert.ok(autoBtnMatch);
    assert.ok(!autoBtnMatch[0].includes("nav-count"));
    assert.ok(!autoBtnMatch[0].includes("nav-update-dot"));
    assert.ok(!autoBtnMatch[0].includes("nav-status-dot"));
    assert.ok(!autoBtnMatch[0].includes("title="));
    // Automation nav uses the zap icon rather than WifiIcon
    assert.ok(autoBtnMatch[0].includes('data-icon="zap"'));
    assert.ok(!autoBtnMatch[0].includes('data-icon="wifi"'));
    assert.ok(!autoBtnMatch[0].includes("M5 12.55a11 11 0 0 1 14.08 0"));

    const autoActiveHtml = renderToStaticMarkup(
      React.createElement(mod.Sidebar, {
        ...baseProps,
        automationState: "active",
      }),
    );
    const autoActiveBtn =
      /<button[^>]*>(?:(?!<\/button>)[\s\S])*?自动化(?:(?!<\/button>)[\s\S])*?<\/button>/.exec(
        autoActiveHtml,
      );
    assert.ok(autoActiveBtn);
    assert.ok(autoActiveBtn[0].includes("nav-status-dot is-active"));
    assert.ok(autoActiveBtn[0].includes('title="自动化运行中"'));

    const autoWarnHtml = renderToStaticMarkup(
      React.createElement(mod.Sidebar, {
        ...baseProps,
        automationState: "warn",
      }),
    );
    const autoWarnBtn =
      /<button[^>]*>(?:(?!<\/button>)[\s\S])*?自动化(?:(?!<\/button>)[\s\S])*?<\/button>/.exec(
        autoWarnHtml,
      );
    assert.ok(autoWarnBtn);
    assert.ok(autoWarnBtn[0].includes("nav-status-dot is-warn"));
    assert.ok(autoWarnBtn[0].includes('title="自动化已启用，但当前不可用"'));
    // Brand lives in the merged TitleBar
    assert.ok(!html.includes("sidebar-brand"));
    assert.ok(!html.includes("后台服务运行中"));

    const startingHtml = renderToStaticMarkup(
      React.createElement(mod.Sidebar, {
        ...baseProps,
        protectState: "starting",
      }),
    );
    assert.ok(startingHtml.includes("sidebar-protect-status is-starting"));
    assert.ok(startingHtml.includes("status-dot is-state is-live"));
    assert.ok(startingHtml.includes("启动中"));

    const lockedHtml = renderToStaticMarkup(
      React.createElement(mod.Sidebar, {
        ...baseProps,
        page: "dashboard",
        protectState: "locked",
        relaunchingStandard: true,
      }),
    );
    assert.ok(lockedHtml.includes("sidebar-protect-status is-locked"));
    assert.ok(!lockedHtml.includes("status-dot is-state is-live"));
    assert.ok(lockedHtml.includes("网络锁已接管"));
    assert.ok(
      lockedHtml.includes('title="内置内核暂不可用，已开启网络锁的应用将保持阻断"'),
    );
    assert.ok(!lockedHtml.includes("点击查看仪表盘"));
    assert.ok(lockedHtml.includes("is-pending"));
  });

  it("TitleBar renders brand, version, and window controls without status chip", () => {
    const html = renderToStaticMarkup(
      React.createElement(mod.TitleBar, {
        appVersion: "1.0.1",
        isMaximized: false,
        onStartDragging: () => {},
        onMinimize: () => {},
        onToggleMaximize: () => {},
        onClose: () => {},
        t,
      }),
    );
    assert.ok(html.includes("Antlane"));
    assert.ok(html.includes("v1.0.1"));
    assert.ok(html.includes("titlebar-brand-text"));
    assert.ok(!html.includes("titlebar-state"));
    assert.ok(!html.includes("正在保护"));
    assert.ok(!html.includes("网络锁已接管"));
    assert.ok(html.includes('aria-label="最小化"'));
    assert.ok(html.includes('aria-label="最大化"'));
    assert.ok(html.includes('aria-label="关闭"'));
    assert.ok(html.includes('data-icon="chrome-minimize"'));
    assert.ok(html.includes('data-icon="chrome-maximize"'));
    assert.ok(html.includes('data-icon="chrome-close"'));
    assert.ok(!html.includes("<svg"));

    const maxHtml = renderToStaticMarkup(
      React.createElement(mod.TitleBar, {
        appVersion: "1.0.1",
        isMaximized: true,
        onStartDragging: () => {},
        onMinimize: () => {},
        onToggleMaximize: () => {},
        onClose: () => {},
        t,
      }),
    );
    assert.ok(maxHtml.includes('aria-label="还原"'));
    assert.ok(maxHtml.includes('data-icon="chrome-restore"'));
    assert.ok(!maxHtml.includes("<svg"));
  });

  it("DashboardPage renders state hero, lane map, metrics strip and divider-row cards", () => {
    const normalHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          active_preset_name: "Work",
          active_default_policy: { type: "proxy", mihomo_target: null, allow_quic: false },
          automation: {
            enabled: true,
            wlan_state: { type: "connected", ssids: ["Office-5G"] },
            current_ssids: ["Office-5G"],
          },
        }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );

    const metricValue = (html, label, value) =>
      html.includes(
        `${label}</span><span class="dash-metric-value"><span class="dash-metric-num">${value}</span></span>`,
      );

    assert.ok(normalHtml.includes("dash-hero is-ok"));
    assert.ok(normalHtml.includes("2 个应用正在路由"));
    assert.ok(!normalHtml.includes("dash-hero-eyebrow"));
    assert.ok(!normalHtml.includes("dash-hero-desc"));
    assert.ok(!normalHtml.includes("dash-status-pill"));

    // Ok state with zero active apps shows base active title without eyebrow or subtitle
    const idleOkHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({ active_apps: 0, live_apps: [] }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(idleOkHtml.includes("dash-hero is-ok"));
    assert.ok(idleOkHtml.includes("代理已启用"));
    assert.ok(!idleOkHtml.includes("dash-hero-eyebrow"));
    assert.ok(!idleOkHtml.includes("dash-hero-desc"));
    assert.ok(!normalHtml.includes('class="banner'));
    assert.ok(normalHtml.includes("实时通道"));
    assert.ok(normalHtml.includes("lane-map is-ok"));
    assert.ok(normalHtml.includes("Work"));
    assert.ok(normalHtml.includes("默认：代理"));
    assert.ok(normalHtml.includes(t("dash.automationCardTitle")));
    assert.ok(normalHtml.includes("当前订阅"));
    // Dashboard live counts must reflect active_connections (6) and active_apps (2), not total_proxied (80) or active_tracked_pids (3)
    assert.ok(metricValue(normalHtml, "活动连接", 6));
    assert.ok(metricValue(normalHtml, "活动应用", 2));
    assert.ok(!normalHtml.includes("网络锁覆盖"));

    // Standard-user mode also renders active_connections / active_apps, while offline falls back to "-"
    const userScopedHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          user_scoped: true,
          active_connections: 4,
          active_apps: 1,
          active_tracked_pids: 180,
          total_proxied: 999,
        }),
        serviceOffline: false,
        adminUnavailable: true,
        isStartingService: false,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "en",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t: (k, p) => mod.translate("en", k, p),
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(userScopedHtml.includes("Active Connections"));
    assert.ok(userScopedHtml.includes("Active Apps"));
    assert.ok(metricValue(userScopedHtml, "Active Connections", 4));
    assert.ok(metricValue(userScopedHtml, "Active Apps", 1));

    const offlineHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({ active_connections: 4, active_apps: 1 }),
        serviceOffline: true,
        adminUnavailable: false,
        isStartingService: false,
        protectState: "offline",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(metricValue(offlineHtml, "活动连接", "-"));
    assert.ok(metricValue(offlineHtml, "活动应用", "-"));
    assert.ok(offlineHtml.includes("dash-hero is-offline"));
    assert.ok(!offlineHtml.includes("dash-hero-eyebrow"));
    assert.ok(offlineHtml.includes("dash-hero-desc"));
    assert.ok(offlineHtml.includes(t("dash.heroOfflineDesc")));

    // Stale Mihomo poll (active_connections: null) shows "-" for connections while keeping active_apps (2)
    const staleMixedHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          user_scoped: true,
          active_connections: null,
          active_apps: 2,
        }),
        serviceOffline: false,
        adminUnavailable: true,
        isStartingService: false,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(metricValue(staleMixedHtml, "活动连接", "-"));
    assert.ok(metricValue(staleMixedHtml, "活动应用", 2));

    // Legacy service omitting active_connections/active_apps shows "-" for both even in standard-user mode
    const legacyUserHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          user_scoped: true,
          active_connections: null,
          active_apps: null,
        }),
        serviceOffline: false,
        adminUnavailable: true,
        isStartingService: false,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(metricValue(legacyUserHtml, "活动连接", "-"));
    assert.ok(metricValue(legacyUserHtml, "活动应用", "-"));

    const pausedHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          rules_count: 0,
          enabled_rules_count: 0,
          config: {
            engine_enabled: false,
            default_proxy_id: null,
            proxies: [],
            rules: [],
            block_ipv6_on_proxy: true,
            scan_app_dir_for_kill_switch: true,
          },
        }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        protectState: "paused",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );

    // Paused state is carried by the hero itself; no duplicate banner.
    assert.ok(pausedHtml.includes("dash-hero is-paused"));
    assert.ok(!pausedHtml.includes("dash-hero-eyebrow"));
    assert.ok(pausedHtml.includes("dash-hero-desc"));
    assert.ok(pausedHtml.includes(t("dash.heroPausedDesc")));
    assert.ok(!pausedHtml.includes('class="banner'));
    assert.ok(pausedHtml.includes("代理已暂停"));
    assert.ok(pausedHtml.includes("还没有启用的应用规则"));
    // Hero action button uses compact height (is-sm) to align with the adjacent SegmentedControl
    const heroMatch = /<section class="dash-hero[\s\S]*?<\/section>/.exec(pausedHtml);
    assert.ok(heroMatch);
    assert.ok(heroMatch[0].includes("btn is-primary is-sm"));

    // Degraded state retains driver-unavailable description (including Mixed port suffix)
    const degradedHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({ windivert_loaded: false }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        protectState: "degraded",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(degradedHtml.includes("dash-hero is-degraded"));
    assert.ok(!degradedHtml.includes("dash-hero-eyebrow"));
    assert.ok(degradedHtml.includes(t("dash.heroDriverDegradedTitle")));
    assert.ok(degradedHtml.includes("dash-hero-desc"));
    assert.ok(
      degradedHtml.includes(
        t("dash.heroDriverDegradedDesc", {
          mixed: t("dash.heroMixedSuffix", { port: 7897 }),
        }),
      ),
    );

    // Core running with mixed_port_enabled=true but mixed_port=null shows not-listening hint instead of listening.
    const notListeningStatus = makeStatus();
    notListeningStatus.mihomo.mixed_port = null;
    const notListeningHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: notListeningStatus,
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        isElevated: true,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        protectState: "on",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        onProbeExitIp: () => {},
        onCancelExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(
      notListeningHtml.includes(t("dash.mixedNotListeningHint", { port: 7897 })),
      "DashboardPage must show not-listening hint when mixed_port is null",
    );
    assert.ok(
      !notListeningHtml.includes(t("dash.mixedOnHint", { port: 7897 })),
      "DashboardPage must not claim Mixed is listening when mixed_port is null",
    );
    assert.ok(
      !notListeningHtml.includes(t("dash.heroMixedSuffix", { port: 7897 })),
      "DashboardPage hero must omit listening suffix when mixed_port is null",
    );

    // Paused state suppresses stale status.live_apps so stopped engine never displays active lanes
    const pausedWithStaleLiveHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          enabled_rules_count: 1,
          active_apps: 1,
          live_apps: [
            {
              id: "r-stale",
              rule_key: "r-stale",
              rule_name: "StaleApp",
              app_name: "stale.exe",
              exe_path: "C:\\stale.exe",
              kill_switch: false,
              active_connections: 2,
              upload_bytes: 10,
              download_bytes: 20,
              outbound: "SG-01",
            },
          ],
          config: {
            engine_enabled: false,
            default_proxy_id: null,
            proxies: [],
            rules: [],
            block_ipv6_on_proxy: true,
            scan_app_dir_for_kill_switch: true,
          },
        }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        isElevated: true,
        protectState: "paused",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(!pausedWithStaleLiveHtml.includes("StaleApp"));

    // WSL-only setup with 0 app rules shows rule-free waiting copy rather than "已启用 0 条规则"
    const wslOnlyEmptyHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          rules_count: 0,
          enabled_rules_count: 0,
          active_apps: 0,
          live_apps: [],
          config: {
            engine_enabled: true,
            default_proxy_id: null,
            proxies: [],
            rules: [],
            block_ipv6_on_proxy: true,
            scan_app_dir_for_kill_switch: true,
            wsl_proxy: { enabled: true },
          },
        }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        isElevated: true,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(wslOnlyEmptyHtml.includes("受控流量发起连接后实时显示"));
    assert.ok(!wslOnlyEmptyHtml.includes("已启用 0 条规则"));

    // Active app lane rendering in admin mode
    const activeLanesHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          enabled_rules_count: 2,
          active_apps: 1,
          live_apps: [
            {
              id: "r1",
              rule_key: "r1",
              rule_name: "Claude Code",
              app_name: "claude.exe",
              exe_path: "C:\\Program Files\\Claude\\claude.exe",
              mihomo_target: "SG-01",
              kill_switch: true,
              active_connections: 3,
              upload_bytes: 1024,
              download_bytes: 2048,
              outbound: "SG-01",
            },
          ],
          config: {
            engine_enabled: true,
            default_proxy_id: null,
            proxies: [],
            rules: [
              {
                id: "r1",
                name: "Claude Code",
                enabled: true,
                match_mode: "executable_path",
                pattern: "C:\\Program Files\\Claude\\claude.exe",
                include_children: true,
                kill_switch: true,
                action: { type: "proxy", proxy_id: "00000000-0000-4000-8000-6d69686f6d6f" },
                mihomo_target: "SG-01",
              },
            ],
            block_ipv6_on_proxy: true,
            scan_app_dir_for_kill_switch: true,
          },
        }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        isElevated: true,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(activeLanesHtml.includes("Claude Code"));
    assert.ok(
      activeLanesHtml.includes(
        'lane-sub-count is-proxy"><span class="lane-sub-dot is-proxy" aria-hidden="true"></span><span class="mono">3</span>',
      ),
    );
    assert.ok(activeLanesHtml.includes('aria-label="Claude Code · 代理 3 · SG-01"'));
    assert.ok(!activeLanesHtml.includes("当前没有活动应用"));

    // Admin mode with enabled rules but no live apps shows quiet idle state (not "no rules")
    const idleLanesHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          enabled_rules_count: 3,
          active_apps: 0,
          live_apps: [],
        }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        isElevated: true,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(idleLanesHtml.includes("当前没有活动应用"));
    assert.ok(!idleLanesHtml.includes("还没有启用的应用规则"));

    // Standard-user mode shows elevation prompt with button and hides "new rule" button
    const standardUserHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          user_scoped: true,
          enabled_rules_count: 4,
          active_apps: 2,
          live_apps: [],
        }),
        serviceOffline: false,
        adminUnavailable: true,
        isStartingService: false,
        isElevated: false,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(standardUserHtml.includes("需管理员权限查看"));
    assert.ok(standardUserHtml.includes("4 条规则生效 · 2 个活动应用"));
    assert.ok(standardUserHtml.includes(t("banner.relaunchAdminBtn")));
    assert.ok(!standardUserHtml.includes("还没有启用的应用规则"));
    assert.ok(!standardUserHtml.includes(t("rules.newRule")));
    const dashStopBtn = findSingleButtonByText(standardUserHtml, t("dash.stopBtn"));
    assert.ok(dashStopBtn.includes('data-uac-locked="true"'));
    assert.ok(dashStopBtn.includes("uac-shield-icon"));
    assert.ok(!dashStopBtn.includes('disabled=""'));
  });

  it("PresetsPage renders missing-subscription blocker and enforces standard-user switch authorization", () => {
    const snapshot = {
      active_preset_id: mod.DEFAULT_PRESET_ID,
      revision: 3,
      presets: [
        makePreset({ id: mod.DEFAULT_PRESET_ID, name: "Default", is_builtin: true, is_active: true }),
        makePreset({
          id: "preset-work",
          name: "Work",
          is_builtin: false,
          is_active: false,
          allow_standard_user_switch: true,
          default_app_policy: { type: "proxy", mihomo_target: "US", allow_quic: false },
        }),
        makePreset({
          id: "preset-locked",
          name: "StrictLock",
          is_builtin: false,
          is_active: false,
          allow_standard_user_switch: false,
          profile_valid: false,
          default_app_policy: { type: "block" },
        }),
      ],
    };

    const stdHtml = renderToStaticMarkup(
      React.createElement(mod.PresetsPage, {
        status: makeStatus(),
        snapshot,
        automationConfig: null,
        profiles: [],
        routingTemplates: [],
        mihomoProxiesSnap: null,
        serviceOffline: false,
        adminUnavailable: true,
        isElevated: false,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        t,
        onRefreshAll: async () => {},
        onError: () => {},
      }),
    );

    assert.ok(!stdHtml.includes("普通用户模式权限说明"));
    assert.ok(stdHtml.includes('data-uac-locked="true"'));
    assert.ok(stdHtml.includes("uac-shield-icon"));
    assert.ok(stdHtml.includes("订阅缺失"));
    assert.ok(stdHtml.includes("默认：代理"));
    assert.ok(stdHtml.includes("默认：阻止"));
    assert.ok(stdHtml.includes("preset-row is-active"));
    // Work has allow_standard_user_switch=true and valid refs -> 启用 button should NOT be disabled
    const workActivateMatch = /Work[\s\S]*?<button[^>]*>启用<\/button>/.exec(stdHtml);
    assert.ok(workActivateMatch);
    assert.ok(!workActivateMatch[0].includes("disabled"));
  });

  it("AutomationPage renders Wi-Fi permission guidance, matched badge, LAN Guard, and missing preset badge", () => {
    const html = renderToStaticMarkup(
      React.createElement(mod.AutomationPage, {
        snapshot: {
          config: {
            enabled: true,
            fallback: "restore_previous",
            rules: [],
            wifi_rules: [
              {
                id: "wr-1",
                enabled: true,
                ssid: "Office-5G",
                target_preset_id: mod.DEFAULT_PRESET_ID,
              },
              {
                id: "wr-2",
                enabled: true,
                ssid: "Home-WiFi",
                target_preset_id: "missing-preset",
              },
            ],
            lan_guard: {
              enabled: true,
              mode: "public_network_only",
            },
          },
          runtime: {
            wlan_supported: true,
            wlan_state: { type: "unavailable", reason: "wifi_permission_required" },
            current_ssids: ["Office-5G"],
            current_ssid: "Office-5G",
            last_error: null,
            lan_guard_active: true,
            lan_guard_reason: "public_network",
            pre_automation_preset_id: mod.DEFAULT_PRESET_ID,
            has_enabled_wifi_rules: true,
            network: {
              wlan_supported: true,
              wlan_state: { type: "unavailable", reason: "wifi_permission_required" },
              gateways_v4: ["192.168.1.1"],
              adapters: [
                {
                  friendly_name: "Tailscale",
                  description: "Tailscale Tunnel",
                  if_type: 53,
                  is_vpn_like: true,
                  ipv4_cidrs: ["100.64.0.1/32"],
                  ipv6_cidrs: [],
                  dns_suffix: "ts.net",
                },
              ],
              category_state: {
                type: "resolved",
                categories: ["public"],
                profiles: [{ name: "CafeWiFi", category: "public" }],
              },
            },
          },
        },
        presets: [makePreset()],
        locale: "zh-CN",
        serviceOffline: false,
        adminUnavailable: false,
        isElevated: true,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        t,
        onRefreshAutomation: async () => {},
        onSnapshotUpdated: () => {},
        onRefreshStatus: async () => {},
        onError: () => {},
      }),
    );

    assert.ok(html.includes("ERROR_ACCESS_DENIED"));
    assert.ok(html.includes("Office-5G"));
    assert.ok(html.includes("当前命中"));
    assert.ok(html.includes("方案缺失"));
    assert.ok(html.includes("切回 Default"));
    assert.ok(html.includes("恢复之前方案"));
    assert.ok(html.includes("192.168.1.1"));
    assert.ok(html.includes("Tailscale"));
    assert.ok(html.includes("VPN"));
    assert.ok(html.includes("公用网络"));
    assert.ok(html.includes("防护生效中"));
    assert.ok(html.includes("Default"));
    // Enable automation row uses ZapIcon while current network context row keeps WifiIcon
    const enableRowMatch =
      /<div class="setting-row">[\s\S]*?启用网络自动切换/.exec(html);
    assert.ok(enableRowMatch && enableRowMatch[0].includes('data-icon="zap"'));
    const networkRowMatch =
      /<div class="setting-row">[\s\S]*?当前网络上下文/.exec(html);
    assert.ok(networkRowMatch && networkRowMatch[0].includes('data-icon="wifi"'));
  });

  it("AutomationPage disables all write controls when snapshot is null (not yet loaded)", () => {
    const html = renderToStaticMarkup(
      React.createElement(mod.AutomationPage, {
        snapshot: null,
        presets: [makePreset()],
        locale: "zh-CN",
        serviceOffline: false,
        adminUnavailable: false,
        isElevated: true,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        t,
        onRefreshAutomation: async () => {},
        onSnapshotUpdated: () => {},
        onRefreshStatus: async () => {},
        onError: () => {},
      }),
    );

    const allButtons = html.match(/<button[^>]*>[\s\S]*?<\/button>/g) ?? [];
    const addButtons = allButtons.filter((b) => b.includes("添加规则"));
    assert.equal(addButtons.length, 2);
    for (const btn of addButtons) {
      assert.ok(btn.includes("disabled"), `expected disabled Add Rule button: ${btn}`);
    }
    const enableToggle = html.match(/<button[^>]*role="switch"[^>]*>/);
    assert.ok(enableToggle && enableToggle[0].includes("disabled"));

    const segButtons =
      html.match(/<button[^>]*class="seg-btn[^"]*"[^>]*>/g) ?? [];
    assert.equal(segButtons.length, 5);
    for (const btn of segButtons) {
      assert.ok(btn.includes("disabled"), `expected disabled segmented control btn: ${btn}`);
    }

    const refreshBtn = allButtons.find((b) => b.includes("刷新"));
    assert.ok(refreshBtn && !refreshBtn.includes("disabled"), `expected enabled refresh button: ${refreshBtn}`);
  });

  it("AutomationPage hides WLAN permission banner on desktop without enabled Wi-Fi rules", () => {
    const html = renderToStaticMarkup(
      React.createElement(mod.AutomationPage, {
        snapshot: {
          config: {
            enabled: true,
            fallback: "keep_current",
            rules: [
              {
                id: "nr-1",
                enabled: true,
                name: "Office LAN",
                condition: { type: "default_gateway", gateway: "10.0.0.1" },
                target_preset_id: mod.DEFAULT_PRESET_ID,
                trusted_for_lan: true,
              },
            ],
            lan_guard: { enabled: true, mode: "strict_trusted_only" },
          },
          runtime: {
            wlan_supported: false,
            wlan_state: { type: "unavailable", reason: "wifi_permission_required" },
            current_ssids: [],
            has_enabled_wifi_rules: false,
            lan_guard_active: false,
            network: {
              wlan_supported: false,
              wlan_state: { type: "unavailable", reason: "wifi_permission_required" },
              gateways_v4: ["10.0.0.1"],
              adapters: [],
              category_state: {
                type: "resolved",
                categories: ["private"],
                profiles: [{ name: "Ethernet", category: "private" }],
              },
            },
          },
        },
        presets: [makePreset()],
        locale: "zh-CN",
        serviceOffline: false,
        adminUnavailable: false,
        isElevated: true,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        t,
        onRefreshAutomation: async () => {},
        onSnapshotUpdated: () => {},
        onRefreshStatus: async () => {},
        onError: () => {},
      }),
    );

    assert.ok(!html.includes("ERROR_ACCESS_DENIED"));
    assert.ok(html.includes("Office LAN"));
    assert.ok(html.includes("LAN 可信"));
    assert.ok(html.includes("当前命中"));
    assert.ok(html.includes("允许局域网"));
  });

  it("RulesPage and TrafficStatsPage keep restricted features visible read-only in standard-user mode", () => {
    const rulesHtml = renderToStaticMarkup(
      React.createElement(mod.RulesPage, {
        status: makeStatus({
          user_scoped: true,
          enabled_rules_count: 2,
          rules_count: 3,
          active_tracked_pids: 12,
        }),
        serviceOffline: false,
        adminUnavailable: true,
        isElevated: false,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        mihomoProxiesSnap: null,
        openNewRuleSignal: 0,
        onConsumeOpenNewRule: () => {},
        t,
        onRefreshStatus: async () => {},
        ruleCoordinator: {
          isPending: () => false,
          saveFormRule: async () => ({}),
          updateRuleRealtime: async () => {},
          deleteRule: async () => {},
        },
        pendingRuleOps: {},
        onScrollTop: () => {},
        onError: () => {},
      }),
    );

    assert.ok(rulesHtml.includes("直连旁路策略"));
    assert.ok(rulesHtml.includes("仅管理员可查看"));
    assert.ok(!rulesHtml.includes("内网目标:"));
    assert.ok(!rulesHtml.includes("严格模式"));
    assert.ok(!rulesHtml.includes("direct-bypass-panel"));
    const configBtn = findSingleButtonByText(rulesHtml, "配置");
    assert.ok(
      configBtn.includes('data-uac-locked="true"'),
      `expected UAC-locked config button: ${configBtn}`,
    );
    assert.ok(
      configBtn.includes("uac-shield-icon"),
      `expected UAC shield icon on config button: ${configBtn}`,
    );
    assert.ok(
      !configBtn.includes('disabled=""'),
      `expected clickable UAC-locked config button: ${configBtn}`,
    );

    const inboundsHtml = renderToStaticMarkup(
      React.createElement(mod.RulesPage, {
        status: makeStatus({
          user_scoped: true,
          config: {
            ...makeStatus().config,
            custom_listeners: [
              {
                id: "11111111-1111-4111-8111-111111111111",
                name: "LAN TV",
                enabled: true,
                protocol: "socks5",
                port: 7901,
                listen_scope: "lan",
                udp: true,
                target_override: "ProxyGroup",
                bypass_lan: true,
                fail_closed: true,
              },
              {
                id: "22222222-2222-4222-8222-222222222222",
                name: "Backup Inbound",
                enabled: false,
                protocol: "http",
                port: 7902,
                listen_scope: "loopback",
                udp: false,
                username: "alice",
                password: null,
                target_override: null,
                bypass_lan: true,
                fail_closed: false,
              },
            ],
          },
          custom_listener_auth_ids: ["11111111-1111-4111-8111-111111111111"],
          mihomo: {
            ...makeStatus().mihomo,
            custom_listeners_runtime: [
              {
                id: "11111111-1111-4111-8111-111111111111",
                listening: true,
                listen_addr: "0.0.0.0:7901",
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: false,
              },
              {
                id: "22222222-2222-4222-8222-222222222222",
                listening: false,
                listen_addr: null,
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: false,
                last_error: "DPAPI decrypt failed",
              },
            ],
          },
        }),
        rulesSubTab: "inbounds",
        serviceOffline: false,
        adminUnavailable: true,
        isElevated: false,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        mihomoProxiesSnap: null,
        openNewRuleSignal: 0,
        onConsumeOpenNewRule: () => {},
        t,
        onRefreshStatus: async () => {},
        ruleCoordinator: {
          isPending: () => false,
          saveFormRule: async () => ({}),
          updateRuleRealtime: async () => {},
          deleteRule: async () => {},
        },
        pendingRuleOps: {},
        onScrollTop: () => {},
        onError: () => {},
      }),
    );
    assert.ok(inboundsHtml.includes("主 Mixed 端口"));
    assert.ok(inboundsHtml.includes("WSL 2"));
    assert.ok(inboundsHtml.includes("LAN TV"));
    assert.ok(inboundsHtml.includes("SOCKS5"));
    const wslTargetBtns = (
      inboundsHtml.match(/<button\b[^>]*role="combobox"[^>]*>(?:(?!<\/button>)[\s\S])*?<\/button>/g) ?? []
    ).filter((b) => b.includes("wsl-target-select"));
    assert.equal(wslTargetBtns.length, 1, "Expected 1 WSL target combobox button");
    assert.ok(wslTargetBtns[0].includes('data-uac-locked="true"'));
    assert.ok(!wslTargetBtns[0].includes('disabled=""'));
    const addInboundButtons = (
      inboundsHtml.match(/<button\b[^>]*>(?:(?!<\/button>)[\s\S])*?<\/button>/g) ?? []
    ).filter(
      (b) =>
        b
          .replace(/<span[^>]*aria-hidden="true"[^>]*>[\s\S]*?<\/span>/g, "")
          .replace(/<[^>]+>/g, "")
          .trim() === t("rules.inboundAddBtn"),
    );
    assert.ok(
      addInboundButtons.length >= 2,
      `Expected at least 2 Add Inbound buttons (header + section), got ${addInboundButtons.length}`,
    );
    for (const btn of addInboundButtons) {
      assert.ok(btn.includes('data-uac-locked="true"'), `Missing data-uac-locked on Add Inbound button: ${btn}`);
      assert.ok(btn.includes("uac-shield-icon"), `Missing UAC shield on Add Inbound button: ${btn}`);
      assert.ok(!btn.includes('disabled=""'), `Expected clickable UAC Add Inbound button: ${btn}`);
    }
    assert.ok(inboundsHtml.includes("0.0.0.0:7901"));
    assert.ok(inboundsHtml.includes("已启用认证"));
    assert.ok(inboundsHtml.includes("防串线"));
    assert.ok(inboundsHtml.includes("防火墙未同步"));
    const backupRow =
      inboundsHtml.match(/Backup Inbound[\s\S]*?<\/div><\/div><\/div>/)?.[0] ??
      inboundsHtml.slice(inboundsHtml.indexOf("Backup Inbound"));
    assert.ok(!backupRow.includes("已启用认证"));
    assert.ok(backupRow.includes("缺少密码"));
    assert.ok(backupRow.includes("已配置用户名但缺少密码"));
    assert.ok(backupRow.includes("DPAPI decrypt failed"));

    const trafficHtml = renderToStaticMarkup(
      React.createElement(mod.TrafficStatsPage, {
        status: makeStatus({ user_scoped: true }),
        serviceOffline: false,
        serviceActuallyOffline: false,
        isElevated: false,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        range: "today",
        onRangeChange: () => {},
        activeTab: "rules",
        onTabChange: () => {},
        locale: "zh-CN",
        t,
        onError: () => {},
      }),
    );

    assert.ok(trafficHtml.includes(">规则<"));
    assert.ok(trafficHtml.includes(">代理<"));
    const appsBtn = findSingleButtonByText(trafficHtml, "应用");
    assert.ok(
      appsBtn.includes('data-uac-locked="true"'),
      `expected UAC-locked Apps tab button: ${appsBtn}`,
    );
    assert.ok(
      appsBtn.includes("uac-shield-icon"),
      `expected UAC shield icon on Apps tab button: ${appsBtn}`,
    );
    assert.ok(!appsBtn.includes('disabled=""'));
    assert.ok(appsBtn.includes(mod.translate("zh-CN", "common.adminRequiredTip")));

    const connHtml = renderToStaticMarkup(
      React.createElement(mod.ConnectionsPage, {
        status: makeStatus({ user_scoped: true }),
        events: [],
        recordingLogs: true,
        serviceOffline: false,
        isElevated: false,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        locale: "zh-CN",
        t,
        subTab: "logs",
        onSubTabChange: () => {},
        onToggleRecordingLogs: () => {},
        onClearEvents: () => {},
        onError: () => {},
      }),
    );
    const clearLogsBtn = findSingleButtonByText(connHtml, t("conn.clearLogs"));
    assert.ok(clearLogsBtn.includes('data-uac-locked="true"'));
    assert.ok(clearLogsBtn.includes("uac-shield-icon"));
    assert.ok(!clearLogsBtn.includes('disabled=""'));

    const sysLogsHtml = renderToStaticMarkup(
      React.createElement(mod.SystemLogsPage, {
        activeSubTab: "mihomo",
        onSubTabChange: () => {},
        status: makeStatus({ user_scoped: true }),
        serviceOffline: true,
        serviceActuallyOffline: false,
        isElevated: false,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        windowsServiceState: "running",
        appVersion: "1.7.1",
        locale: "zh-CN",
        t,
        onOpenSettings: () => {},
        onError: () => {},
      }),
    );
    const clearMihomoViewBtn = findSingleButtonByText(sysLogsHtml, t("logs.clearBtn"));
    assert.ok(clearMihomoViewBtn.includes('data-uac-locked="true"'));
    assert.ok(clearMihomoViewBtn.includes("uac-shield-icon"));
    assert.ok(!clearMihomoViewBtn.includes('disabled=""'));
  });

  it("distinguishes core_down without Kill Switch from locked with Kill Switch", () => {
    const base = {
      serviceOffline: false,
      isStartingService: false,
      engineEnabled: true,
      driverLoaded: true,
      coreEnabled: true,
      coreRunning: false,
    };
    assert.equal(
      mod.resolveProtectState({ ...base, hasKillSwitchProtection: false }),
      "core_down",
    );
    assert.equal(
      mod.resolveProtectState({ ...base, hasKillSwitchProtection: true }),
      "locked",
    );

    const coreDownSidebar = renderToStaticMarkup(
      React.createElement(mod.Sidebar, {
        page: "dashboard",
        onSelectPage: () => {},
        protectState: "core_down",
        isElevated: true,
        proxiesCount: 0,
        rulesCount: 0,
        routingRulesCount: null,
        customRulesCount: 0,
        profilesCount: 0,
        presetsCount: 0,
        mihomoProxiesSnap: null,
        hasUpdate: false,
        relaunchingAdmin: false,
        relaunchingStandard: false,
        onRelaunchAsAdmin: () => {},
        onRelaunchAsStandardUser: () => {},
        t,
      }),
    );
    assert.ok(coreDownSidebar.includes("内核不可用"));
    assert.ok(!coreDownSidebar.includes("网络锁已接管"));

    const coreDownDash = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          persistent_kill_switch_rules: 0,
          mihomo: {
            enabled: true,
            running: false,
            config: { enabled: true, mode: "rule", mixed_port_enabled: false, mixed_port: 7890 },
          },
          config: { engine_enabled: true, proxies: [], rules: [] },
        }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        isElevated: true,
        protectState: "core_down",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(coreDownDash.includes("当前未启用网络锁保护"));
    assert.ok(!coreDownDash.includes("网络锁接管"));
  });

  it("DashboardPage prioritizes Kill Switch blocks, real outbound_kind, and avoids duplicate lanes", () => {
    const builtinId = "00000000-0000-4000-8000-6d69686f6d6f";
    const ksRule = {
      id: "rule-ks",
      name: "StrictApp",
      enabled: true,
      match_mode: "executable_path",
      pattern: "C:\\StrictApp.exe",
      include_children: false,
      kill_switch: true,
      action: { type: "proxy", proxy_id: builtinId },
      mihomo_target: "BadTarget",
    };
    const directRule = {
      id: "rule-real-dir",
      name: "RealDirectApp",
      enabled: true,
      match_mode: "executable_path",
      pattern: "C:\\RealDirectApp.exe",
      include_children: false,
      kill_switch: false,
      action: { type: "proxy", proxy_id: builtinId },
    };

    const html = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          mihomo: {
            enabled: true,
            running: true,
            config: { enabled: true, mode: "direct", mixed_port_enabled: false, mixed_port: 7890 },
            direct_blocked_rules: [
              { rule_id: "rule-ks", reason: "direct_mode", target: "BadTarget", detail: "" },
            ],
          },
          config: { engine_enabled: true, proxies: [], rules: [ksRule, directRule] },
          live_apps: [
            {
              id: "rule-ks",
              rule_key: "rule-ks",
              rule_name: "StrictApp",
              app_name: "StrictApp",
              exe_path: "C:\\StrictApp.exe",
              kill_switch: true,
              active_connections: 1,
              upload_bytes: 0,
              download_bytes: 0,
              outbound: null,
              outbound_kind: "block",
            },
            {
              id: "rule-real-dir",
              rule_key: "rule-real-dir",
              rule_name: "RealDirectApp",
              app_name: "RealDirectApp",
              exe_path: "C:\\RealDirectApp.exe",
              kill_switch: false,
              active_connections: 1,
              upload_bytes: 100,
              download_bytes: 200,
              outbound: null,
              outbound_kind: "direct",
            },
          ],
        }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        isElevated: true,
        protectState: "locked",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );

    // StrictApp must render on block lane and appear only once (no duplicate ks:rule-ks row).
    assert.equal((html.match(/class="lane-node-name"[^>]*>StrictApp</g) ?? []).length, 1);
    assert.ok(/class="lane-node is-block[\s\S]*?>StrictApp</.test(html));
    // RealDirectApp reports outbound_kind: "direct" -> direct lane.
    assert.ok(/class="lane-node is-direct[\s\S]*?>RealDirectApp</.test(html));
  });

  it("resolveLiveLaneConnectionSplit preserves unknown on modern payloads and falls back for legacy", () => {
    const baseLane = {
      id: "r1",
      rule_key: "r1",
      rule_name: "App",
      app_name: "App",
      exe_path: "C:\\App.exe",
      kill_switch: false,
      active_connections: 10,
      upload_bytes: 0,
      download_bytes: 0,
      outbound: "HK-01",
      outbound_kind: "proxy",
    };

    // Modern payload: unknown stays separate (NOT folded into proxy/direct/block).
    assert.deepEqual(
      mod.resolveLiveLaneConnectionSplit({
        lane: {
          ...baseLane,
          active_connections: 5,
          proxied_connections: 2,
          direct_connections: 1,
          blocked_connections: 1,
          outbound_kind: "direct",
        },
        active: true,
        target: "direct",
      }),
      { total: 5, proxied: 2, direct: 1, blocked: 1, unknown: 1 },
    );

    // Modern payload: blocked + unknown stays distinct.
    assert.deepEqual(
      mod.resolveLiveLaneConnectionSplit({
        lane: {
          ...baseLane,
          active_connections: 5,
          proxied_connections: 0,
          direct_connections: 0,
          blocked_connections: 1,
          outbound_kind: "block",
        },
        active: true,
        target: "block",
      }),
      { total: 5, proxied: 0, direct: 0, blocked: 1, unknown: 4 },
    );

    // Modern stale snapshot: all 5 remain unknown (NOT inferred as proxy).
    assert.deepEqual(
      mod.resolveLiveLaneConnectionSplit({
        lane: {
          ...baseLane,
          active_connections: 5,
          proxied_connections: 0,
          direct_connections: 0,
          blocked_connections: 0,
          outbound: null,
          outbound_kind: "unknown",
        },
        active: true,
        target: "proxy",
      }),
      { total: 5, proxied: 0, direct: 0, blocked: 0, unknown: 5 },
    );

    // Legacy payload without split fields falls back to target with unknown: 0.
    assert.deepEqual(
      mod.resolveLiveLaneConnectionSplit({
        lane: { ...baseLane, active_connections: 4 },
        active: true,
        target: "direct",
      }),
      { total: 4, proxied: 0, direct: 4, blocked: 0, unknown: 0 },
    );

    // forceProxied / forceBlocked / forceDirect override live counts.
    assert.deepEqual(
      mod.resolveLiveLaneConnectionSplit({
        lane: { ...baseLane, proxied_connections: 0, direct_connections: 0 },
        active: true,
        target: "proxy",
        forceProxied: true,
      }),
      { total: 10, proxied: 10, direct: 0, blocked: 0, unknown: 0 },
    );
    assert.deepEqual(
      mod.resolveLiveLaneConnectionSplit({
        lane: { ...baseLane, proxied_connections: 8, direct_connections: 2 },
        active: true,
        target: "block",
        forceBlocked: true,
      }),
      { total: 10, proxied: 0, direct: 0, blocked: 10, unknown: 0 },
    );
    assert.deepEqual(
      mod.resolveLiveLaneConnectionSplit({
        lane: { ...baseLane, proxied_connections: 8, direct_connections: 2 },
        active: true,
        target: "direct",
        forceDirect: true,
      }),
      { total: 10, proxied: 0, direct: 10, blocked: 0, unknown: 0 },
    );

    // Inactive held lane returns all zeros.
    assert.deepEqual(
      mod.resolveLiveLaneConnectionSplit({
        lane: { ...baseLane, proxied_connections: 8, direct_connections: 2 },
        active: false,
        target: "proxy",
      }),
      { total: 0, proxied: 0, direct: 0, blocked: 0, unknown: 0 },
    );
  });

  it("DashboardPage renders non-zero proxy/direct dots in live lane subtitles and highlights all active outputs", () => {
    const builtinId = "00000000-0000-4000-8000-6d69686f6d6f";
    const mkRule = (id, name) => ({
      id,
      name,
      enabled: true,
      match_mode: "executable_path",
      pattern: `C:\\${name}.exe`,
      include_children: false,
      kill_switch: false,
      action: { type: "proxy", proxy_id: builtinId },
      mihomo_target: "ProxyGroup",
    });

    const renderDash = (liveApps, rules, isElevated = true) =>
      renderToStaticMarkup(
        React.createElement(mod.DashboardPage, {
          status: makeStatus({
            mihomo: {
              enabled: true,
              running: true,
              config: { enabled: true, mode: "rule", mixed_port_enabled: false, mixed_port: 7890 },
            },
            config: { engine_enabled: true, proxies: [], rules },
            live_apps: liveApps,
          }),
          serviceOffline: false,
          adminUnavailable: false,
          isStartingService: false,
          isElevated,
          protectState: "ok",
          profiles: [],
          proxiesSnapshot: null,
          trafficHistory: [],
          mihomoPending: false,
          locale: "zh-CN",
          exitIpInfo: null,
          exitIpLoading: false,
          exitIpError: null,
          aiExitProbes: null,
          aiProbesLoading: false,
          onRefreshExitIp: () => {},
          t,
          onToggleEngine: () => {},
          onStartDaemon: () => {},
          onSaveMihomoPatch: () => {},
          onSetMihomoMode: () => {},
          onNavigate: () => {},
        }),
      );

    const observed = {
      id: "observed:browser.exe",
      rule_key: "__observed__",
      rule_name: "",
      app_name: "browser.exe",
      exe_path: "",
      kill_switch: false,
      active_connections: 2,
      proxied_connections: 0,
      direct_connections: 0,
      blocked_connections: 0,
      outbound_kind: "unknown",
      upload_bytes: 0,
      download_bytes: 0,
    };
    const pendingHtml = renderDash([observed], []);
    assert.match(pendingHtml, /lane-node is-pending/);
    assert.ok(pendingHtml.includes(t("dash.lanePending")));
    assert.ok(pendingHtml.includes("browser.exe"));
    assert.ok(!renderDash([observed], [], false).includes("browser.exe"));
    assert.match(pendingHtml, /<button[^>]*lane-node is-pending[^>]*aria-disabled="true"/);
    const routedHtml = renderDash(
      [{ ...observed, proxied_connections: 2, outbound_kind: "proxy", outbound: "Node A" }],
      [],
    );
    assert.match(routedHtml, /lane-sub-target">Node A</);
    const sharedHtml = renderDash(
      [{ ...observed, id: "shared", rule_key: "shared", direct_connections: 2, outbound_kind: "direct" }],
      [mkRule("shared", "SharedRule")],
    );
    assert.ok(sharedHtml.includes("SharedRule"));
    assert.ok(!sharedHtml.includes("browser.exe"));
    assert.doesNotMatch(sharedHtml, /<button[^>]*lane-node is-direct[^>]*aria-disabled="true"/);
    const overflowHtml = renderDash(
      Array.from({ length: 6 }, (_, i) => ({ ...observed, id: String(i), app_name: `app${i}.exe` })),
      [],
    );
    assert.match(overflowHtml, /<button[^>]*lane-node-more/);
    assert.ok(overflowHtml.includes("1/2"));
    assert.ok(!overflowHtml.includes("app4.exe"));

    const mixedHtml = renderDash(
      [
        {
          id: "r-mix",
          rule_key: "r-mix",
          rule_name: "MixedApp",
          app_name: "MixedApp",
          exe_path: "C:\\MixedApp.exe",
          kill_switch: false,
          active_connections: 13,
          proxied_connections: 8,
          direct_connections: 4,
          blocked_connections: 1,
          upload_bytes: 100,
          download_bytes: 200,
          outbound: "HK-01",
          outbound_kind: "proxy",
        },
      ],
      [mkRule("r-mix", "MixedApp")],
    );

    assert.ok(mixedHtml.includes('lane-sub-count is-proxy"><span class="lane-sub-dot is-proxy" aria-hidden="true"></span><span class="mono">8</span>'));
    assert.ok(mixedHtml.includes('lane-sub-count is-direct"><span class="lane-sub-dot is-direct" aria-hidden="true"></span><span class="mono">4</span>'));
    assert.ok(mixedHtml.includes('<span class="lane-sub-target">HK-01</span>'));
    assert.ok(!mixedHtml.includes("lane-sub-count is-block"));
    assert.ok(!mixedHtml.includes("lane-out is-proxy is-idle"));
    assert.ok(!mixedHtml.includes("lane-out is-direct is-idle"));
    assert.ok(!mixedHtml.includes("lane-out is-block is-idle"));

    const proxyAndDirectHtml = renderDash(
      [
        {
          id: "r-pd",
          rule_key: "r-pd",
          rule_name: "ProxyDirectApp",
          app_name: "ProxyDirectApp",
          exe_path: "C:\\ProxyDirectApp.exe",
          kill_switch: false,
          active_connections: 12,
          proxied_connections: 8,
          direct_connections: 4,
          blocked_connections: 0,
          upload_bytes: 100,
          download_bytes: 200,
          outbound: "HK-01",
          outbound_kind: "proxy",
        },
      ],
      [mkRule("r-pd", "ProxyDirectApp")],
    );
    assert.ok(!proxyAndDirectHtml.includes("lane-out is-proxy is-idle"));
    assert.ok(!proxyAndDirectHtml.includes("lane-out is-direct is-idle"));
    assert.ok(proxyAndDirectHtml.includes("lane-out is-block is-idle"));

    const pureProxyHtml = renderDash(
      [
        {
          id: "r-prx",
          rule_key: "r-prx",
          rule_name: "ProxyOnly",
          app_name: "ProxyOnly",
          exe_path: "C:\\ProxyOnly.exe",
          kill_switch: false,
          active_connections: 5,
          proxied_connections: 5,
          direct_connections: 0,
          blocked_connections: 0,
          upload_bytes: 50,
          download_bytes: 50,
          outbound: "JP-01",
          outbound_kind: "proxy",
        },
      ],
      [mkRule("r-prx", "ProxyOnly")],
    );
    assert.ok(pureProxyHtml.includes('lane-sub-count is-proxy'));
    assert.ok(!pureProxyHtml.includes('lane-sub-count is-direct'));
    assert.ok(pureProxyHtml.includes('<span class="lane-sub-target">JP-01</span>'));

    const pureDirectHtml = renderDash(
      [
        {
          id: "r-dir",
          rule_key: "r-dir",
          rule_name: "DirectOnly",
          app_name: "DirectOnly",
          exe_path: "C:\\DirectOnly.exe",
          kill_switch: false,
          active_connections: 6,
          proxied_connections: 0,
          direct_connections: 6,
          blocked_connections: 0,
          upload_bytes: 50,
          download_bytes: 50,
          outbound: null,
          outbound_kind: "direct",
        },
      ],
      [mkRule("r-dir", "DirectOnly")],
    );
    assert.ok(!pureDirectHtml.includes('lane-sub-count is-proxy'));
    assert.ok(pureDirectHtml.includes('lane-sub-count is-direct"><span class="lane-sub-dot is-direct" aria-hidden="true"></span><span class="mono">6</span>'));
    assert.ok(pureDirectHtml.includes('<span class="lane-sub-target">直连</span>'));
    assert.ok(!pureDirectHtml.includes("ProxyGroup"));

    const pureBlockHtml = renderDash(
      [
        {
          id: "r-blk",
          rule_key: "r-blk",
          rule_name: "BlockOnly",
          app_name: "BlockOnly",
          exe_path: "C:\\BlockOnly.exe",
          kill_switch: false,
          active_connections: 2,
          proxied_connections: 0,
          direct_connections: 0,
          blocked_connections: 2,
          upload_bytes: 0,
          download_bytes: 0,
          outbound: null,
          outbound_kind: "block",
        },
      ],
      [mkRule("r-blk", "BlockOnly")],
    );
    assert.ok(!pureBlockHtml.includes('lane-sub-count is-proxy'));
    assert.ok(!pureBlockHtml.includes('lane-sub-count is-direct'));
    assert.ok(pureBlockHtml.includes("2 条连接 · 拦截"));

    // Mixed confirmed + unknown renders only confirmed counts (does NOT inflate direct to 2).
    const mixedWithUnknownHtml = renderDash(
      [
        {
          id: "r-mu",
          rule_key: "r-mu",
          rule_name: "MixedUnknown",
          app_name: "MixedUnknown",
          exe_path: "C:\\MixedUnknown.exe",
          kill_switch: false,
          active_connections: 5,
          proxied_connections: 2,
          direct_connections: 1,
          blocked_connections: 1,
          upload_bytes: 10,
          download_bytes: 20,
          outbound: "HK-01",
          outbound_kind: "direct",
        },
      ],
      [mkRule("r-mu", "MixedUnknown")],
    );
    assert.ok(mixedWithUnknownHtml.includes('lane-sub-count is-proxy"><span class="lane-sub-dot is-proxy" aria-hidden="true"></span><span class="mono">2</span>'));
    assert.ok(mixedWithUnknownHtml.includes('lane-sub-count is-direct"><span class="lane-sub-dot is-direct" aria-hidden="true"></span><span class="mono">1</span>'));
    assert.ok(mixedWithUnknownHtml.includes('<span class="lane-sub-target">HK-01</span>'));

    // Blocked + unknown falls back to neutral "5 条连接" (NOT "5 条连接 · 拦截").
    const blockedWithUnknownHtml = renderDash(
      [
        {
          id: "r-bu",
          rule_key: "r-bu",
          rule_name: "BlockUnknown",
          app_name: "BlockUnknown",
          exe_path: "C:\\BlockUnknown.exe",
          kill_switch: false,
          active_connections: 5,
          proxied_connections: 0,
          direct_connections: 0,
          blocked_connections: 1,
          upload_bytes: 0,
          download_bytes: 0,
          outbound: null,
          outbound_kind: "block",
        },
      ],
      [mkRule("r-bu", "BlockUnknown")],
    );
    assert.ok(!blockedWithUnknownHtml.includes("lane-sub-count is-proxy"));
    assert.ok(!blockedWithUnknownHtml.includes("lane-sub-count is-direct"));
    assert.ok(blockedWithUnknownHtml.includes("5 条连接"));
    assert.ok(!blockedWithUnknownHtml.includes("5 条连接 · 拦截"));

    // Stale snapshot (all unknown) renders neutral "5 条连接 · ProxyGroup" without green dot.
    const staleHtml = renderDash(
      [
        {
          id: "r-stale",
          rule_key: "r-stale",
          rule_name: "StaleApp",
          app_name: "StaleApp",
          exe_path: "C:\\StaleApp.exe",
          kill_switch: false,
          active_connections: 5,
          proxied_connections: 0,
          direct_connections: 0,
          blocked_connections: 0,
          upload_bytes: 10,
          download_bytes: 20,
          outbound: null,
          outbound_kind: "unknown",
        },
      ],
      [mkRule("r-stale", "StaleApp")],
    );
    assert.ok(!staleHtml.includes("lane-sub-count is-proxy"));
    assert.ok(!staleHtml.includes("lane-sub-count is-direct"));
    assert.ok(staleHtml.includes("5 条连接 · ProxyGroup"));

    // External custom proxy rule renders confirmed green dot + custom proxy name.
    const customProxyId = "11111111-1111-4111-8111-111111111111";
    const extHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status: makeStatus({
          mihomo: {
            enabled: true,
            running: true,
            config: { enabled: true, mode: "rule", mixed_port_enabled: false, mixed_port: 7890 },
          },
          config: {
            engine_enabled: true,
            proxies: [{ id: customProxyId, name: "MySocks5", protocol: "socks5", host: "127.0.0.1", port: 1080 }],
            rules: [
              {
                id: "r-ext",
                name: "ExtApp",
                enabled: true,
                match_mode: "executable_path",
                pattern: "C:\\ExtApp.exe",
                include_children: false,
                kill_switch: false,
                action: { type: "proxy", proxy_id: customProxyId },
              },
            ],
          },
          live_apps: [
            {
              id: "r-ext",
              rule_key: "r-ext",
              rule_name: "ExtApp",
              app_name: "ExtApp",
              exe_path: "C:\\ExtApp.exe",
              kill_switch: false,
              active_connections: 3,
              proxied_connections: 0,
              direct_connections: 0,
              blocked_connections: 0,
              upload_bytes: 0,
              download_bytes: 0,
              outbound: null,
              outbound_kind: "unknown",
            },
          ],
        }),
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        isElevated: true,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(extHtml.includes('lane-sub-count is-proxy"><span class="lane-sub-dot is-proxy" aria-hidden="true"></span><span class="mono">3</span>'));
    assert.ok(extHtml.includes('<span class="lane-sub-target">MySocks5</span>'));
  });

  it("RulesPage unifies WFP block protection labels and tooltips across outbound and kill switch columns", () => {
    for (const localeKey of ["zh-CN", "zh-TW", "en", "ru"]) {
      const dict = mod.dictionaries?.[localeKey];
      if (dict) {
        for (const k of [
          "rules.blockViaWfpUnsynced",
          "rules.blockViaWfpInactiveTip",
          "rules.killSwitchBlockUnsyncedTip",
        ]) {
          assert.ok(dict[k] && dict[k].trim().length > 0, `missing ${localeKey}:${k}`);
        }
      }
    }

    const renderRules = (statusOverrides, rules) =>
      renderToStaticMarkup(
        React.createElement(mod.RulesPage, {
          status: makeStatus({
            ...statusOverrides,
            config: {
              engine_enabled: true,
              proxies: [],
              rules,
            },
          }),
          serviceOffline: false,
          adminUnavailable: false,
          isElevated: true,
          relaunchingAdmin: false,
          onRelaunchAsAdmin: () => {},
          mihomoProxiesSnap: null,
          openNewRuleSignal: 0,
          onConsumeOpenNewRule: () => {},
          t,
          onRefreshStatus: async () => {},
          ruleCoordinator: {
            isPending: () => false,
            saveFormRule: async () => ({}),
            updateRuleRealtime: async () => {},
            deleteRule: async () => {},
          },
          pendingRuleOps: {},
          onScrollTop: () => {},
          onError: () => {},
        }),
      );

    const rules = [
      {
        id: "b-proc",
        name: "ProcBlock",
        enabled: true,
        match_mode: "process_name",
        pattern: "foo.exe",
        include_children: false,
        kill_switch: true,
        action: { type: "block" },
      },
      {
        id: "b-exe",
        name: "ExeBlock",
        enabled: true,
        match_mode: "executable_path",
        pattern: "C:\\bar.exe",
        include_children: false,
        kill_switch: true,
        action: { type: "block" },
      },
    ];

    const syncedHtml = renderRules(
      { wfp_active: true, persistent_kill_switch_rules: 1, wfp_error: null },
      rules,
    );
    const procRow = syncedHtml.match(/ProcBlock[\s\S]*?<\/tr>/)?.[0] ?? "";
    const exeRow = syncedHtml.match(/ExeBlock[\s\S]*?<\/tr>/)?.[0] ?? "";
    assert.ok(procRow.includes("服务动态拦截"));
    assert.ok(procRow.includes("进程名匹配规则无法写入持久化 WFP，仅在后台服务运行时动态拦截"));
    assert.ok(!procRow.includes("WFP 持久拦截"));
    assert.ok(!procRow.includes("拦截规则始终由 WFP 内核阻断"));
    assert.ok(exeRow.includes("WFP 持久拦截"));
    assert.ok(exeRow.includes("拦截规则始终由 WFP 内核阻断"));

    const unsyncedHtml = renderRules(
      { wfp_active: false, persistent_kill_switch_rules: 0, wfp_error: "sync boom" },
      rules,
    );
    const unsyncedExeRow = unsyncedHtml.match(/ExeBlock[\s\S]*?<\/tr>/)?.[0] ?? "";
    assert.ok(unsyncedExeRow.includes("WFP 同步失败"));
    assert.ok(!unsyncedExeRow.includes("WFP 持久拦截"));
    assert.ok(!unsyncedExeRow.includes("拦截规则始终由 WFP 内核阻断"));
  });

  it("hasBuiltinCoreKillSwitchProtection matches across admin, standard-user, and minimal status", () => {
    const procBlockRule = {
      id: "r-block",
      name: "ProcBlock",
      enabled: true,
      match_mode: "process_name",
      pattern: "blocked.exe",
      include_children: false,
      kill_switch: true,
      action: { type: "block" },
    };
    const coreDownBase = {
      serviceOffline: false,
      isStartingService: false,
      engineEnabled: true,
      driverLoaded: true,
      coreEnabled: true,
      coreRunning: false,
    };

    const adminBlockOnly = makeStatus({
      user_scoped: false,
      persistent_kill_switch_rules: 1,
      kill_switch_rules_count: 1,
      builtin_proxy_kill_switch_rules_count: 0,
      config: { engine_enabled: true, proxies: [], rules: [procBlockRule] },
    });
    const userBlockOnly = makeStatus({
      user_scoped: true,
      persistent_kill_switch_rules: 1,
      kill_switch_rules_count: 1,
      builtin_proxy_kill_switch_rules_count: 0,
      config: { engine_enabled: true, proxies: [], rules: [] },
    });
    const minimalBlockOnly = {
      persistent_kill_switch_rules: 1,
      builtin_proxy_kill_switch_rules_count: 0,
    };

    for (const s of [adminBlockOnly, userBlockOnly]) {
      const hasKs = mod.hasBuiltinCoreKillSwitchProtection(s, null);
      assert.equal(hasKs, false);
      assert.equal(
        mod.resolveProtectState({ ...coreDownBase, hasKillSwitchProtection: hasKs }),
        "core_down",
      );
    }
    assert.equal(
      mod.hasBuiltinCoreKillSwitchProtection(null, minimalBlockOnly),
      false,
    );

    const adminWithProxyKs = makeStatus({
      user_scoped: false,
      builtin_proxy_kill_switch_rules_count: 1,
    });
    const userWithProxyKs = makeStatus({
      user_scoped: true,
      builtin_proxy_kill_switch_rules_count: 1,
    });
    const minimalWithProxyKs = {
      persistent_kill_switch_rules: 1,
      builtin_proxy_kill_switch_rules_count: 1,
    };
    assert.equal(mod.hasBuiltinCoreKillSwitchProtection(adminWithProxyKs, null), true);
    assert.equal(mod.hasBuiltinCoreKillSwitchProtection(userWithProxyKs, null), true);
    assert.equal(mod.hasBuiltinCoreKillSwitchProtection(null, minimalWithProxyKs), true);
  });

  it("orderLanesForDisplay evicts idle held lanes before active lanes", () => {
    // 1 active + 5 idle -> 1 active + 4 idle visible, 0 active overflow
    const mostlyIdle = [
      { id: "idle-1", idle: true },
      { id: "idle-2", idle: true },
      { id: "idle-3", idle: true },
      { id: "idle-4", idle: true },
      { id: "idle-5", idle: true },
      { id: "active-6", idle: false },
    ];
    const r1 = mod.orderLanesForDisplay(mostlyIdle, 5);
    assert.deepEqual(
      r1.visible.map((l) => l.id),
      ["active-6", "idle-1", "idle-2", "idle-3", "idle-4"],
    );
    assert.equal(r1.overflow, 0);

    // 5 active + 1 idle -> all 5 active visible, idle evicted, 0 overflow
    const fiveActiveOneIdle = [
      { id: "idle-1", idle: true },
      { id: "a1", idle: false },
      { id: "a2", idle: false },
      { id: "a3", idle: false },
      { id: "a4", idle: false },
      { id: "a5", idle: false },
    ];
    const r2 = mod.orderLanesForDisplay(fiveActiveOneIdle, 5);
    assert.deepEqual(
      r2.visible.map((l) => l.id),
      ["a1", "a2", "a3", "a4", "a5"],
    );
    assert.equal(r2.overflow, 0);

    // 6 active + 2 idle -> 4 active visible, overflow counts only active (2)
    const sixActiveTwoIdle = [
      { id: "idle-1", idle: true },
      { id: "idle-2", idle: true },
      { id: "a1", idle: false },
      { id: "a2", idle: false },
      { id: "a3", idle: false },
      { id: "a4", idle: false },
      { id: "a5", idle: false },
      { id: "a6", idle: false },
    ];
    const r3 = mod.orderLanesForDisplay(sixActiveTwoIdle, 5);
    assert.deepEqual(
      r3.visible.map((l) => l.id),
      ["a1", "a2", "a3", "a4"],
    );
    assert.equal(r3.overflow, 2);
    const next = mod.orderLanesForDisplay(sixActiveTwoIdle, 5, 1);
    assert.deepEqual(next.visible.map((l) => l.id), ["a5", "a6"]);
    assert.equal(next.pages, 2);
    const reset = mod.orderLanesForDisplay(sixActiveTwoIdle, 5, 2);
    assert.deepEqual(reset.visible, r3.visible);

    // 2 active + 2 idle -> all 4 visible in active-first order, 0 overflow
    const twoTwo = [
      { id: "idle-1", idle: true },
      { id: "a1", idle: false },
      { id: "idle-2", idle: true },
      { id: "a2", idle: false },
    ];
    const r4 = mod.orderLanesForDisplay(twoTwo, 5);
    assert.deepEqual(
      r4.visible.map((l) => l.id),
      ["a1", "a2", "idle-1", "idle-2"],
    );
    assert.equal(r4.overflow, 0);
  });

  it("resolveDirectLaneSubKey maps policy and DNS states accurately", () => {
    // 4 canonical policy × DNS states
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "direct",
        dnsScope: "off",
        dnsFailClosed: false,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSubDefaultLocalDns",
    );
    // controlled_apps still passes unmatched apps and system DNS through directly
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "direct",
        dnsScope: "controlled_apps",
        dnsFailClosed: false,
        dnsIntercepting: true,
      }),
      "dash.laneDirectSubDefaultLocalDns",
    );
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "direct",
        dnsScope: "system_transparent",
        dnsFailClosed: false,
        dnsIntercepting: true,
      }),
      "dash.laneDirectSubDefault",
    );
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "proxy",
        dnsScope: "off",
        dnsFailClosed: false,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSubAllowLocalDns",
    );
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "block",
        dnsScope: "off",
        dnsFailClosed: false,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSubAllowLocalDns",
    );
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "proxy",
        dnsScope: "system_transparent",
        dnsFailClosed: false,
        dnsIntercepting: true,
      }),
      "dash.laneDirectSub",
    );
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "block",
        dnsScope: "controlled_apps",
        dnsFailClosed: false,
        dnsIntercepting: true,
      }),
      "dash.laneDirectSubAllowLocalDns",
    );

    // Strict DNS fail_closed active with WinDivert loaded does not fall back to local DNS
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "direct",
        dnsScope: "system_transparent",
        dnsFailClosed: true,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSubDefault",
    );
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "proxy",
        dnsScope: "system_transparent",
        dnsFailClosed: true,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSub",
    );
    // Built-in core disabled forces effective DNS scope to Off even if fail_closed is saved
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: false,
        defaultPolicyType: "direct",
        dnsScope: "system_transparent",
        dnsFailClosed: true,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSubDefaultLocalDns",
    );
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: false,
        defaultPolicyType: "proxy",
        dnsScope: "system_transparent",
        dnsFailClosed: true,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSubAllowLocalDns",
    );
    // Without WinDivert loaded, fail_closed cannot block, so DNS falls back to local DNS
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: true,
        windivertLoaded: false,
        mihomoEnabled: true,
        defaultPolicyType: "direct",
        dnsScope: "system_transparent",
        dnsFailClosed: true,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSubDefaultLocalDns",
    );

    // Offline and engine paused always use neutral allowlist subtitle
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: true,
        engineEnabled: true,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "direct",
        dnsScope: "off",
        dnsFailClosed: false,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSub",
    );
    assert.equal(
      mod.resolveDirectLaneSubKey({
        serviceOffline: false,
        engineEnabled: false,
        windivertLoaded: true,
        mihomoEnabled: true,
        defaultPolicyType: "direct",
        dnsScope: "off",
        dnsFailClosed: false,
        dnsIntercepting: false,
      }),
      "dash.laneDirectSub",
    );
  });

  it("DashboardPage renders dynamic direct lane subtitle and parity across locales", () => {
    const renderDirect = (overrides = {}, extraProps = {}) => {
      const base = makeStatus();
      const status = {
        ...base,
        ...overrides,
        config: { ...base.config, ...(overrides.config ?? {}) },
        mihomo: {
          ...base.mihomo,
          ...(overrides.mihomo ?? {}),
          config: {
            ...base.mihomo.config,
            ...(overrides.mihomo?.config ?? {}),
          },
        },
        upstream_health: {
          [mod.BUILTIN_MIHOMO_PROXY_ID]: {
            proxy_id: mod.BUILTIN_MIHOMO_PROXY_ID,
            healthy: true,
            latency_ms: 42,
            last_checked_ms: Date.now(),
          },
          ...base.upstream_health,
          ...(overrides.upstream_health ?? {}),
        },
      };
      return renderToStaticMarkup(
        React.createElement(mod.DashboardPage, {
          status,
          serviceOffline: false,
          adminUnavailable: false,
          isStartingService: false,
          protectState: "ok",
          profiles: [],
          proxiesSnapshot: null,
          trafficHistory: [],
          mihomoPending: false,
          locale: "zh-CN",
          exitIpInfo: null,
          exitIpLoading: false,
          exitIpError: null,
          aiExitProbes: null,
          aiProbesLoading: false,
          onRefreshExitIp: () => {},
          t,
          onToggleEngine: () => {},
          onStartDaemon: () => {},
          onSaveMihomoPatch: () => {},
          onSetMihomoMode: () => {},
          onNavigate: () => {},
          ...extraProps,
        }),
      );
    };

    const mihomoWithDns = (
      scope,
      failClosed = false,
      portReady = true,
      enabled = true,
    ) => ({
      enabled,
      running: enabled,
      internal_dns_ready: portReady,
      internal_dns_port: portReady ? 1053 : null,
      config: {
        enabled,
        dns: {
          scope,
          enhanced_mode: "fake_ip",
          block_dot_853: true,
          fail_closed: failClosed,
          default_nameservers: [],
          nameservers: [],
          fallback: [],
          fake_ip_filter: [],
        },
      },
    });

    assert.ok(
      renderDirect({
        active_default_policy: { type: "direct" },
        mihomo: mihomoWithDns("controlled_apps", false, true),
      }).includes("其他应用 · 本地 DNS"),
    );
    assert.ok(
      renderDirect({
        active_default_policy: { type: "direct" },
        mihomo: mihomoWithDns("system_transparent", false, true),
      }).includes("其他应用 · 白名单"),
    );
    assert.ok(
      renderDirect({
        active_default_policy: { type: "proxy" },
        mihomo: mihomoWithDns("controlled_apps", false, true),
      }).includes("白名单 · 本地 DNS"),
    );
    assert.ok(
      renderDirect({
        active_default_policy: { type: "proxy" },
        mihomo: mihomoWithDns("system_transparent", false, true),
      }).includes("局域网 · 白名单"),
    );
    // Regression: built-in core disabled with saved system_transparent + fail_closed still uses local DNS
    assert.ok(
      renderDirect({
        active_default_policy: { type: "direct" },
        mihomo: mihomoWithDns("system_transparent", true, false, false),
      }).includes("其他应用 · 本地 DNS"),
    );
    assert.ok(
      renderDirect({
        active_default_policy: { type: "proxy" },
        mihomo: mihomoWithDns("system_transparent", true, false, false),
      }).includes("白名单 · 本地 DNS"),
    );

    // Check all 4 locales define all 4 keys and zh-CN / zh-TW drop legacy phrasing
    const directKeys = [
      "dash.laneDirectSub",
      "dash.laneDirectSubDefault",
      "dash.laneDirectSubDefaultLocalDns",
      "dash.laneDirectSubAllowLocalDns",
    ];
    for (const loc of ["zh-CN", "zh-TW", "en", "ru"]) {
      for (const key of directKeys) {
        const val = mod.translate(loc, key);
        assert.ok(val && val !== key, `Missing ${key} for ${loc}`);
      }
    }
    assert.ok(!mod.translate("zh-CN", "dash.laneDirectSub").includes("本机网络"));
    assert.ok(!mod.translate("zh-TW", "dash.laneDirectSub").includes("本機網路"));
    assert.equal(
      mod.translate("ru", "dash.laneDirectSubAllowLocalDns"),
      "Белый список · системный DNS",
    );
  });
});

describe("network automation helpers, LAN guard UI states, and i18n parity", () => {
  const t = (k, p) => mod.translate("zh-CN", k, p);

  it("falls back to legacy wifi_rules only when rules is empty", () => {
    const legacy = mod.getEffectiveAutomationRules({
      enabled: true,
      fallback: "keep_current",
      rules: [],
      wifi_rules: [
        { id: "w1", enabled: true, ssid: "Cafe", target_preset_id: mod.DEFAULT_PRESET_ID },
      ],
    });
    assert.equal(legacy.length, 1);
    assert.deepEqual(legacy[0].condition, { type: "wifi_ssid", ssid: "Cafe" });
    assert.equal(legacy[0].trusted_for_lan, false);

    const unified = mod.getEffectiveAutomationRules({
      enabled: true,
      fallback: "keep_current",
      rules: [
        {
          id: "n1",
          enabled: true,
          condition: { type: "default_gateway", gateway: "192.168.1.1" },
          target_preset_id: mod.DEFAULT_PRESET_ID,
          trusted_for_lan: true,
        },
      ],
      wifi_rules: [
        { id: "w1", enabled: true, ssid: "Cafe", target_preset_id: mod.DEFAULT_PRESET_ID },
      ],
    });
    assert.equal(unified.length, 1);
    assert.equal(unified[0].id, "n1");
  });

  it("matches all 6 network trigger condition types accurately", () => {
    const network = {
      wlan_supported: true,
      wlan_state: { type: "connected", ssids: ["Office-5G"] },
      gateways_v4: ["10.20.0.1"],
      adapters: [
        {
          friendly_name: "WireGuard Office",
          description: "WireGuard Tunnel",
          if_type: 53,
          is_vpn_like: true,
          ipv4_cidrs: ["10.20.0.15/24"],
          ipv6_cidrs: ["fd00:1234::5/64"],
          dns_suffix: "vpn.corp.example.com",
        },
      ],
      category_state: {
        type: "resolved",
        categories: ["private", "domain"],
        profiles: [{ name: "Corp", category: "domain" }],
      },
    };

    assert.equal(mod.matchNetworkCondition({ type: "wifi_ssid", ssid: "Office-5G" }, network), true);
    assert.equal(mod.matchNetworkCondition({ type: "wifi_ssid", ssid: "Home" }, network), false);
    assert.equal(mod.matchNetworkCondition({ type: "default_gateway", gateway: "10.20.0.1" }, network), true);
    assert.equal(mod.matchNetworkCondition({ type: "default_gateway", gateway: "192.168.0.1" }, network), false);
    assert.equal(mod.matchNetworkCondition({ type: "local_subnet", cidr: "10.20.0.0/24" }, network), true);
    assert.equal(mod.matchNetworkCondition({ type: "local_subnet", cidr: "10.20.0.15/32" }, network), true);
    assert.equal(mod.matchNetworkCondition({ type: "local_subnet", cidr: "192.168.1.0/24" }, network), false);
    assert.equal(mod.matchNetworkCondition({ type: "local_subnet", cidr: "fd00:1234::/48" }, network), true);
    assert.equal(mod.matchNetworkCondition({ type: "adapter", name: "wireguard", match_mode: "contains" }, network), true);
    assert.equal(mod.matchNetworkCondition({ type: "adapter", name: "wireguard", match_mode: "exact" }, network), false);
    assert.equal(mod.matchNetworkCondition({ type: "adapter", name: "WireGuard Office", match_mode: "exact" }, network), true);
    assert.equal(mod.matchNetworkCondition({ type: "dns_suffix", suffix: "corp.example.com" }, network), true);
    assert.equal(mod.matchNetworkCondition({ type: "dns_suffix", suffix: "other.example.com" }, network), false);
    assert.equal(mod.matchNetworkCondition({ type: "network_category", category: "domain" }, network), true);
    assert.equal(mod.matchNetworkCondition({ type: "network_category", category: "public" }, network), false);

    // Symmetric CIDR overlap (narrow rule /32 matches broader adapter /24) and WSL adapter exclusion
    const wslAndLanNetwork = {
      wlan_supported: true,
      wlan_state: { type: "disconnected" },
      gateways_v4: [],
      adapters: [
        {
          friendly_name: "Ethernet",
          description: "Realtek PCIe",
          if_type: 6,
          is_vpn_like: false,
          ipv4_cidrs: ["192.168.1.0/24"],
          ipv6_cidrs: [],
          dns_suffix: null,
        },
        {
          friendly_name: "vEthernet (WSL (Hyper-V firewall))",
          description: "Hyper-V Virtual Ethernet Adapter",
          if_type: 6,
          is_vpn_like: false,
          ipv4_cidrs: ["172.29.160.1/20"],
          ipv6_cidrs: [],
          dns_suffix: "wsl.internal",
        },
        {
          friendly_name: "v Ethernet (WSLCore)",
          description: "Virtual Adapter",
          if_type: 6,
          is_vpn_like: false,
          ipv4_cidrs: ["172.30.0.1/24"],
          ipv6_cidrs: [],
          dns_suffix: "wslcore.local",
        },
      ],
      category_state: { type: "no_connected_network" },
    };
    assert.equal(
      mod.matchNetworkCondition({ type: "local_subnet", cidr: "192.168.1.10/32" }, wslAndLanNetwork),
      true,
    );
    assert.equal(
      mod.matchNetworkCondition({ type: "local_subnet", cidr: "172.29.160.0/20" }, wslAndLanNetwork),
      false,
    );
    assert.equal(
      mod.matchNetworkCondition({ type: "dns_suffix", suffix: "wsl.internal" }, wslAndLanNetwork),
      false,
    );
    assert.equal(
      mod.matchNetworkCondition({ type: "dns_suffix", suffix: "wslcore.local" }, wslAndLanNetwork),
      false,
    );
    assert.equal(
      mod.matchNetworkCondition({ type: "adapter", name: "WSL", match_mode: "contains" }, wslAndLanNetwork),
      true,
    );
  });

  it("shows LAN Guard clamped badge instead of config drift / firewall warning in RulesPage & DashboardPage", () => {
    const status = makeStatus({
      automation: {
        enabled: false,
        wlan_state: null,
        current_ssids: [],
        last_triggered_rule: "Office LAN",
        lan_guard_enabled: true,
        lan_guard_active: true,
        lan_guard_reason: "public_network",
        has_enabled_wifi_rules: false,
        network_categories: ["public"],
      },
      config: {
        ...makeStatus().config,
        custom_listeners: [
          {
            id: "11111111-1111-4111-8111-111111111111",
            name: "LAN Socks",
            enabled: true,
            protocol: "socks5",
            port: 7901,
            listen_scope: "lan",
            udp: true,
            bypass_lan: true,
            fail_closed: false,
          },
        ],
      },
      mihomo: {
        ...makeStatus().mihomo,
        mixed_port: 7897,
        mixed_listen_addr: "127.0.0.1:7897",
        mixed_firewall_rule_synced: false,
        lan_guard_active: true,
        lan_guard_reason: "public_network",
        config: {
          ...makeStatus().mihomo.config,
          mixed_port_enabled: true,
          mixed_port: 7897,
          mixed_allow_lan: true,
        },
        custom_listeners_runtime: [
          {
            id: "11111111-1111-4111-8111-111111111111",
            listening: true,
            listen_addr: "127.0.0.1:7901",
            target_stale: false,
            blocked_by_fail_closed: false,
            firewall_rule_synced: false,
            lan_suppressed_by_guard: true,
          },
        ],
      },
    });

    const dashHtml = renderToStaticMarkup(
      React.createElement(mod.DashboardPage, {
        status,
        serviceOffline: false,
        adminUnavailable: false,
        isStartingService: false,
        protectState: "ok",
        profiles: [],
        proxiesSnapshot: null,
        trafficHistory: [],
        mihomoPending: false,
        locale: "zh-CN",
        exitIpInfo: null,
        exitIpLoading: false,
        exitIpError: null,
        aiExitProbes: null,
        aiProbesLoading: false,
        onRefreshExitIp: () => {},
        t,
        onToggleEngine: () => {},
        onStartDaemon: () => {},
        onSaveMihomoPatch: () => {},
        onSetMihomoMode: () => {},
        onNavigate: () => {},
      }),
    );
    assert.ok(dashHtml.includes("Office LAN"));
    assert.ok(dashHtml.includes("LAN 防护"));
    assert.ok(dashHtml.includes("已由局域网暴露防护收窄至本机"));

    const rulesHtml = renderToStaticMarkup(
      React.createElement(mod.RulesPage, {
        status,
        rulesSubTab: "inbounds",
        serviceOffline: false,
        adminUnavailable: false,
        isElevated: true,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        mihomoProxiesSnap: null,
        openNewRuleSignal: 0,
        onConsumeOpenNewRule: () => {},
        t,
        onRefreshStatus: async () => {},
        ruleCoordinator: {
          isPending: () => false,
          saveFormRule: async () => ({}),
          updateRuleRealtime: async () => {},
          deleteRule: async () => {},
        },
        pendingRuleOps: {},
        onScrollTop: () => {},
        onError: () => {},
      }),
    );
    assert.ok(rulesHtml.includes("127.0.0.1:7897"));
    assert.ok(rulesHtml.includes("127.0.0.1:7901"));
    assert.ok(rulesHtml.includes("LAN 防护中"));
    assert.ok(!rulesHtml.includes(t("rules.mixedStateDriftListening")));
    assert.ok(!rulesHtml.includes(t("rules.mixedWarnFirewall")));
    assert.ok(!rulesHtml.includes(t("rules.inboundFirewallWarn")));
  });

  it("maintains identical i18n key sets across zh-CN, zh-TW, en, and ru", () => {
    const src = fs.readFileSync(path.join(uiRoot, "src/i18n.ts"), "utf8");
    const extractKeys = (header) => {
      const start = src.indexOf(header);
      assert.ok(start >= 0, `missing section ${header}`);
      const end = src.indexOf("\n};", start);
      const altEnd = src.indexOf("\n} as const;", start);
      const closeIdx =
        end >= 0 && (altEnd < 0 || end < altEnd) ? end : altEnd;
      const body = src.slice(start, closeIdx);
      const keys = [];
      for (const m of body.matchAll(/^\s*"([^"]+)":\s*/gm)) {
        keys.push(m[1]);
      }
      return keys;
    };

    const zhCNKeys = extractKeys("const zhCN = {");
    const zhTWKeys = extractKeys("const zhTW: Record<TranslationKey, string> = {");
    const enKeys = extractKeys("const en: Record<TranslationKey, string> = {");
    const ruKeys = extractKeys("const ru: Record<TranslationKey, string> = {");

    assert.ok(zhCNKeys.length > 500);
    assert.deepEqual(new Set(zhTWKeys), new Set(zhCNKeys));
    assert.deepEqual(new Set(enKeys), new Set(zhCNKeys));
    assert.deepEqual(new Set(ruKeys), new Set(zhCNKeys));
  });

  it("AutomationPage displays LAN Guard apply error banner instead of active/allowing badge", () => {
    const html = renderToStaticMarkup(
      React.createElement(mod.AutomationPage, {
        snapshot: {
          config: {
            enabled: false,
            fallback: "keep_current",
            rules: [],
            lan_guard: { enabled: true, mode: "public_network_only" },
          },
          runtime: {
            wlan_supported: true,
            wlan_state: { type: "disconnected" },
            current_ssids: [],
            lan_guard_active: false,
            lan_guard_reason: null,
            lan_guard_apply_error: "reload PUT /configs returned 500",
            has_enabled_wifi_rules: false,
          },
        },
        presets: [makePreset()],
        locale: "zh-CN",
        serviceOffline: false,
        adminUnavailable: false,
        isElevated: true,
        relaunchingAdmin: false,
        onRelaunchAsAdmin: () => {},
        t,
        onRefreshAutomation: async () => {},
        onSnapshotUpdated: () => {},
        onRefreshStatus: async () => {},
        onError: () => {},
      }),
    );

    assert.ok(html.includes(t("automation.lanGuardStatusApplyError")));
    assert.ok(html.includes(t("automation.lanGuardApplyErrorTitle")));
    assert.ok(html.includes("reload PUT /configs returned 500"));
    assert.ok(!html.includes(t("automation.lanGuardStatusActive")));
    assert.ok(!html.includes(t("automation.lanGuardStatusAllow")));

    const appSrc = fs.readFileSync(path.join(uiRoot, "src/App.tsx"), "utf8");
    const keyBlock = /const automationRuntimeKey =[\s\S]*?: "";/.exec(appSrc);
    assert.ok(keyBlock, "missing automationRuntimeKey in App.tsx");
    assert.ok(keyBlock[0].includes("network_context_revision"));
    assert.ok(keyBlock[0].includes("lan_guard_apply_error"));
  });
});

describe("resolveSidebarAutomationState", () => {
  it("resolves off, active, warn, offline, and snapshot fallback states", () => {
    assert.equal(mod.resolveSidebarAutomationState(null, null, false), "off");
    assert.equal(
      mod.resolveSidebarAutomationState(
        { enabled: true, wlan_state: null, current_ssids: [] },
        null,
        true,
      ),
      "off",
    );
    assert.equal(
      mod.resolveSidebarAutomationState(
        { enabled: false, wlan_state: null, current_ssids: [] },
        {
          config: { enabled: true, fallback: "keep_current", wifi_rules: [] },
          runtime: { wlan_supported: true, current_ssids: [] },
        },
        false,
      ),
      "off",
    );
    assert.equal(
      mod.resolveSidebarAutomationState(
        { enabled: true, wlan_state: { type: "disconnected" }, current_ssids: [] },
        null,
        false,
      ),
      "active",
    );
    assert.equal(
      mod.resolveSidebarAutomationState(
        {
          enabled: true,
          wlan_state: { type: "unavailable", reason: "wifi_permission_required" },
          current_ssids: [],
          has_enabled_wifi_rules: true,
        },
        null,
        false,
      ),
      "warn",
    );
    // Desktop without Wi-Fi using non-Wi-Fi rules stays active
    assert.equal(
      mod.resolveSidebarAutomationState(
        {
          enabled: true,
          wlan_state: { type: "unavailable", reason: "no_wireless_interface" },
          current_ssids: [],
          has_enabled_wifi_rules: false,
        },
        null,
        false,
      ),
      "active",
    );
    // LAN Guard alone activates the sidebar indicator without warning
    assert.equal(
      mod.resolveSidebarAutomationState(
        {
          enabled: false,
          lan_guard_enabled: true,
          lan_guard_active: true,
          lan_guard_reason: "public_network",
          wlan_state: { type: "unavailable", reason: "wifi_permission_required" },
          current_ssids: [],
          has_enabled_wifi_rules: true,
        },
        null,
        false,
      ),
      "active",
    );
    // LAN Guard apply error triggers warn state in both summary and snapshot paths
    assert.equal(
      mod.resolveSidebarAutomationState(
        {
          enabled: false,
          lan_guard_enabled: true,
          lan_guard_active: false,
          lan_guard_apply_error: "mihomo reload failed",
          wlan_state: null,
          current_ssids: [],
        },
        null,
        false,
      ),
      "warn",
    );
    assert.equal(
      mod.resolveSidebarAutomationState(
        null,
        {
          config: {
            enabled: false,
            fallback: "keep_current",
            rules: [],
            lan_guard: { enabled: true, mode: "public_network_only" },
          },
          runtime: {
            wlan_supported: true,
            current_ssids: [],
            lan_guard_active: false,
            lan_guard_apply_error: "mihomo reload failed",
          },
        },
        false,
      ),
      "warn",
    );
    assert.equal(
      mod.resolveSidebarAutomationState(
        {
          enabled: true,
          wlan_state: { type: "connected", ssids: ["Home"] },
          current_ssids: ["Home"],
          last_error: "switch failed",
        },
        null,
        false,
      ),
      "warn",
    );
    assert.equal(
      mod.resolveSidebarAutomationState(
        null,
        {
          config: { enabled: true, fallback: "keep_current", wifi_rules: [] },
          runtime: {
            wlan_supported: true,
            wlan_state: { type: "connected", ssids: ["Office"] },
            current_ssids: ["Office"],
          },
        },
        false,
      ),
      "active",
    );
    // Regression: when summary recovers and omits last_error, do not fall back to stale snapshot error/unavailable state
    assert.equal(
      mod.resolveSidebarAutomationState(
        {
          enabled: true,
          wlan_state: { type: "connected", ssids: ["Office"] },
          current_ssids: ["Office"],
        },
        {
          config: { enabled: true, fallback: "keep_current", wifi_rules: [] },
          runtime: {
            wlan_supported: true,
            wlan_state: { type: "unavailable", reason: "wifi_permission_required" },
            current_ssids: [],
            last_error: "previous failure",
          },
        },
        false,
      ),
      "active",
    );
    // When summary is absent, fall back to snapshot warn state
    assert.equal(
      mod.resolveSidebarAutomationState(
        null,
        {
          config: { enabled: true, fallback: "keep_current", wifi_rules: [] },
          runtime: {
            wlan_supported: true,
            wlan_state: { type: "connected", ssids: ["Office"] },
            current_ssids: ["Office"],
            last_error: "previous failure",
          },
        },
        false,
      ),
      "warn",
    );
  });
});

describe("computeLaneCardPosition", () => {
  it("prefers bottom placement when space fits below, avoiding titlebar clipping", () => {
    const pos = mod.computeLaneCardPosition({
      anchorRect: { left: 260, top: 210, bottom: 254, width: 220, height: 44 },
      cardHeight: 185,
      viewportWidth: 1120,
      viewportHeight: 740,
      safeTop: 46,
    });
    assert.equal(pos.placement, "bottom");
    assert.equal(pos.top, 260);
    assert.equal(pos.left, 260);
    assert.equal(pos.width, 220);
  });

  it("flips to top placement when near bottom viewport edge", () => {
    const pos = mod.computeLaneCardPosition({
      anchorRect: { left: 260, top: 510, bottom: 554, width: 220, height: 44 },
      cardHeight: 185,
      viewportWidth: 1120,
      viewportHeight: 580,
      safeTop: 46,
    });
    assert.equal(pos.placement, "top");
    assert.equal(pos.top, 319);
  });

  it("clamps top to safeTop and never covers the titlebar in tight viewports", () => {
    const pos = mod.computeLaneCardPosition({
      anchorRect: { left: 260, top: 140, bottom: 184, width: 220, height: 44 },
      cardHeight: 260,
      viewportWidth: 900,
      viewportHeight: 320,
      safeTop: 46,
    });
    assert.ok(pos.top >= 46);
  });

  it("clamps width and left within viewport horizontal margins", () => {
    const pos = mod.computeLaneCardPosition({
      anchorRect: { left: 290, top: 100, bottom: 144, width: 320, height: 44 },
      cardHeight: 180,
      viewportWidth: 300,
      viewportHeight: 600,
      safeTop: 46,
    });
    assert.equal(pos.width, 284);
    assert.equal(pos.left, 8);
  });

  it("tracks dynamic vertical shifts when live app count changes", () => {
    const oneApp = mod.computeLaneCardPosition({
      anchorRect: { left: 260, top: 271, bottom: 315, width: 220, height: 44 },
      cardHeight: 185,
      viewportWidth: 1120,
      viewportHeight: 740,
      safeTop: 46,
    });
    assert.equal(oneApp.top, 321);

    const twoApps = mod.computeLaneCardPosition({
      anchorRect: { left: 260, top: 244, bottom: 288, width: 220, height: 44 },
      cardHeight: 185,
      viewportWidth: 1120,
      viewportHeight: 740,
      safeTop: 46,
    });
    assert.equal(twoApps.top, 294);
  });
});

describe("AutomationPage rules table CSS layout", () => {
  const css = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");

  function extractRuleBody(selectorPattern) {
    const match = selectorPattern.exec(css);
    assert.ok(match, `Missing CSS rule matching ${selectorPattern}`);
    return match[1];
  }

  function parsePx(body, prop) {
    const match = new RegExp(`${prop}:\\s*(\\d+(?:\\.\\d+)?)px`).exec(body);
    assert.ok(match, `Missing px value for ${prop} in:\n${body}`);
    return Number(match[1]);
  }

  it("fits all four action buttons inside col-actions without horizontal overflow", () => {
    const iconBtnBody = extractRuleBody(/\.rule-icon-btn\s*\{([^}]*)\}/);
    const actionsCellBody = extractRuleBody(/\.rule-actions-cell\s*\{([^}]*)\}/);
    const colActionsBody = extractRuleBody(
      /\.automation-rules-table\s+th\.col-actions,\s*\.automation-rules-table\s+td\.col-actions\s*\{([^}]*)\}/,
    );

    const btnWidth = parsePx(iconBtnBody, "width");
    const gap = parsePx(actionsCellBody, "gap");
    const colActionsWidth = parsePx(colActionsBody, "width");
    const paddingLeft = parsePx(colActionsBody, "padding-left");
    const paddingRight = parsePx(colActionsBody, "padding-right");

    const requiredContentWidth = 4 * btnWidth + 3 * gap;
    const availableContentWidth = colActionsWidth - paddingLeft - paddingRight;
    assert.ok(
      availableContentWidth >= requiredContentWidth,
      `col-actions content width ${availableContentWidth}px < 4 buttons width ${requiredContentWidth}px`,
    );
  });

  it("fits within minimum window width and guards long cell text", () => {
    const tableBody = extractRuleBody(/\.automation-rules-table\s*\{([^}]*)\}/);
    const colPresetBody = extractRuleBody(
      /\.automation-rules-table\s+th\.col-preset,\s*\.automation-rules-table\s+td\.col-preset\s*\{([^}]*)\}/,
    );
    const colEnabledBody = extractRuleBody(
      /\.automation-rules-table\s+th\.col-enabled,\s*\.automation-rules-table\s+td\.col-enabled\s*\{([^}]*)\}/,
    );
    const colActionsBody = extractRuleBody(
      /\.automation-rules-table\s+th\.col-actions,\s*\.automation-rules-table\s+td\.col-actions\s*\{([^}]*)\}/,
    );

    // MIN_WINDOW_WIDTH (900px) - sidebar (232px) - workspace border (1px) - scrollbar gutter (7px)
    // - @media (max-width: 960px) .workspace-inner horizontal padding (40px) - .table-card border (2px)
    const minWrapWidth = 900 - 232 - 1 - 7 - 40 - 2;
    const minTableWidth = parsePx(tableBody, "min-width");
    const fixedColsWidth =
      parsePx(colPresetBody, "width") +
      parsePx(colEnabledBody, "width") +
      parsePx(colActionsBody, "width");

    assert.ok(
      minTableWidth <= minWrapWidth,
      `min-width ${minTableWidth}px exceeds ${minWrapWidth}px table-wrap width at MIN_WINDOW_WIDTH`,
    );
    assert.ok(
      minTableWidth - fixedColsWidth >= 100,
      `col-ssid gets only ${minTableWidth - fixedColsWidth}px at min-width`,
    );
    assert.ok(
      minWrapWidth - fixedColsWidth >= 180,
      `col-ssid gets only ${minWrapWidth - fixedColsWidth}px at ${minWrapWidth}px wrap width`,
    );

    const ssidNameBody = extractRuleBody(/\.automation-ssid-name\s*\{([^}]*)\}/);
    const ruleNameBody = extractRuleBody(/\.automation-rule-name\s*\{([^}]*)\}/);
    const presetCellBody = extractRuleBody(/\.automation-preset-cell\s*\{([^}]*)\}/);
    const presetBadgeBody = extractRuleBody(/\.automation-preset-cell\s+\.badge\s*\{([^}]*)\}/);

    assert.match(ssidNameBody, /max-width:\s*100%\s*;/);
    assert.match(ruleNameBody, /max-width:\s*100%\s*;/);
    assert.match(presetCellBody, /min-width:\s*0\s*;/);
    assert.match(presetBadgeBody, /max-width:\s*100%\s*;/);
    assert.match(presetBadgeBody, /overflow-wrap:\s*anywhere\s*;/);
  });
});
