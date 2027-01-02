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
let helpers;
let types;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-rule-multi-node-"));
  const helpersOut = path.join(tmpDir, "helpers.cjs");
  const typesOut = path.join(tmpDir, "types.cjs");
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/customProxyGroupHelpers.ts")],
    bundle: true,
    platform: "node",
    format: "cjs",
    outfile: helpersOut,
  });
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/types.ts")],
    bundle: true,
    platform: "node",
    format: "cjs",
    outfile: typesOut,
  });
  helpers = require(helpersOut);
  types = require(typesOut);
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("rule multi-node group helpers", () => {
  it("suggestCustomProxyGroupName sanitizes, deduplicates case-insensitively, guards reserved names, and enforces maxLen", () => {
    const existing = [{ name: "Cursor 节点组" }, { name: "cursor 节点组 2" }];
    assert.equal(
      helpers.suggestCustomProxyGroupName({
        baseName: "Cursor",
        fallbackName: "多节点组",
        suffix: " 节点组",
        existingGroups: existing,
      }),
      "Cursor 节点组 3",
    );

    assert.equal(
      helpers.suggestCustomProxyGroupName({
        baseName: "My, App\nName",
        fallbackName: "Multi-node Group",
        suffix: " Group",
        existingGroups: [],
      }),
      "My App Name Group",
    );

    // Reserved outbound names and antlane- prefix fall back safely
    for (const reserved of ["DIRECT", "global", "REJECT-DROP", "antlane-custom-abc"]) {
      assert.equal(
        helpers.suggestCustomProxyGroupName({
          baseName: reserved,
          fallbackName: "多节点组",
          suffix: " 节点组",
          existingGroups: [],
        }),
        "多节点组",
      );
    }

    // Long names stay within 120 chars even with collision suffix
    const longBase = "A".repeat(130);
    const first = helpers.suggestCustomProxyGroupName({
      baseName: longBase,
      fallbackName: "Group",
      suffix: " 节点组",
      existingGroups: [],
    });
    assert.ok(Array.from(first).length <= 120);
    const second = helpers.suggestCustomProxyGroupName({
      baseName: longBase,
      fallbackName: "Group",
      suffix: " 节点组",
      existingGroups: [{ name: first }],
    });
    assert.ok(Array.from(second).length <= 120);
    assert.notEqual(first.toLowerCase(), second.toLowerCase());
  });

  it("canSeedRuleTargetAsGroupMember allows valid targets and rejects empty, reserved, and custom groups", () => {
    const customNames = new Set(["AI Group", "Backup Pool"]);
    assert.equal(helpers.canSeedRuleTargetAsGroupMember("", customNames), false);
    assert.equal(helpers.canSeedRuleTargetAsGroupMember("   ", customNames), false);
    assert.equal(helpers.canSeedRuleTargetAsGroupMember("DIRECT", customNames), false);
    assert.equal(helpers.canSeedRuleTargetAsGroupMember("reject", customNames), false);
    assert.equal(helpers.canSeedRuleTargetAsGroupMember("GLOBAL", customNames), false);
    assert.equal(helpers.canSeedRuleTargetAsGroupMember("ai group", customNames), false);

    assert.equal(helpers.canSeedRuleTargetAsGroupMember("HK-01", customNames), true);
    assert.equal(
      helpers.canSeedRuleTargetAsGroupMember(
        types.customProxyMihomoName("11111111-1111-4111-8111-111111111111"),
        customNames,
      ),
      true,
    );
    assert.equal(
      helpers.canSeedRuleTargetAsGroupMember(
        types.crossProfileNodeMihomoName("22222222-2222-4222-8222-222222222222", "JP-01"),
        customNames,
      ),
      true,
    );
    assert.equal(helpers.canSeedRuleTargetAsGroupMember("Proxy", customNames), true);
  });

  it("collectCustomProxyGroupReferenceInfo counts all references and excludes current rule from otherCount", () => {
    const info = helpers.collectCustomProxyGroupReferenceInfo({
      groupName: "AI Pool",
      excludeRuleId: "rule-a",
      excludeGroupId: "group-ai",
      config: {
        default_app_policy: { type: "proxy", mihomo_target: "ai pool" },
        rules: [
          {
            id: "rule-a",
            name: "Cursor",
            enabled: true,
            match_mode: "executable_path",
            pattern: "cursor.exe",
            include_children: true,
            kill_switch: false,
            action: { type: "proxy", proxy_id: types.BUILTIN_MIHOMO_PROXY_ID },
            mihomo_target: "AI Pool",
            split_lanes: [
              {
                id: "lane-1",
                name: "docs",
                enabled: true,
                criteria: { combine_mode: "any" },
                target: { type: "proxy", mihomo_target: "AI Pool" },
              },
            ],
          },
          {
            id: "rule-b",
            name: "Claude",
            enabled: true,
            match_mode: "executable_path",
            pattern: "claude.exe",
            include_children: true,
            kill_switch: false,
            action: { type: "proxy", proxy_id: types.BUILTIN_MIHOMO_PROXY_ID },
            mihomo_target: "AI Pool",
            exit_guard: {
              enabled: true,
              action: { type: "failover", fallback_target: "ai pool" },
            },
          },
        ],
        proxies: [
          {
            id: "p1",
            name: "Res",
            protocol: "socks5",
            host: "1.2.3.4",
            port: 1080,
            udp_enabled: true,
            dialer_proxy: "AI Pool",
          },
        ],
        custom_proxy_groups: [
          { id: "group-ai", name: "AI Pool", group_type: "fallback", members: ["AI Pool"] },
          { id: "group-b", name: "Wrapper", group_type: "select", members: ["ai pool"] },
        ],
        custom_listeners: [
          {
            id: "l1",
            name: "Mixed",
            enabled: true,
            protocol: "mixed",
            port: 9000,
            listen_scope: "loopback",
            udp: true,
            bypass_lan: true,
            fail_closed: false,
            target_override: "AI Pool",
          },
        ],
        wsl_proxy: {
          enabled: false,
          mode: "port",
          port_enabled: true,
          port: 7898,
          allow_quic: false,
          target_override: "AI Pool",
        },
        system_updater: {
          enabled: false,
          target_override: "AI Pool",
        },
      },
      mihomoCustomRules: ["DOMAIN-SUFFIX,openai.com,AI Pool,no-resolve"],
    });

    assert.equal(info.referencedByCurrentRule, true);
    // 1 default + 2 rule-a + 2 rule-b + 1 proxy + 1 other group + 1 enabled listener + 1 wsl + 1 updater + 1 custom rule = 11
    assert.equal(info.totalCount, 11);
    assert.equal(info.otherCount, 9);
    assert.equal(info.otherPresetCount, 0);

    // Disabled custom listener must NOT be counted in fallback mode
    const disabledListenerInfo = helpers.collectCustomProxyGroupReferenceInfo({
      groupName: "AI Pool",
      config: {
        custom_listeners: [
          {
            id: "l-off",
            name: "Off",
            enabled: false,
            protocol: "mixed",
            port: 9001,
            listen_scope: "loopback",
            udp: true,
            bypass_lan: true,
            fail_closed: false,
            target_override: "AI Pool",
          },
        ],
      },
    });
    assert.equal(disabledListenerInfo.totalCount, 0);
    assert.equal(disabledListenerInfo.otherCount, 0);

    // Authoritative backendRefs include cross-preset references and subtract current rule refs
    const backendInfo = helpers.collectCustomProxyGroupReferenceInfo({
      groupId: "GROUP-AI",
      groupName: "AI Pool",
      excludeRuleId: "RULE-A",
      backendRefs: {
        "group-ai": {
          total_count: 4,
          other_preset_count: 2,
          active_rule_ref_counts: { "rule-a": 1, "rule-b": 1 },
        },
      },
    });
    assert.equal(backendInfo.totalCount, 4);
    assert.equal(backendInfo.otherCount, 3);
    assert.equal(backendInfo.otherPresetCount, 2);
    assert.equal(backendInfo.referencedByCurrentRule, true);
  });

  it("collectCustomProxyGroupReservedNames detects live groups (incl. hidden), nodes, and stopped-core profile nodes", () => {
    const activeId = "11111111-1111-4111-8111-111111111111";
    const reserved = helpers.collectCustomProxyGroupReservedNames({
      customProxyGroups: [
        { id: "g-self", name: "Self", group_type: "fallback", members: [] },
        { id: "g-live", name: "MyCustom", group_type: "select", members: [] },
        { id: "g-broken", name: "Cursor Group", group_type: "select", members: [] },
      ],
      customGroupStatuses: [
        { id: "g-broken", state: "broken", reason: "collision", missing_members: [] },
      ],
      excludeGroupId: "g-self",
      activeProfileId: activeId,
      mihomoProxiesSnap: {
        mode: "rule",
        groups: [
          { name: "MyCustom", group_type: "Selector", now: "HK-01", all: [], udp: true, hidden: false },
          { name: "Cursor Group", group_type: "Selector", now: "HK-01", all: [], udp: true, hidden: false },
          { name: "HiddenSubGroup", group_type: "Selector", now: "HK-01", all: [], udp: true, hidden: true },
        ],
        nodes: {
          "HK-01": { name: "HK-01", proxy_type: "ss", udp: true },
        },
        bindable_nodes: ["HK-01"],
      },
      profileBindableNodes: [
        {
          profile_id: activeId,
          profile_name: "Active Sub",
          nodes: [{ name: "CachedNode", proxy_type: "vless" }],
        },
      ],
    });

    assert.equal(reserved.customGroupNamesCi.has("self"), false);
    assert.equal(reserved.customGroupNamesCi.has("mycustom"), true);
    assert.equal(reserved.subscriptionNamesCi.has("mycustom"), false);
    // Broken custom group must NOT mask real subscription group of same name
    assert.equal(reserved.subscriptionNamesCi.has("cursor group"), true);
    assert.equal(reserved.subscriptionNamesCi.has("hiddensubgroup"), true);
    assert.equal(reserved.subscriptionNamesCi.has("hk-01"), true);
    assert.equal(reserved.subscriptionNamesCi.has("cachednode"), true);

    assert.equal(
      helpers.suggestCustomProxyGroupName({
        baseName: "Cursor",
        fallbackName: "Multi-node Group",
        suffix: " Group",
        existingGroups: [],
        reservedNames: reserved.allTakenNamesCi,
      }),
      "Cursor Group 2",
    );
  });

  it("buildCustomGroupMemberCatalog retains active-profile pinned entries when multi-profile or selected", () => {
    const activeId = "11111111-1111-4111-8111-111111111111";
    const otherId = "22222222-2222-4222-8222-222222222222";
    const pinnedActiveHk = types.crossProfileNodeMihomoName(activeId, "HK-01");

    const catalog = helpers.buildCustomGroupMemberCatalog({
      proxies: [],
      customProxyGroups: [],
      activeProfileId: activeId,
      activeProfileLabel: "Active",
      activePinnedTag: "Pinned",
      dedicatedGroupLabel: "Dedicated",
      groupsGroupLabel: "Groups",
      allFilterLabel: "All",
      selectedMembers: [pinnedActiveHk],
      mihomoProxiesSnap: {
        mode: "rule",
        bindable_nodes: ["HK-01"],
        nodes: { "HK-01": { name: "HK-01", proxy_type: "ss", udp: true, delay_ms: 40 } },
        groups: [],
      },
      profileBindableNodes: [
        {
          profile_id: activeId,
          profile_name: "Sub A",
          nodes: [{ name: "HK-01", proxy_type: "ss" }],
        },
        {
          profile_id: otherId,
          profile_name: "Sub B",
          nodes: [{ name: "JP-01", proxy_type: "vless" }],
        },
      ],
    });

    const rawActive = catalog.items.find((i) => i.value === "HK-01");
    const pinnedActive = catalog.items.find((i) => i.value === pinnedActiveHk);
    assert.ok(rawActive, "follow-active raw node must be present");
    assert.equal(rawActive.isPinned, false);
    assert.ok(pinnedActive, "explicit pinned active-profile node must remain selectable & checkable");
    assert.equal(pinnedActive.isPinned, true);
    assert.equal(pinnedActive.sourceLabel, "Sub A · Pinned");
    assert.equal(pinnedActive.delayMs, 40);

    // Single-profile sticky mode keeps pinned active-profile entries visible even after deselecting the last pinned member
    const stickySingle = helpers.buildCustomGroupMemberCatalog({
      proxies: [],
      customProxyGroups: [],
      activeProfileId: activeId,
      activeProfileLabel: "Active",
      activePinnedTag: "Pinned",
      dedicatedGroupLabel: "Dedicated",
      groupsGroupLabel: "Groups",
      allFilterLabel: "All",
      selectedMembers: [],
      keepActivePinnedEntries: true,
      mihomoProxiesSnap: {
        mode: "rule",
        bindable_nodes: ["HK-01", "HK-02"],
        nodes: {
          "HK-01": { name: "HK-01", proxy_type: "ss", udp: true },
          "HK-02": { name: "HK-02", proxy_type: "ss", udp: true },
        },
        groups: [],
      },
      profileBindableNodes: [
        {
          profile_id: activeId,
          profile_name: "Sub A",
          nodes: [
            { name: "HK-01", proxy_type: "ss" },
            { name: "HK-02", proxy_type: "ss" },
          ],
        },
      ],
    });
    const pinnedHk02 = types.crossProfileNodeMihomoName(activeId, "HK-02");
    assert.ok(
      stickySingle.items.some((i) => i.value === pinnedHk02 && i.isPinned === true),
      "pinned entries must stay available after unchecking the last pinned node in single-profile mode",
    );
  });

  it("formatCustomProxyGroupCountSummary reports provider-only dynamic groups without 0 nodes", () => {
    const t = (key, vars) => `${key}:${JSON.stringify(vars)}`;
    const providerOnly = helpers.formatCustomProxyGroupCountSummary({
      group: { members: [], sources: [{ profile_id: null }] },
      runtimeStatus: { expanded_member_count: 0, expanded_provider_count: 2 },
      t,
    });
    assert.ok(providerOnly.includes("expandedProviderCount"));
    assert.ok(!providerOnly.includes("expandedCount"));

    const mixed = helpers.formatCustomProxyGroupCountSummary({
      group: { members: ["HK-01"], sources: [{ profile_id: null }] },
      runtimeStatus: { expanded_member_count: 3, expanded_provider_count: 2 },
      t,
    });
    assert.ok(mixed.includes("expandedNodeAndProviderCount"));

    const staticOnly = helpers.formatCustomProxyGroupCountSummary({
      group: { members: ["HK-01", "JP-01"], sources: [] },
      runtimeStatus: null,
      t,
    });
    assert.ok(staticOnly.includes("memberCount"));
  });

  it("buildCustomGroupMemberCatalog deduplicates cross-profile entries and omits empty filters", () => {
    const activeId = "11111111-1111-4111-8111-111111111111";
    const otherId = "22222222-2222-4222-8222-222222222222";
    const dedicatedId = "33333333-3333-4333-8333-333333333333";

    const catalog = helpers.buildCustomGroupMemberCatalog({
      proxies: [
        {
          id: dedicatedId,
          name: "Home SOCKS5",
          protocol: "socks5",
          host: "127.0.0.1",
          port: 1080,
          udp_enabled: true,
        },
      ],
      customProxyGroups: [
        { id: "g-self", name: "Self", group_type: "fallback", members: [] },
        { id: "g-other", name: "HK Pool", group_type: "url_test", members: [] },
      ],
      excludeGroupId: "g-self",
      excludeGroupName: "Self",
      activeProfileId: activeId,
      activeProfileLabel: "Active",
      dedicatedGroupLabel: "Dedicated",
      groupsGroupLabel: "Groups",
      allFilterLabel: "All",
      mihomoProxiesSnap: {
        mode: "rule",
        bindable_nodes: ["HK-01", "HK-01", types.customProxyMihomoName(dedicatedId)],
        nodes: {
          "HK-01": { name: "HK-01", proxy_type: "ss", udp: true, delay_ms: 42 },
        },
        groups: [
          { name: "GLOBAL", group_type: "Selector", now: "HK-01", all: [], udp: true, hidden: false },
          { name: "HK Pool", group_type: "URLTest", now: "HK-01", all: [], udp: true, hidden: false },
          { name: "Auto", group_type: "URLTest", now: "HK-01", all: [], udp: true, hidden: false },
        ],
      },
      profileBindableNodes: [
        {
          profile_id: activeId,
          profile_name: "Active Sub",
          nodes: [{ name: "HK-01", proxy_type: "ss" }],
        },
        {
          profile_id: otherId,
          profile_name: "Backup Sub",
          nodes: [{ name: "JP-01", proxy_type: "vless" }],
        },
      ],
    });

    assert.equal(catalog.items.length, 6);
    assert.deepEqual(
      catalog.filters.map((f) => [f.key, f.count]),
      [
        ["all", 6],
        ["active", 1],
        [`profile:${activeId}`, 1],
        [`profile:${otherId}`, 1],
        ["dedicated", 1],
        ["groups", 2],
      ],
    );
    const activeItem = catalog.items.find((i) => i.value === "HK-01");
    assert.equal(activeItem.delayMs, 42);
    const xpItem = catalog.items.find((i) => i.sourceKey === `profile:${otherId}`);
    assert.equal(xpItem.value, types.crossProfileNodeMihomoName(otherId, "JP-01"));
  });
});

describe("rule multi-node group integration and i18n checks", () => {
  it("defines all new customGroups and rules keys symmetrically across all 4 locales", () => {
    const i18nSrc = fs.readFileSync(path.join(uiRoot, "src/i18n.ts"), "utf8");
    const keys = [
      "customGroups.quickCreateTitle",
      "customGroups.quickCreateSubtitle",
      "customGroups.createAndSelectBtn",
      "customGroups.sourceFilterAll",
      "customGroups.selectedMembersLabel",
      "customGroups.clearSelectedMembers",
      "customGroups.advancedSectionTitle",
      "customGroups.sharedEditNotice",
      "customGroups.referencedRenameLockedHint",
      "customGroups.duplicateAsNewBtn",
      "customGroups.duplicateModeNotice",
      "customGroups.duplicateNameErr",
      "customGroups.nameConflictSubscriptionErr",
      "customGroups.sharedEditNoticeWithPresets",
      "customGroups.sourcePinnedTag",
      "rules.multiNodeBtn",
      "rules.multiNodeBtnTip",
      "rules.customGroupDefaultSuffix",
      "rules.customGroupFallbackName",
      "rules.customGroupBatchFallbackName",
      "rules.customGroupSharedBadge",
      "rules.editGroupNodesBtn",
    ];
    for (const key of keys) {
      const matches = i18nSrc.match(new RegExp(`"${key.replace(/\./g, "\\.")}":`, "g")) ?? [];
      assert.equal(matches.length, 4, `expected ${key} in all 4 locales, found ${matches.length}`);
    }
  });

  it("wires CustomProxyGroupModal into both RulesPage and ProxiesPage with safe Escape stacking", () => {
    const rulesSrc = fs.readFileSync(path.join(uiRoot, "src/pages/RulesPage.tsx"), "utf8");
    const proxiesSrc = fs.readFileSync(path.join(uiRoot, "src/pages/ProxiesPage.tsx"), "utf8");
    const appSrc = fs.readFileSync(path.join(uiRoot, "src/App.tsx"), "utf8");

    assert.match(rulesSrc, /preventClose=\{[\s\S]*?customGroupModalOpen[\s\S]*?\}/);
    assert.ok(rulesSrc.includes("{customGroupModalOpen && ("));
    assert.ok(rulesSrc.includes("<CustomProxyGroupModal"));
    assert.ok(rulesSrc.includes('t("rules.multiNodeBtn")'));
    assert.ok(proxiesSrc.includes("{customGroupModalOpen && ("));
    assert.ok(proxiesSrc.includes("<CustomProxyGroupModal"));
    assert.ok(!proxiesSrc.includes('className="custom-group-form"'));
    const modalSrc = fs.readFileSync(path.join(uiRoot, "src/components/CustomProxyGroupModal.tsx"), "utf8");
    assert.ok(modalSrc.includes("if (!open) {\n    return null;\n  }") || modalSrc.includes("if (!open) {\r\n    return null;\r\n  }"));
    assert.ok(modalSrc.includes("keepActivePinnedEntries: stickyActivePinned"));
    const dupStart = modalSrc.indexOf("const handleDuplicateAsNew =");
    const dupEnd = modalSrc.indexOf("const parsedIntervalNum =", dupStart);
    assert.ok(dupStart > -1 && dupEnd > dupStart);
    const dupBlock = modalSrc.slice(dupStart, dupEnd);
    assert.ok(dupBlock.includes("setDuplicatingAsNew(true)"));
    assert.ok(!dupBlock.includes("api.saveCustomProxyGroup"));

    const rulesTagStart = appSrc.indexOf("<RulesPage");
    const rulesTagEnd = appSrc.indexOf("/>", rulesTagStart);
    assert.ok(rulesTagStart > -1 && rulesTagEnd > rulesTagStart);
    const rulesTag = appSrc.slice(rulesTagStart, rulesTagEnd);
    assert.ok(rulesTag.includes("onRefreshMihomoProxies={refreshMihomoProxies}"));
    assert.ok(rulesTag.includes("onProxyMutated={invalidateExitIpCache}"));
  });

  it("keeps new modal and rule trigger styles strictly rounded-rectangle (no 999px pills)", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");
    const start = css.indexOf(".rule-target-label-row");
    assert.ok(start > -1, "expected .rule-target-label-row CSS section");
    const section = css.slice(start);
    assert.ok(!section.includes("999px") && !section.includes("9999px"));
    assert.ok(section.includes(".custom-group-adv-body"));
  });
});
