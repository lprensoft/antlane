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
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-cpg-src-test-"));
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

describe("custom proxy group dynamic sources helpers", () => {
  it("compiles RE2 inline (?i) patterns for JS preview and catches invalid regex", () => {
    const ok = helpers.compilePreviewRegex("(?i)香港|hong ?kong|(^|[^a-z])hkg?([^a-z]|$)");
    assert.equal(ok.error, null);
    assert.ok(ok.regex instanceof RegExp);
    assert.equal(ok.regex.test("🇭🇰 HK-01"), true);
    assert.equal(ok.regex.test("HongKong BGP"), true);
    assert.equal(ok.regex.test("JP Tokyo 01"), false);

    const bad = helpers.compilePreviewRegex("(unclosed[");
    assert.equal(bad.regex, null);
    assert.ok(typeof bad.error === "string" && bad.error.length > 0);
  });

  it("provides all 9 region/attribute presets with valid RE2 patterns", () => {
    assert.equal(helpers.REGION_FILTER_PRESETS.length, 9);
    const ids = helpers.REGION_FILTER_PRESETS.map((p) => p.id);
    assert.deepEqual(ids, ["hk", "tw", "jp", "sg", "us", "uk", "de", "kr", "residential"]);

    const sampleChecks = {
      hk: ["🇭🇰 香港 01", "HKG-IEPL"],
      tw: ["🇹🇼 台湾 BGP", "TW-Taipei"],
      jp: ["🇯🇵 日本 东京", "Osaka-01"],
      sg: ["🇸🇬 狮城 01", "SGP-Direct"],
      us: ["🇺🇸 美国 美西", "USA-LAX"],
      uk: ["🇬🇧 英国 伦敦", "GBR-01"],
      de: ["🇩🇪 德国 法兰克福", "DEU-02"],
      kr: ["🇰🇷 韩国 首尔", "KOR-01"],
      residential: ["US 双ISP 住宅", "Home IP Residential"],
    };
    for (const preset of helpers.REGION_FILTER_PRESETS) {
      const compiled = helpers.compilePreviewRegex(preset.pattern);
      assert.equal(compiled.error, null, `preset ${preset.id} failed to compile`);
      for (const sample of sampleChecks[preset.id]) {
        assert.equal(
          compiled.regex.test(sample),
          true,
          `preset ${preset.id} should match ${sample}`,
        );
      }
    }
  });

  it("merges multiple region presets without duplicating (?i) or bodies", () => {
    const hk = helpers.REGION_FILTER_PRESETS.find((p) => p.id === "hk").pattern;
    const jp = helpers.REGION_FILTER_PRESETS.find((p) => p.id === "jp").pattern;
    const merged = helpers.mergeIncludeFilterPreset(hk, jp);
    assert.equal(merged.match(/\(\?i\)/g)?.length ?? 0, 1);
    assert.equal(helpers.mergeIncludeFilterPreset(merged, jp), merged);
    const compiled = helpers.compilePreviewRegex(merged);
    assert.equal(compiled.error, null);
    assert.equal(compiled.regex.test("HK-01"), true);
    assert.equal(compiled.regex.test("Tokyo-01"), true);
    assert.equal(compiled.regex.test("US-01"), false);
  });

  it("previews active + multi-subscription nodes without collision and deduplicates static members", () => {
    const subA = "11111111-1111-4111-8111-111111111111";
    const subB = "22222222-2222-4222-8222-222222222222";
    const preview = helpers.previewDynamicSources({
      sources: [
        {
          profile_id: null,
          include_filter: "(?i)香港|hk",
          exclude_filter: helpers.DEFAULT_EXCLUDE_INFO_FILTER,
        },
        {
          profile_id: subA,
          include_filter: "(?i)香港|hk",
          exclude_filter: helpers.DEFAULT_EXCLUDE_INFO_FILTER,
        },
        {
          profile_id: subB,
          include_filter: "(?i)香港|hk",
          exclude_filter: helpers.DEFAULT_EXCLUDE_INFO_FILTER,
        },
      ],
      staticMembers: ["HK-Active-01"],
      activeProfileId: subA,
      activeProfileLabel: "当前激活订阅",
      profiles: [
        { id: subA, name: "订阅A" },
        { id: subB, name: "订阅B" },
      ],
      mihomoProxiesSnap: {
        bindable_nodes: ["HK-Active-01", "香港 流量剩余 50G", "JP-01"],
        groups: [],
        nodes: {},
      },
      profileBindableNodes: [
        {
          profile_id: subA,
          profile_name: "订阅A",
          nodes: [
            { name: "🇭🇰 香港 01", proxy_type: "ss" },
            { name: "官网-香港说明", proxy_type: "ss" },
          ],
        },
        {
          profile_id: subB,
          profile_name: "订阅B",
          nodes: [
            { name: "🇭🇰 香港 01", proxy_type: "vmess" },
            { name: "US-01", proxy_type: "vmess" },
          ],
        },
      ],
    });

    assert.equal(preview.hasErrors, false);
    assert.equal(preview.truncated, false);
    assert.equal(preview.rawDynamicMatchCount, 3);
    // static "HK-Active-01" overlaps with active dynamic "HK-Active-01", so only 2 dynamic nodes are newly added
    assert.equal(preview.totalUniqueDynamic, 2);
    assert.equal(preview.totalUniqueCombined, 3);
    assert.deepEqual(preview.combinedDisplayNodes, [
      "订阅A / 🇭🇰 香港 01",
      "订阅B / 🇭🇰 香港 01",
    ]);
  });

  it("enforces 256-member truncation cap and flags missing profiles or regex errors", () => {
    const manyNodes = Array.from({ length: 270 }, (_, i) => ({
      name: `HK-${i}`,
      proxy_type: "ss",
    }));
    const subId = "33333333-3333-4333-8333-333333333333";
    const missingId = "44444444-4444-4444-8444-444444444444";
    const overlapXp = types.crossProfileNodeMihomoName(subId, "HK-0");
    const preview = helpers.previewDynamicSources({
      sources: [
        { profile_id: subId, include_filter: "^HK-", exclude_filter: null },
        { profile_id: missingId, include_filter: null, exclude_filter: null },
        { profile_id: subId, include_filter: "[bad", exclude_filter: null },
      ],
      staticMembers: [overlapXp],
      activeProfileId: null,
      activeProfileLabel: "当前激活订阅",
      profileBindableNodes: [
        { profile_id: subId, profile_name: "大订阅", nodes: manyNodes },
      ],
      mihomoProxiesSnap: null,
      profiles: [{ id: subId, name: "大订阅" }],
    });
    assert.equal(preview.truncated, true);
    assert.equal(preview.totalUniqueCombined, 256);
    assert.equal(preview.totalUniqueDynamic, 255);
    assert.equal(preview.rawDynamicMatchCount, 270);
    assert.equal(preview.combinedDisplayNodes.length, 255);
    assert.equal(preview.combinedDisplayNodes.includes("大订阅 / HK-0"), false);
    assert.equal(preview.perSource[1].missingProfile, true);
    assert.equal(preview.hasErrors, true);
    assert.ok(preview.perSource[2].includeError);
  });

  it("builds dedicated custom proxy group optgroup options with dedup nameSet", () => {
    const { options, nameSet } = helpers.buildCustomProxyGroupOptions(
      [
        { id: "1", name: "香港汇总", group_type: "url_test", members: [] },
        { id: "2", name: "香港汇总", group_type: "select", members: [] },
        { id: "3", name: "美国手选", group_type: "select", members: [] },
      ],
      "自定义代理组",
      [{ name: "香港汇总", now: "HK-01", group_type: "url-test" }],
    );
    assert.equal(options.length, 2);
    assert.deepEqual(options[0], {
      value: "香港汇总",
      group: "自定义代理组",
      label: "香港汇总 (HK-01)",
    });
    assert.deepEqual(options[1], {
      value: "美国手选",
      group: "自定义代理组",
      label: "美国手选 (select)",
    });
    assert.equal(nameSet.has("香港汇总"), true);
    assert.equal(nameSet.has("美国手选"), true);
  });

  it("keeps cross-profile nodes visible and formatted inside MihomoProxiesPanel custom groups", () => {
    const panelSrc = fs.readFileSync(
      path.join(uiRoot, "src/components/MihomoProxiesPanel.tsx"),
      "utf8",
    );
    assert.match(panelSrc, /formatCrossProfileTargetDisplay\(memberName, profiles\)/);
    assert.match(panelSrc, /customGroupNameSet\.has\(group\.name\)/);
    assert.match(panelSrc, /isCustomGroup\s*\?\s*\[\.\.\.group\.all\]\s*:\s*group\.all\.filter\(\(m\) => !isCrossProfileMihomoName\(m\)\)/);
    assert.match(panelSrc, /resolveDisplayNodeName\(group\.now\)/);

    const subB = "22222222-2222-4222-8222-222222222222";
    const xp = types.crossProfileNodeMihomoName(subB, "🇭🇰 香港 01");
    assert.equal(
      types.formatCrossProfileTargetDisplay(xp, [{ id: subB, name: "订阅B" }]),
      "订阅B / 🇭🇰 香港 01",
    );
  });

  it("enables unicode flag in offline fallback preview regex for \\p{...} classes", () => {
    const han = helpers.compilePreviewRegex("(?i)\\p{Han}");
    assert.equal(han.error, null);
    assert.ok(han.regex instanceof RegExp);
    assert.equal(han.regex.unicode, true);
    assert.equal(han.regex.test("香港-01"), true);
    assert.equal(han.regex.test("US-01"), false);
  });

  it("invalidates authoritative backend preview immediately on regex, profile, or node-list changes", () => {
    const base = {
      members: ["Static-1"],
      sources: [{ profile_id: null, include_filter: "(unclosed", exclude_filter: null }],
      activeProfileId: "sub-a",
      activeProfileUpdatedAtMs: 1000,
      runtimeConfigGeneration: 1,
      profileBindableNodes: [
        { profile_id: "sub-a", profile_name: "A", nodes: [{ name: "HK-1", proxy_type: "ss" }] },
      ],
      activeBindableNodes: ["HK-1"],
    };
    const errKey = helpers.buildSourcesPreviewCacheKey(base);
    const cachedErr = {
      key: errKey,
      data: {
        per_source: [],
        total_dynamic_count: 0,
        raw_dynamic_match_count: 0,
        total_combined_count: 1,
        truncated: false,
        has_errors: true,
        all_dynamic_nodes: [],
      },
    };
    assert.equal(helpers.resolveAuthoritativeBackendPreview(cachedErr, errKey)?.has_errors, true);

    // Fixing invalid regex immediately invalidates previous error result during debounce / in-flight IPC
    const fixedKey = helpers.buildSourcesPreviewCacheKey({
      ...base,
      sources: [{ profile_id: null, include_filter: "HK", exclude_filter: null }],
    });
    assert.notEqual(fixedKey, errKey);
    assert.equal(helpers.resolveAuthoritativeBackendPreview(cachedErr, fixedKey), null);

    // Switching active profile or updating bindable nodes invalidates cache key
    const switchedKey = helpers.buildSourcesPreviewCacheKey({
      ...base,
      activeProfileId: "sub-b",
    });
    assert.notEqual(switchedKey, errKey);
    assert.equal(helpers.resolveAuthoritativeBackendPreview(cachedErr, switchedKey), null);

    const nodesUpdatedKey = helpers.buildSourcesPreviewCacheKey({
      ...base,
      profileBindableNodes: [
        { profile_id: "sub-a", profile_name: "A", nodes: [{ name: "HK-2", proxy_type: "ss" }] },
      ],
    });
    assert.notEqual(nodesUpdatedKey, errKey);
    assert.equal(helpers.resolveAuthoritativeBackendPreview(cachedErr, nodesUpdatedKey), null);

    const activeNodesUpdatedKey = helpers.buildSourcesPreviewCacheKey({
      ...base,
      activeBindableNodes: ["HK-1", "HK-2"],
    });
    assert.notEqual(activeNodesUpdatedKey, errKey);
    assert.equal(helpers.resolveAuthoritativeBackendPreview(cachedErr, activeNodesUpdatedKey), null);
  });

  it("keeps overflow items instead of silently dropping when mixing single-add and batch-add", () => {
    const existing = Array.from({ length: 62 }, (_, i) => `M-${i}`);
    // Simulate single-add of "C" while batch picker has ["A", "B"] checked
    const afterSingleAdd = [...existing, "C"];
    const result = helpers.applyBatchAdditionsWithLimit(afterSingleAdd, ["A", "B"], 64);
    assert.equal(result.next.length, 64);
    assert.deepEqual(result.added, ["A"]);
    assert.deepEqual(result.overflow, ["B"]);
  });

  it("formats load_balance fallback label cleanly without underscore when live.now is absent", () => {
    assert.equal(helpers.formatCustomProxyGroupTypeFallback("select"), "select");
    assert.equal(helpers.formatCustomProxyGroupTypeFallback("fallback"), "fallback");
    assert.equal(helpers.formatCustomProxyGroupTypeFallback("url_test"), "url-test");
    assert.equal(helpers.formatCustomProxyGroupTypeFallback("load_balance"), "load-balance");

    const { options, nameSet } = helpers.buildCustomProxyGroupOptions(
      [
        {
          id: "lb-1",
          name: "均衡入口",
          group_type: "load_balance",
          members: ["SubHK", "SubJP"],
          strategy: "consistent_hashing",
        },
        {
          id: "ut-1",
          name: "测速入口",
          group_type: "url_test",
          members: ["SubHK"],
        },
        {
          id: "lb-2",
          name: "带实时状态",
          group_type: "load_balance",
          members: ["SubHK"],
          strategy: "round_robin",
        },
      ],
      "自定义代理组",
      [{ name: "带实时状态", now: "SubHK", group_type: "load-balance" }],
    );
    assert.equal(options.length, 3);
    assert.equal(options[0].label, "均衡入口 (load-balance)");
    assert.equal(options[1].label, "测速入口 (url-test)");
    assert.equal(options[2].label, "带实时状态 (SubHK)");
    assert.equal(nameSet.has("均衡入口"), true);
  });

  it("defines all load-balance custom group i18n keys across all 4 locales", () => {
    const i18nSrc = fs.readFileSync(path.join(uiRoot, "src/i18n.ts"), "utf8");
    const requiredKeys = [
      "customGroups.typeLoadBalance",
      "customGroups.strategyLabel",
      "customGroups.strategyConsistentHashing",
      "customGroups.strategyRoundRobin",
      "customGroups.strategyStickySessions",
      "customGroups.strategyDescConsistentHashing",
      "customGroups.strategyDescRoundRobin",
      "customGroups.strategyDescStickySessions",
    ];
    for (const key of requiredKeys) {
      const escaped = key.replace(/\./g, "\\.");
      const matches = i18nSrc.match(new RegExp(`"${escaped}":\\s*"[^"]+"`, "g")) ?? [];
      assert.equal(
        matches.length,
        4,
        `Expected ${key} in all 4 locales, found ${matches.length}`,
      );
    }
  });

  it("excludes broken custom groups and checks live group type before showing load-balance strategy badge", () => {
    const collidingBroken = {
      id: "AAAA-1111",
      name: "Same",
      group_type: "load_balance",
      members: ["SubHK"],
      strategy: "round_robin",
    };
    const activeLb = {
      id: "BBBB-2222",
      name: "ActiveLB",
      group_type: "load_balance",
      members: ["SubHK", "SubJP"],
      strategy: "sticky_sessions",
    };
    const statuses = [
      { id: "aaaa-1111", name: "Same", state: "broken", missing_members: [] },
      { id: "bbbb-2222", name: "ActiveLB", state: "degraded", missing_members: ["Old"] },
    ];

    const map = helpers.buildActiveCustomGroupMap([collidingBroken, activeLb], statuses);
    assert.equal(map.has("Same"), false);
    assert.equal(map.has("ActiveLB"), true);

    assert.equal(helpers.shouldShowLoadBalanceStrategyBadge("Selector", map.get("Same")), false);
    assert.equal(helpers.shouldShowLoadBalanceStrategyBadge("Selector", collidingBroken), false);
    assert.equal(helpers.shouldShowLoadBalanceStrategyBadge("LoadBalance", map.get("ActiveLB")), true);
    assert.equal(helpers.shouldShowLoadBalanceStrategyBadge("load-balance", map.get("ActiveLB")), true);
    assert.equal(helpers.shouldShowLoadBalanceStrategyBadge("Selector", map.get("ActiveLB")), false);
    assert.equal(helpers.shouldShowLoadBalanceStrategyBadge("URLTest", map.get("ActiveLB")), false);
  });

  it("parses and formats cross-profile proxy-provider and provider-node names", () => {
    const pid = "11111111-2222-4333-8444-555555555555";
    const hex = pid.replace(/-/g, "");
    const profiles = [{ id: pid, name: "Airport B" }];

    // base64url("香港集合") = "6aaZ5riv6ZuG5ZCI"
    const encodedProv = `${types.CROSS_PROFILE_PROVIDER_KIND_PREFIX}${hex}-6aaZ5riv6ZuG5ZCI`;
    assert.equal(types.isCrossProfileMihomoName(encodedProv), true);
    assert.deepEqual(types.parseCrossProfileProviderMihomoName(encodedProv), {
      profileId: pid,
      providerName: "香港集合",
    });
    assert.deepEqual(types.formatCrossProfileProviderDisplay(encodedProv, profiles), {
      profileName: "Airport B",
      providerName: "香港集合",
      display: "Airport B / 香港集合",
    });

    // Reject reserved prefix / malformed / node prefix
    assert.equal(types.parseCrossProfileProviderMihomoName("sub1"), null);
    assert.equal(
      types.parseCrossProfileProviderMihomoName(`${types.CROSS_PROFILE_NODE_KIND_PREFIX}${hex}-c3ViMQ`),
      null,
    );
    assert.equal(
      types.parseCrossProfileProviderMihomoName(`${types.CROSS_PROFILE_PROVIDER_KIND_PREFIX}${hex}-c3ViMQ==`),
      null,
    );

    // Provider node name (antlane-xp-m-<hex>-<raw>)
    const provNode = `${types.CROSS_PROFILE_PROVIDER_NODE_PREFIX}${hex}-HK-01`;
    assert.equal(types.isCrossProfileMihomoName(provNode), true);
    assert.deepEqual(types.parseCrossProfileProviderNodeMihomoName(provNode), {
      profileId: pid,
      nodeName: "HK-01",
    });
    assert.equal(types.formatCrossProfileTargetDisplay(provNode, profiles), "Airport B / HK-01");
    assert.equal(
      types.parseCrossProfileProviderNodeMihomoName(`${types.CROSS_PROFILE_PROVIDER_NODE_PREFIX}${hex}-`),
      null,
    );
    assert.equal(
      types.parseCrossProfileProviderNodeMihomoName(`${types.CROSS_PROFILE_PROVIDER_NODE_PREFIX}${hex}-bad\nnode`),
      null,
    );
  });

  it("includes include_providers and provider_count in preview cache key and local preview", () => {
    const pid = "11111111-1111-4111-8111-111111111111";
    const profileBindableNodes = [
      {
        profile_id: pid,
        profile_name: "SubA",
        provider_count: 2,
        nodes: [{ name: "HK-01", proxy_type: "ss" }],
      },
    ];
    const baseKey = helpers.buildSourcesPreviewCacheKey({
      members: [],
      sources: [{ profile_id: pid, include_filter: "HK", include_providers: true }],
      activeProfileId: null,
      profileBindableNodes,
      activeBindableNodes: [],
    });
    const omittedKey = helpers.buildSourcesPreviewCacheKey({
      members: [],
      sources: [{ profile_id: pid, include_filter: "HK" }],
      activeProfileId: null,
      profileBindableNodes,
      activeBindableNodes: [],
    });
    const disabledKey = helpers.buildSourcesPreviewCacheKey({
      members: [],
      sources: [{ profile_id: pid, include_filter: "HK", include_providers: false }],
      activeProfileId: null,
      profileBindableNodes,
      activeBindableNodes: [],
    });
    assert.equal(baseKey, omittedKey, "omitted include_providers should default to true");
    assert.notEqual(baseKey, disabledKey, "toggling include_providers must change cache key");

    const previewOn = helpers.previewDynamicSources({
      sources: [{ profile_id: pid, include_filter: "JP", include_providers: true }],
      staticMembers: [],
      activeProfileLabel: "Active",
      profileBindableNodes,
    });
    assert.equal(previewOn.totalUniqueDynamic, 0);
    assert.equal(previewOn.totalProviderCount, 2);
    assert.equal(previewOn.perSource[0].providerCount, 2);
    assert.equal(previewOn.perSource[0].includeProviders, true);

    const previewOff = helpers.previewDynamicSources({
      sources: [{ profile_id: pid, include_filter: "JP", include_providers: false }],
      staticMembers: [],
      activeProfileLabel: "Active",
      profileBindableNodes,
    });
    assert.equal(previewOff.totalProviderCount, 0);
    assert.equal(previewOff.perSource[0].providerCount, 0);
    assert.equal(previewOff.perSource[0].includeProviders, false);

    // Group-wide MAX_CUSTOM_GROUP_PROVIDERS (32) cap across multiple sources
    const subA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const subB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const capPreview = helpers.previewDynamicSources({
      sources: [
        { profile_id: subA, include_providers: true },
        { profile_id: subB, include_providers: true },
      ],
      staticMembers: [],
      activeProfileLabel: "Active",
      profileBindableNodes: [
        { profile_id: subA, profile_name: "SubA", provider_count: 20, nodes: [] },
        { profile_id: subB, profile_name: "SubB", provider_count: 20, nodes: [] },
      ],
    });
    assert.equal(capPreview.totalProviderCount, helpers.MAX_CUSTOM_GROUP_PROVIDERS);
    assert.equal(capPreview.truncated, true);
    assert.equal(capPreview.providersTruncated, true);
    assert.equal(capPreview.membersTruncated, false);
    assert.equal(capPreview.perSource[0].providerCount, 20);
    assert.equal(capPreview.perSource[1].providerCount, 12);

    // >256 static members sets membersTruncated only
    const bigNodes = Array.from({ length: 260 }, (_, i) => ({
      name: `HK-${i}`,
      proxy_type: "ss",
    }));
    const memCapPreview = helpers.previewDynamicSources({
      sources: [{ profile_id: subA, include_providers: false }],
      staticMembers: [],
      activeProfileLabel: "Active",
      profileBindableNodes: [
        { profile_id: subA, profile_name: "SubA", provider_count: 0, nodes: bigNodes },
      ],
    });
    assert.equal(memCapPreview.truncated, true);
    assert.equal(memCapPreview.membersTruncated, true);
    assert.equal(memCapPreview.providersTruncated, false);
  });
});
