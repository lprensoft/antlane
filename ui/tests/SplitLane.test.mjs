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
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-split-lane-test-"));
  const helpersOut = path.join(tmpDir, "splitLaneHelpers.cjs");
  const typesOut = path.join(tmpDir, "types.cjs");
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/splitLaneHelpers.ts")],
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

describe("per-app split-lane helpers", () => {
  it("exposes curated presets with valid normalized domain patterns", () => {
    const ids = helpers.SPLIT_LANE_DOMAIN_PRESETS.map((p) => p.id);
    assert.deepEqual(ids, [
      "dev_packages",
      "github_assets",
      "ai_model_hubs",
      "ide_extensions",
    ]);
    for (const preset of helpers.SPLIT_LANE_DOMAIN_PRESETS) {
      assert.ok(preset.patterns.length > 0, `preset ${preset.id} must have patterns`);
      for (const pat of preset.patterns) {
        assert.equal(helpers.normalizeSplitLaneDomainPattern(pat), pat);
      }
    }
  });

  it("validates child process names and domain patterns", () => {
    assert.equal(helpers.isValidSplitLaneProcessName("git.exe"), true);
    assert.equal(helpers.isValidSplitLaneProcessName("CARGO.EXE"), true);
    assert.equal(helpers.isValidSplitLaneProcessName(""), false);
    assert.equal(helpers.isValidSplitLaneProcessName("C:\\git.exe"), false);
    assert.equal(helpers.isValidSplitLaneProcessName("git*.exe"), false);

    assert.equal(helpers.normalizeSplitLaneDomainPattern("  Crates.IO. "), "crates.io");
    assert.equal(helpers.normalizeSplitLaneDomainPattern("+.GitHub.com"), "+.github.com");
    assert.equal(helpers.normalizeSplitLaneDomainPattern("*.vsassets.io"), "*.vsassets.io");

    for (const bad of [
      "",
      "1.2.3.4",
      "[::1]",
      "https://github.com",
      "github.com:443",
      "*.com",
      "localhost",
      "+.1.2.3.4",
      "bad domain.com",
    ]) {
      assert.equal(
        helpers.normalizeSplitLaneDomainPattern(bad),
        null,
        `expected ${JSON.stringify(bad)} to be rejected`,
      );
    }
  });

  it("builds validated split-lane rules and enforces KS and limit constraints", () => {
    const baseDraft = {
      id: "11111111-1111-4111-8111-111111111111",
      name: "  Packages  ",
      enabled: true,
      childProcessesText: "GIT.EXE, cargo.exe\ngit.exe",
      domainsText: "+.Crates.IO, *.Example.com",
      domainPresets: ["dev_packages", "unknown_preset"],
      combineMode: "all",
      targetType: "proxy",
      proxyTarget: "DownloadGroup",
    };

    const okRes = helpers.buildValidatedSplitLane(baseDraft, {
      parentKillSwitch: true,
    });
    assert.equal(okRes.ok, true);
    assert.deepEqual(okRes.lane, {
      id: baseDraft.id,
      name: "Packages",
      enabled: true,
      criteria: {
        child_processes: ["git.exe", "cargo.exe"],
        domains: ["+.crates.io", "*.example.com"],
        domain_presets: ["dev_packages"],
        combine_mode: "all",
      },
      target: { type: "proxy", mihomo_target: "DownloadGroup" },
    });

    // Rejects DIRECT inside Proxy target when parent KS is enabled
    const ksDirectErr = helpers.buildValidatedSplitLane(
      { ...baseDraft, proxyTarget: "DIRECT" },
      { parentKillSwitch: true },
    );
    assert.equal(ksDirectErr.ok, false);
    assert.equal(ksDirectErr.error.code, "ks_direct_proxy_target");

    // Rejects reserved antlane-split-direct target
    const reservedErr = helpers.buildValidatedSplitLane(
      { ...baseDraft, proxyTarget: types.SPLIT_DIRECT_LISTENER_NAME },
      { parentKillSwitch: false },
    );
    assert.equal(reservedErr.ok, false);
    assert.equal(reservedErr.error.code, "reserved_target");

    // Rejects empty criteria
    const emptyErr = helpers.buildValidatedSplitLane(
      {
        ...baseDraft,
        childProcessesText: "",
        domainsText: "",
        domainPresets: [],
      },
      { parentKillSwitch: false },
    );
    assert.equal(emptyErr.ok, false);
    assert.equal(emptyErr.error.code, "empty_criteria");

    // Max lanes helper
    assert.equal(helpers.canAddSplitLane(types.MAX_SPLIT_LANES_PER_RULE - 1), true);
    assert.equal(helpers.canAddSplitLane(types.MAX_SPLIT_LANES_PER_RULE), false);
  });

  it("validates and merges open split-lane draft during main rule save", () => {
    const existing = [
      {
        id: "11111111-1111-4111-8111-111111111111",
        name: "Existing",
        enabled: true,
        criteria: { child_processes: ["git.exe"], combine_mode: "any" },
        target: { type: "direct" },
      },
    ];

    // No open draft passes existing lanes through untouched
    const passthrough = helpers.resolveSplitLanesForRuleSave(existing, null, {
      parentKillSwitch: false,
    });
    assert.equal(passthrough.ok, true);
    assert.equal(passthrough.committedDraft, false);
    assert.deepEqual(passthrough.lanes, existing);

    // Valid new draft is appended instead of discarded
    const appended = helpers.resolveSplitLanesForRuleSave(
      existing,
      {
        id: "22222222-2222-4222-8222-222222222222",
        name: "Bulk",
        enabled: true,
        childProcessesText: "",
        domainsText: "+.crates.io",
        domainPresets: ["dev_packages"],
        combineMode: "any",
        targetType: "proxy",
        proxyTarget: "BulkProxy",
      },
      { parentKillSwitch: true },
    );
    assert.equal(appended.ok, true);
    assert.equal(appended.committedDraft, true);
    assert.equal(appended.lanes.length, 2);
    assert.equal(appended.lanes[1].name, "Bulk");

    // Valid edit draft updates existing lane in-place and preserves authoritative list enabled state
    const edited = helpers.resolveSplitLanesForRuleSave(
      existing,
      {
        id: existing[0].id,
        name: "Renamed Git",
        enabled: false,
        childProcessesText: "git.exe, cargo.exe",
        domainsText: "",
        domainPresets: [],
        combineMode: "any",
        targetType: "builtin_auto",
        proxyTarget: "",
      },
      { parentKillSwitch: false },
    );
    assert.equal(edited.ok, true);
    assert.equal(edited.committedDraft, true);
    assert.equal(edited.lanes.length, 1);
    assert.equal(edited.lanes[0].name, "Renamed Git");
    assert.equal(edited.lanes[0].enabled, true);

    // Repro: edit enabled Direct lane -> modify name/criteria -> toggle lane OFF in list -> click main Save & Apply
    // Stale draft.enabled=true MUST NOT re-enable the lane!
    const toggledOffList = existing.map((l) => ({ ...l, enabled: false }));
    const savedAfterToggleOff = helpers.resolveSplitLanesForRuleSave(
      toggledOffList,
      {
        id: existing[0].id,
        name: "Direct Updated",
        enabled: true, // stale snapshot from before the row toggle
        childProcessesText: "git.exe, curl.exe",
        domainsText: "+.example.com",
        domainPresets: [],
        combineMode: "any",
        targetType: "direct",
        proxyTarget: "",
      },
      { parentKillSwitch: false },
    );
    assert.equal(savedAfterToggleOff.ok, true);
    assert.equal(savedAfterToggleOff.committedDraft, true);
    assert.equal(savedAfterToggleOff.lanes.length, 1);
    assert.equal(savedAfterToggleOff.lanes[0].name, "Direct Updated");
    assert.deepEqual(savedAfterToggleOff.lanes[0].criteria.child_processes, [
      "git.exe",
      "curl.exe",
    ]);
    assert.deepEqual(savedAfterToggleOff.lanes[0].criteria.domains, ["+.example.com"]);
    assert.equal(
      savedAfterToggleOff.lanes[0].enabled,
      false,
      "main rule save must not re-enable a split lane toggled OFF in the list",
    );

    // Invalid open draft blocks save with validation error
    const invalidDraft = helpers.resolveSplitLanesForRuleSave(
      existing,
      {
        id: "33333333-3333-4333-8333-333333333333",
        name: "Broken",
        enabled: true,
        childProcessesText: "",
        domainsText: "",
        domainPresets: [],
        combineMode: "any",
        targetType: "direct",
        proxyTarget: "",
      },
      { parentKillSwitch: false },
    );
    assert.equal(invalidDraft.ok, false);
    assert.equal(invalidDraft.error.code, "empty_criteria");

    // Existing Proxy { DIRECT } lane is rejected when parent Kill Switch is toggled on
    const existingDirectProxy = [
      {
        id: "44444444-4444-4444-8444-444444444444",
        name: "DirectProxy",
        enabled: true,
        criteria: { child_processes: ["git.exe"], combine_mode: "any" },
        target: { type: "proxy", mihomo_target: "DIRECT" },
      },
    ];
    const ksRejected = helpers.resolveSplitLanesForRuleSave(
      existingDirectProxy,
      null,
      { parentKillSwitch: true },
    );
    assert.equal(ksRejected.ok, false);
    assert.equal(ksRejected.error.code, "ks_direct_proxy_target");
  });

  it("reorders split lanes, computes KS warnings, and formats target tooltips", () => {
    const profileId = "12345678-1234-4234-8234-123456789abc";
    const proxyId = "22222222-2222-4222-8222-222222222222";
    const xpTarget = types.crossProfileNodeMihomoName(profileId, "JP-Bulk");
    const customTarget = types.customProxyMihomoName(proxyId);

    const lanes = [
      {
        id: "a",
        name: "Git Direct",
        enabled: true,
        criteria: { child_processes: ["git.exe"], combine_mode: "any" },
        target: { type: "direct" },
      },
      {
        id: "b",
        name: "XP Bulk",
        enabled: true,
        criteria: { domain_presets: ["ai_model_hubs"], combine_mode: "any" },
        target: { type: "proxy", mihomo_target: xpTarget },
      },
      {
        id: "c",
        name: "Custom Node",
        enabled: false,
        criteria: { domains: ["+.example.com"], combine_mode: "any" },
        target: { type: "proxy", mihomo_target: customTarget },
      },
    ];

    const reordered = helpers.reorderSplitLanes(lanes, 2, 0);
    assert.deepEqual(
      reordered.map((l) => l.id),
      ["c", "a", "b"],
    );

    assert.equal(helpers.shouldShowKillSwitchSplitWarning(true, "direct"), true);
    assert.equal(helpers.shouldShowKillSwitchSplitWarning(true, "builtin_auto"), true);
    assert.equal(helpers.shouldShowKillSwitchSplitWarning(true, "proxy"), false);
    assert.equal(helpers.shouldShowKillSwitchSplitWarning(false, "direct"), false);

    const tooltip = helpers.formatSplitLanesTooltip(lanes, {
      builtinAuto: "Core Default",
      direct: "Direct",
      unknownProxy: "Unknown",
      disabledSuffix: "Disabled",
      proxiesById: new Map([[proxyId, { name: "MyCustom" }]]),
      profiles: [{ id: profileId, name: "SubB" }],
    });
    assert.equal(
      tooltip,
      [
        "Git Direct → Direct",
        "XP Bulk → SubB / JP-Bulk",
        "Custom Node → MyCustom (Disabled)",
      ].join("\n"),
    );
  });

  it("includes all split-lane i18n keys across all 4 locales", () => {
    const i18nSource = fs.readFileSync(path.join(uiRoot, "src/i18n.ts"), "utf8");
    for (const key of [
      "rules.splitLaneTitle",
      "rules.splitLaneAddBtn",
      "rules.splitLanePresetDevPackages",
      "rules.splitLanePresetGithubAssets",
      "rules.splitLanePresetAiModelHubs",
      "rules.splitLanePresetIdeExtensions",
      "rules.splitLaneTargetBuiltinAuto",
      "rules.splitLaneTargetProxy",
      "rules.splitLaneTargetDirect",
      "rules.splitLaneKsSecondaryWarn",
      "rules.splitLaneBadge",
      "rules.splitLaneStaleBadge",
    ]) {
      const matches = i18nSource.match(new RegExp(`"${key.replace(".", "\\.")}":`, "g")) ?? [];
      assert.equal(
        matches.length,
        4,
        `expected 4 locale entries for ${key}, found ${matches.length}`,
      );
    }
  });
});
