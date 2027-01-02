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
let exitGuardHelpers;
let lineageHelpers;
let ruleFormHelpers;
let types;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-target-scope-test-"));
  const helpersOut = path.join(tmpDir, "splitLaneHelpers.cjs");
  const exitGuardHelpersOut = path.join(tmpDir, "exitGuardHelpers.cjs");
  const lineageHelpersOut = path.join(tmpDir, "lineageHelpers.cjs");
  const ruleFormHelpersOut = path.join(tmpDir, "ruleFormHelpers.cjs");
  const typesOut = path.join(tmpDir, "types.cjs");
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/splitLaneHelpers.ts")],
    bundle: true,
    platform: "node",
    format: "cjs",
    outfile: helpersOut,
  });
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/exitGuardHelpers.ts")],
    bundle: true,
    platform: "node",
    format: "cjs",
    outfile: exitGuardHelpersOut,
  });
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/lineageHelpers.ts")],
    bundle: true,
    platform: "node",
    format: "cjs",
    outfile: lineageHelpersOut,
  });
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/ruleFormHelpers.ts")],
    bundle: true,
    platform: "node",
    format: "cjs",
    outfile: ruleFormHelpersOut,
  });
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/types.ts")],
    bundle: true,
    platform: "node",
    format: "cjs",
    outfile: typesOut,
  });
  helpers = require(helpersOut);
  exitGuardHelpers = require(exitGuardHelpersOut);
  lineageHelpers = require(lineageHelpersOut);
  ruleFormHelpers = require(ruleFormHelpersOut);
  types = require(typesOut);
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("conditional target scope & split-lane IP/port/block helpers", () => {
  it("normalizes IPv4, IPv6, CIDR, ranges, and trailing wildcards with Rust parity", () => {
    assert.equal(helpers.normalizeFlowIpTarget(" 1.2.3.4 "), "1.2.3.4");
    assert.equal(helpers.normalizeFlowIpTarget("2001:0db8::0001"), "2001:db8::1");
    assert.equal(helpers.normalizeFlowIpTarget("192.168.1.55/24"), "192.168.1.0/24");
    assert.equal(helpers.normalizeFlowIpTarget("2001:db8:abcd:0012::99/64"), "2001:db8:abcd:12::/64");
    assert.equal(helpers.normalizeFlowIpTarget("0.0.0.0/0"), null);
    assert.equal(helpers.normalizeFlowIpTarget("::/0"), null);
    assert.equal(helpers.normalizeFlowIpTarget("10.0.0.1/33"), null);
    assert.equal(helpers.normalizeFlowIpTarget("2001:db8::1/129"), null);

    assert.equal(helpers.normalizeFlowIpTarget("10.0.0.10-10.0.0.20"), "10.0.0.10-10.0.0.20");
    assert.equal(helpers.normalizeFlowIpTarget("10.0.0.10-10.0.0.10"), "10.0.0.10");
    assert.equal(helpers.normalizeFlowIpTarget("10.0.0.20-10.0.0.10"), null);
    assert.equal(helpers.normalizeFlowIpTarget("10.0.0.1-::1"), null);

    assert.equal(helpers.normalizeFlowIpTarget("192.168.1.*"), "192.168.1.0/24");
    assert.equal(helpers.normalizeFlowIpTarget("192.168.*.*"), "192.168.0.0/16");
    assert.equal(helpers.normalizeFlowIpTarget("192.168.*"), "192.168.0.0/16");
    assert.equal(helpers.normalizeFlowIpTarget("10.*.*.*"), "10.0.0.0/8");
    assert.equal(helpers.normalizeFlowIpTarget("10.*"), "10.0.0.0/8");
    assert.equal(helpers.normalizeFlowIpTarget("*"), null);
    assert.equal(helpers.normalizeFlowIpTarget("*.*.*.*"), null);
    assert.equal(helpers.normalizeFlowIpTarget("192.168.*.1"), null);
    assert.equal(helpers.normalizeFlowIpTarget("300.*"), null);
  });

  it("normalizes ports and port ranges", () => {
    assert.equal(helpers.normalizeFlowPortSpec(" 443 "), "443");
    assert.equal(helpers.normalizeFlowPortSpec("8000-8080"), "8000-8080");
    assert.equal(helpers.normalizeFlowPortSpec("8080-8080"), "8080");
    assert.equal(helpers.normalizeFlowPortSpec("0"), null);
    assert.equal(helpers.normalizeFlowPortSpec("0-80"), null);
    assert.equal(helpers.normalizeFlowPortSpec("8080-8000"), null);
    assert.equal(helpers.normalizeFlowPortSpec("65536"), null);
    assert.equal(helpers.normalizeFlowPortSpec("abc"), null);
  });

  it("parses mixed hosts, presets, and ports with dedup and limits", () => {
    const ok = helpers.parseAndValidateFlowTargetScope({
      hostsText: "API.EXAMPLE.COM.\n192.168.1.*, 192.168.1.55/24\n+.openai.com, api.example.com",
      domainPresets: ["dev_packages", "DEV_PACKAGES", "unknown_preset"],
      portsText: "443, 443-443\n8000-8080",
    });
    assert.equal(ok.ok, true);
    assert.deepEqual(ok.scope, {
      domains: ["api.example.com", "+.openai.com"],
      domain_presets: ["dev_packages"],
      ip_targets: ["192.168.1.0/24"],
      ports: ["443", "8000-8080"],
    });

    const empty = helpers.parseAndValidateFlowTargetScope({
      hostsText: "   ",
      domainPresets: [],
      portsText: "",
    });
    assert.equal(empty.ok, false);
    assert.equal(empty.error.code, "empty_scope");

    const badHost = helpers.parseAndValidateFlowTargetScope({
      hostsText: "0.0.0.0/0",
      domainPresets: [],
      portsText: "",
    });
    assert.equal(badHost.ok, false);
    assert.equal(badHost.error.code, "invalid_host");

    const badPort = helpers.parseAndValidateFlowTargetScope({
      hostsText: "",
      domainPresets: [],
      portsText: "0",
    });
    assert.equal(badPort.ok, false);
    assert.equal(badPort.error.code, "invalid_port");

    const tooManyIps = helpers.parseAndValidateFlowTargetScope({
      hostsText: Array.from(
        { length: types.MAX_FLOW_IP_TARGETS + 1 },
        (_, i) => `10.0.0.${i}`,
      ).join(","),
      domainPresets: [],
      portsText: "",
    });
    assert.equal(tooManyIps.ok, false);
    assert.equal(tooManyIps.error.code, "max_ip_targets");

    const tooManyPorts = helpers.parseAndValidateFlowTargetScope({
      hostsText: "",
      domainPresets: [],
      portsText: Array.from(
        { length: types.MAX_FLOW_PORTS + 1 },
        (_, i) => `${i + 1}`,
      ).join(","),
    });
    assert.equal(tooManyPorts.ok, false);
    assert.equal(tooManyPorts.error.code, "max_ports");
  });

  it("validates split-lane ip_targets, ports, and block target", () => {
    const res = helpers.buildValidatedSplitLane(
      {
        id: "55555555-5555-4555-8555-555555555555",
        name: "Block Subnet",
        enabled: true,
        childProcessesText: "",
        domainsText: "",
        domainPresets: [],
        ipTargetsText: "10.20.*, 10.20.1.9/16",
        portsText: "443, 8443-8445",
        combineMode: "any",
        targetType: "block",
        proxyTarget: "",
      },
      { parentKillSwitch: true },
    );
    assert.equal(res.ok, true);
    assert.deepEqual(res.lane, {
      id: "55555555-5555-4555-8555-555555555555",
      name: "Block Subnet",
      enabled: true,
      criteria: {
        ip_targets: ["10.20.0.0/16"],
        ports: ["443", "8443-8445"],
        combine_mode: "any",
      },
      target: { type: "block" },
    });
    assert.equal(helpers.shouldShowKillSwitchSplitWarning(true, "block"), false);
    assert.equal(
      helpers.formatSplitLaneTargetLabel(
        { type: "block" },
        { builtinAuto: "Auto", direct: "Direct", block: "Block!", unknownProxy: "Unknown" },
      ),
      "Block!",
    );
    assert.equal(
      helpers.formatSplitLaneTargetLabel(
        { type: "block" },
        { builtinAuto: "Auto", direct: "Direct", unknownProxy: "Unknown" },
      ),
      "Block",
    );
  });

  it("includes all new i18n keys across 4 locales with strict Chinese punctuation", () => {
    const i18nSource = fs.readFileSync(path.join(uiRoot, "src/i18n.ts"), "utf8");
    const keys = [
      "rules.targetScopeLabel",
      "rules.targetScopeAll",
      "rules.targetScopeMatched",
      "rules.targetScopeHostsLabel",
      "rules.targetScopePortsLabel",
      "rules.targetScopePresetsLabel",
      "rules.targetScopeUnmatchedHint",
      "rules.targetScopeDnsOffWarn",
      "rules.targetScopeKillSwitchDisabledHint",
      "rules.targetScopeSplitLaneDisabledHint",
      "rules.targetScopeBadge",
      "rules.targetScopeErrEmpty",
      "rules.targetScopeErrInvalidHost",
      "rules.targetScopeErrMaxDomains",
      "rules.targetScopeErrMaxIps",
      "rules.targetScopeErrInvalidPort",
      "rules.targetScopeErrMaxPorts",
      "rules.splitLaneTargetBlock",
      "rules.splitLaneIpTargetsLabel",
      "rules.splitLanePortsLabel",
      "rules.splitLaneErrInvalidIp",
      "rules.splitLaneErrMaxIps",
      "rules.splitLaneErrInvalidPort",
      "rules.splitLaneErrMaxPorts",
      "conn.quick.createScopedRule",
      "conn.quick.addTargetToSplitLane",
      "conn.quick.addTargetToExistingScope",
      "rules.targetScopeShadowedRuleWarn",
      "rules.targetScopeAppendSemanticWarn",
    ];
    for (const key of keys) {
      const escaped = key.replace(/\./g, "\\.");
      const matches = i18nSource.match(new RegExp(`"${escaped}":\\s*"[^"]*"`, "g")) ?? [];
      assert.equal(matches.length, 4, `expected 4 locale entries for ${key}, found ${matches.length}`);
      // Verify first two entries (zh-CN and zh-TW) have zero half-width () / ': ' / '...' / '\''
      for (const zhEntry of matches.slice(0, 2)) {
        const value = zhEntry.replace(/^"[^"]+":\s*"/, "").slice(0, -1);
        assert.doesNotMatch(value, /[()]/, `half-width parens in ${zhEntry}`);
        assert.doesNotMatch(value, /: /, `half-width colon-space in ${zhEntry}`);
        assert.doesNotMatch(value, /\.\.\./, `half-width ellipsis in ${zhEntry}`);
        assert.doesNotMatch(value, /'/, `half-width single quote in ${zhEntry}`);
      }
    }
    const dnsOffMatches =
      i18nSource.match(/"rules\.targetScopeDnsOffWarn":\s*"[^"]*"/g) ?? [];
    assert.equal(dnsOffMatches.length, 4);
    for (const entry of dnsOffMatches) {
      assert.match(entry, /IPv4 TCP/, `expected updated Phase 2B guidance in ${entry}`);
    }
  });

  it("wires target scope controls, Kill Switch guard, and Split-Lane IP/port/block in RulesPage.tsx", () => {
    const src = fs.readFileSync(path.join(uiRoot, "src/pages/RulesPage.tsx"), "utf8");
    assert.match(src, /className="rule-target-scope-panel"/);
    assert.match(src, /targetScopeKillSwitchDisabledHint/);
    assert.match(src, /targetScopeSplitLaneDisabledHint/);
    assert.match(src, /rules\.splitLaneIpTargetsLabel/);
    assert.match(src, /rules\.splitLanePortsLabel/);
    assert.match(src, /value:\s*"block"/);
    assert.match(src, /rule-scope-row-badge/);

    const css = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");
    const added = css.slice(css.indexOf(".rule-target-scope-panel"));
    assert.doesNotMatch(added, /999px|9999px/, "must use rounded-rectangle radii only");
  });

  it("deep-clones split-lane ip_targets/ports/block and target_scope in batch rule helpers", () => {
    let seq = 0;
    const nextId = () => `id-${++seq}`;
    const templateLanes = [
      {
        id: "orig-mixed",
        name: "Mixed",
        enabled: true,
        criteria: {
          domains: ["+.example.com"],
          ip_targets: ["192.168.1.0/24"],
          ports: ["443", "8000-8080"],
          combine_mode: "any",
        },
        target: { type: "direct" },
      },
      {
        id: "orig-block",
        name: "BlockIpPort",
        enabled: true,
        criteria: {
          ip_targets: ["10.20.0.0/16"],
          ports: ["8443"],
          combine_mode: "all",
        },
        target: { type: "block" },
      },
    ];

    const cloned = ruleFormHelpers.cloneSplitLanesWithFreshIds(templateLanes, nextId);
    assert.notEqual(cloned[0].id, "orig-mixed");
    assert.notEqual(cloned[1].id, "orig-block");
    assert.deepEqual(cloned[0].criteria, templateLanes[0].criteria);
    assert.deepEqual(cloned[1].criteria, templateLanes[1].criteria);
    assert.deepEqual(cloned[1].target, { type: "block" });
    cloned[0].criteria.ip_targets.push("1.1.1.1");
    cloned[0].criteria.ports.push("80");
    assert.deepEqual(templateLanes[0].criteria.ip_targets, ["192.168.1.0/24"]);
    assert.deepEqual(templateLanes[0].criteria.ports, ["443", "8000-8080"]);

    const templateScope = {
      domains: ["+.openai.com"],
      domain_presets: ["dev_packages"],
      ip_targets: ["10.0.0.0/8"],
      ports: ["443"],
    };
    const batch = ruleFormHelpers.buildBatchRulesFromDraft({
      targets: [
        { name: "App1", matchMode: "process_name", pattern: "a.exe" },
        { name: "App2", matchMode: "process_name", pattern: "b.exe" },
      ],
      templateRule: {
        enabled: true,
        include_children: true,
        kill_switch: false,
        action: { type: "proxy", proxy_id: types.BUILTIN_MIHOMO_PROXY_ID },
        split_lanes: templateLanes,
        target_scope: templateScope,
      },
      nextId,
    });
    assert.equal(batch.length, 2);
    assert.notEqual(batch[0].split_lanes[0].id, batch[1].split_lanes[0].id);
    assert.deepEqual(batch[0].split_lanes[1].criteria.ip_targets, ["10.20.0.0/16"]);
    assert.deepEqual(batch[0].split_lanes[1].criteria.ports, ["8443"]);
    assert.deepEqual(batch[0].split_lanes[1].target, { type: "block" });
    assert.deepEqual(batch[0].target_scope, templateScope);
    assert.deepEqual(batch[1].target_scope, templateScope);
    batch[0].target_scope.domains.push("mutated.example");
    batch[0].target_scope.ip_targets.push("2.2.2.2");
    batch[0].target_scope.ports.push("80");
    assert.deepEqual(batch[1].target_scope.domains, ["+.openai.com"]);
    assert.deepEqual(batch[1].target_scope.ip_targets, ["10.0.0.0/8"]);
    assert.deepEqual(batch[1].target_scope.ports, ["443"]);
  });

  it("builds Phase 2B scoped-rule and target split-lane prefills from connection events", () => {
    const domainPrefill = lineageHelpers.buildScopedRuleCreatePrefillFromConnection({
      process_path: "C:\\Apps\\app.exe",
      process_name: "app.exe",
      domain_sni: "API.OPENAI.COM.",
      dst_ip: "104.18.2.3",
      dst_port: 443,
    });
    assert.ok(domainPrefill);
    assert.equal(domainPrefill.exePath, "C:\\Apps\\app.exe");
    assert.equal(domainPrefill.targetScopeHost, "api.openai.com");
    assert.equal(domainPrefill.targetScopePort, undefined);

    const ipPrefill = lineageHelpers.buildScopedRuleCreatePrefillFromConnection({
      process_path: "C:\\Apps\\app.exe",
      process_name: "app.exe",
      domain_sni: null,
      dst_ip: "1.2.3.4",
      dst_port: 8443,
    });
    assert.ok(ipPrefill);
    assert.equal(ipPrefill.targetScopeHost, "1.2.3.4");
    assert.equal(ipPrefill.targetScopePort, 8443);

    assert.equal(
      lineageHelpers.buildScopedRuleCreatePrefillFromConnection({
        process_path: "",
        process_name: "",
        domain_sni: "example.com",
        dst_ip: "1.2.3.4",
        dst_port: 443,
      }),
      null,
    );
    assert.equal(
      lineageHelpers.buildScopedRuleCreatePrefillFromConnection({
        process_path: "C:\\Apps\\app.exe",
        process_name: "app.exe",
        domain_sni: "",
        dst_ip: "",
        dst_port: 443,
      }),
      null,
    );

    const domainLane = lineageHelpers.buildTargetSplitLaneJumpFromConnection("rule-1", {
      domain_sni: "api.openai.com",
      dst_ip: "104.18.2.3",
      dst_port: 443,
    });
    assert.ok(domainLane);
    assert.equal(domainLane.ruleId, "rule-1");
    assert.equal(domainLane.domain, "api.openai.com");
    assert.equal(domainLane.ipTarget, undefined);

    const ipLane = lineageHelpers.buildTargetSplitLaneJumpFromConnection("rule-1", {
      domain_sni: null,
      dst_ip: "203.0.113.10",
      dst_port: 9000,
    });
    assert.ok(ipLane);
    assert.equal(ipLane.ruleId, "rule-1");
    assert.equal(ipLane.domain, undefined);
    assert.equal(ipLane.ipTarget, "203.0.113.10");
    assert.equal(ipLane.port, 9000);
  });

  it("wires Phase 2B quick actions in ConnectionsPage.tsx and guards split-lane jumps in RulesPage.tsx", () => {
    const connSrc = fs.readFileSync(path.join(uiRoot, "src/pages/ConnectionsPage.tsx"), "utf8");
    assert.match(connSrc, /conn\.quick\.createScopedRule/);
    assert.match(connSrc, /conn\.quick\.addTargetToSplitLane/);
    assert.match(connSrc, /buildScopedRuleCreatePrefillFromConnection/);
    assert.match(connSrc, /buildTargetSplitLaneJumpFromConnection/);
    assert.match(connSrc, /findExistingRuleForConnection/);
    assert.match(connSrc, /buildAppendTargetScopeEditJump/);
    assert.match(connSrc, /conn\.quick\.addTargetToExistingScope/);
    assert.match(connSrc, /canRuleUseSplitLanes\(detail\.matchedRule\)/);
    assert.match(connSrc, /rules=\{status\?\.config\?\.rules\}/);

    const lineageSrc = fs.readFileSync(
      path.join(uiRoot, "src/components/ProcessLineagePanel.tsx"),
      "utf8",
    );
    assert.match(lineageSrc, /canRuleUseSplitLanes\(selectedTreeRule\)/);
    assert.match(lineageSrc, /selectedTreeCanSplitLane/);

    const rulesSrc = fs.readFileSync(path.join(uiRoot, "src/pages/RulesPage.tsx"), "utf8");
    assert.match(rulesSrc, /pendingRuleCreateJump\.targetScopeHost/);
    assert.match(rulesSrc, /canRuleUseSplitLanes\(r\)/);
    assert.match(rulesSrc, /pendingRuleEditJump\.appendTargetScopeHost/);
    assert.match(rulesSrc, /evaluateAppendTargetToScope/);
    assert.match(rulesSrc, /rules\.targetScopeAppendSemanticWarn/);
    assert.match(rulesSrc, /rules\.targetScopeShadowedRuleWarn/);
    assert.match(rulesSrc, /setSplitLaneIpTargetsText\(ipTarget\)/);
    assert.match(rulesSrc, /setSplitLanePortsText\(portText\)/);
  });

  it("unifies split-lane eligibility and prevents shadowed scoped rules", () => {
    const wholeProxyRule = {
      id: "rule-whole",
      name: "WholeProxy",
      enabled: true,
      match_mode: "executable_path",
      pattern: "C:/Apps/app.exe",
      action: { type: "proxy", proxy_id: types.BUILTIN_MIHOMO_PROXY_ID },
      target_scope: null,
      process_filter: null,
    };
    const scopedProxyRule = {
      id: "rule-scoped",
      name: "ScopedProxy",
      enabled: true,
      match_mode: "process_name",
      pattern: "other.exe",
      action: { type: "proxy", proxy_id: types.BUILTIN_MIHOMO_PROXY_ID },
      target_scope: { domains: ["+.openai.com"] },
      process_filter: null,
    };
    const blockRule = {
      id: "rule-block",
      name: "Block",
      enabled: true,
      match_mode: "process_name",
      pattern: "blocked.exe",
      action: { type: "block" },
      target_scope: null,
      process_filter: null,
    };
    const filteredRule = {
      id: "rule-filtered",
      name: "Filtered",
      enabled: true,
      match_mode: "process_name",
      pattern: "node.exe",
      action: { type: "proxy", proxy_id: types.BUILTIN_MIHOMO_PROXY_ID },
      target_scope: null,
      process_filter: { cmdline_patterns: ["my-cli"] },
    };

    assert.equal(helpers.canRuleUseSplitLanes(wholeProxyRule), true);
    assert.equal(helpers.canRuleUseSplitLanes(scopedProxyRule), false);
    assert.equal(helpers.canRuleUseSplitLanes(blockRule), false);
    assert.equal(helpers.canRuleUseSplitLanes(null), false);

    assert.equal(
      exitGuardHelpers.canAddTrafficDomainToSplitLane({
        isElevated: true,
        ruleKey: "rule-whole",
        domain: "api.example.com",
        rules: [wholeProxyRule, scopedProxyRule],
      })?.id,
      "rule-whole",
    );
    assert.equal(
      exitGuardHelpers.canAddTrafficDomainToSplitLane({
        isElevated: true,
        ruleKey: "rule-scoped",
        domain: "api.example.com",
        rules: [wholeProxyRule, scopedProxyRule],
      }),
      null,
    );

    // findExistingRuleForConnection matches enabled matchedRule, exe path, or process name; skips process_filter
    assert.equal(
      lineageHelpers.findExistingRuleForConnection(
        { process_path: "c:\\apps\\app.exe", process_name: "app.exe" },
        null,
        [wholeProxyRule, scopedProxyRule, filteredRule],
      )?.id,
      "rule-whole",
    );
    assert.equal(
      lineageHelpers.findExistingRuleForConnection(
        { process_path: "C:\\Tools\\other.exe", process_name: "OTHER.EXE" },
        null,
        [wholeProxyRule, scopedProxyRule, filteredRule],
      )?.id,
      "rule-scoped",
    );
    assert.equal(
      lineageHelpers.findExistingRuleForConnection(
        { process_path: "C:\\Node\\node.exe", process_name: "node.exe" },
        null,
        [filteredRule],
      ),
      null,
    );

    // evaluateAppendTargetToScope & buildAppendTargetScopeEditJump exact host×port guard
    assert.deepEqual(
      lineageHelpers.evaluateAppendTargetToScope(
        { domains: ["api.openai.com"] },
        "new.example.com",
        undefined,
      ),
      { status: "exact", appendHost: "new.example.com" },
    );
    assert.deepEqual(
      lineageHelpers.evaluateAppendTargetToScope(
        { domains: ["api.openai.com"] },
        "API.OPENAI.COM",
        undefined,
      ),
      { status: "already_covered" },
    );
    assert.deepEqual(
      lineageHelpers.evaluateAppendTargetToScope(
        { ip_targets: ["1.1.1.1"], ports: ["443"] },
        "1.1.1.1",
        443,
      ),
      { status: "already_covered" },
    );
    assert.deepEqual(
      lineageHelpers.evaluateAppendTargetToScope(
        { ip_targets: ["1.1.1.1"], ports: ["443"] },
        "2.2.2.2",
        443,
      ),
      { status: "exact", appendHost: "2.2.2.2", appendPort: 443 },
    );
    assert.deepEqual(
      lineageHelpers.evaluateAppendTargetToScope(
        { ip_targets: ["1.1.1.1"], ports: ["443"] },
        "2.2.2.2",
        8443,
      ),
      { status: "semantic_conflict" },
    );
    assert.deepEqual(
      lineageHelpers.evaluateAppendTargetToScope(
        { domains: ["api.openai.com"] },
        "2.2.2.2",
        8443,
      ),
      { status: "semantic_conflict" },
    );
    assert.deepEqual(
      lineageHelpers.evaluateAppendTargetToScope(
        { ports: ["443"] },
        "2.2.2.2",
        443,
      ),
      { status: "semantic_conflict" },
    );
    assert.deepEqual(
      lineageHelpers.evaluateAppendTargetToScope(
        { ip_targets: ["1.1.1.1"], ports: ["443", "8443"] },
        "2.2.2.2",
        443,
      ),
      { status: "semantic_conflict" },
    );

    const appendDom = lineageHelpers.buildAppendTargetScopeEditJump(scopedProxyRule, {
      domain_sni: "NEW.EXAMPLE.COM.",
      dst_ip: "1.2.3.4",
      dst_port: 443,
    });
    assert.equal(appendDom.ruleId, "rule-scoped");
    assert.equal(appendDom.appendTargetScopeHost, "new.example.com");
    assert.equal(appendDom.appendTargetScopePort, undefined);

    assert.equal(
      lineageHelpers.buildAppendTargetScopeEditJump(scopedProxyRule, {
        domain_sni: null,
        dst_ip: "203.0.113.5",
        dst_port: 8443,
      }),
      null,
    );

    const ipPortRule = {
      ...scopedProxyRule,
      id: "rule-ip-port",
      target_scope: { ip_targets: ["1.1.1.1"], ports: ["443"] },
    };
    const appendSamePort = lineageHelpers.buildAppendTargetScopeEditJump(ipPortRule, {
      domain_sni: null,
      dst_ip: "203.0.113.5",
      dst_port: 443,
    });
    assert.equal(appendSamePort.ruleId, "rule-ip-port");
    assert.equal(appendSamePort.appendTargetScopeHost, "203.0.113.5");
    assert.equal(appendSamePort.appendTargetScopePort, 443);
    assert.deepEqual(
      lineageHelpers.evaluateAppendTargetToScope(
        ipPortRule.target_scope,
        appendSamePort.appendTargetScopeHost,
        appendSamePort.appendTargetScopePort,
      ),
      { status: "exact", appendHost: "203.0.113.5", appendPort: 443 },
    );
    assert.equal(
      lineageHelpers.buildAppendTargetScopeEditJump(ipPortRule, {
        domain_sni: null,
        dst_ip: "203.0.113.5",
        dst_port: 8443,
      }),
      null,
    );
  });
});
