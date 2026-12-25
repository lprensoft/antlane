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
const ts = require("typescript");

function readJsxAttrValue(attr, sourceFile) {
  if (!attr.initializer) return true;
  if (ts.isStringLiteral(attr.initializer)) return attr.initializer.text;
  if (ts.isJsxExpression(attr.initializer) && attr.initializer.expression) {
    const expr = attr.initializer.expression;
    if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) {
      return expr.text;
    }
    return expr.getText(sourceFile);
  }
  return attr.initializer.getText(sourceFile);
}

function collectExitGuardSegmentedControls(sourceText) {
  const sourceFile = ts.createSourceFile(
    "RulesPage.tsx",
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.TSX,
  );
  let exitGuardBody = null;
  function findBody(node) {
    if (exitGuardBody) return;
    if (ts.isJsxElement(node)) {
      const classAttr = node.openingElement.attributes.properties.find(
        (p) => ts.isJsxAttribute(p) && p.name.text === "className",
      );
      if (classAttr) {
        const cls = readJsxAttrValue(classAttr, sourceFile);
        if (typeof cls === "string" && cls.includes("rule-exit-guard-body")) {
          exitGuardBody = node;
          return;
        }
      }
    }
    ts.forEachChild(node, findBody);
  }
  findBody(sourceFile);
  if (!exitGuardBody) return null;

  const controls = [];
  function findControls(node) {
    if (ts.isJsxSelfClosingElement(node) || ts.isJsxOpeningElement(node)) {
      if (node.tagName.getText(sourceFile) === "SegmentedControl") {
        let size;
        let ariaLabel;
        for (const prop of node.attributes.properties) {
          if (!ts.isJsxAttribute(prop)) continue;
          if (prop.name.text === "size") {
            size = readJsxAttrValue(prop, sourceFile);
          } else if (prop.name.text === "ariaLabel") {
            const raw = readJsxAttrValue(prop, sourceFile);
            const keyMatch =
              typeof raw === "string" ? raw.match(/^t\("([^"]+)"\)$/) : null;
            ariaLabel = keyMatch ? keyMatch[1] : raw;
          }
        }
        controls.push({ ariaLabel, size });
      }
    }
    ts.forEachChild(node, findControls);
  }
  findControls(exitGuardBody);
  return controls;
}

let tmpDir;
let helpers;
let types;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-exit-guard-test-"));
  const helpersOut = path.join(tmpDir, "exitGuardHelpers.cjs");
  const typesOut = path.join(tmpDir, "types.cjs");
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/exitGuardHelpers.ts")],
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

describe("Exit Guard UI helpers", () => {
  it("normalizes and validates Exit Guard drafts with KS Failover guard", () => {
    const emptyDraft = helpers.createDefaultExitGuardDraft(null);
    const emptyRes = helpers.buildAndValidateExitGuardConfig(emptyDraft, true);
    assert.equal(emptyRes.config, null);
    assert.equal(emptyRes.errorKey, undefined);

    const validDraft = {
      ...emptyDraft,
      enabled: true,
      allowedCountriesText: " us, jp，SG us ",
      requiredAiServices: ["chatgpt", "claude"],
      maxRiskScoreText: "45",
      rejectDatacenter: true,
      driftMode: "country",
      pinnedIp: "203.0.113.10",
      pinnedCountryCode: "us",
      checkIntervalMinutes: 15,
      probeErrorThreshold: 3,
      blockUntilVerified: true,
      actionType: "failover",
      fallbackTarget: "JP-Backup",
      blockIfFallbackFails: true,
    };
    const res = helpers.buildAndValidateExitGuardConfig(validDraft, true);
    assert.equal(res.errorKey, undefined);
    assert.deepEqual(res.config.allowed_countries, ["US", "JP", "SG"]);
    assert.equal(res.config.max_risk_score, 45);
    assert.equal(res.config.pinned_country_code, "US");
    assert.deepEqual(res.config.action, {
      type: "failover",
      fallback_target: "JP-Backup",
      block_if_fallback_fails: true,
    });

    // Reject invalid country codes
    const badCc = helpers.buildAndValidateExitGuardConfig(
      { ...validDraft, allowedCountriesText: "US, USA" },
      true,
    );
    assert.equal(badCc.errorKey, "exitGuard.errInvalidCountry");

    // Reject invalid risk score
    const badRisk = helpers.buildAndValidateExitGuardConfig(
      { ...validDraft, maxRiskScoreText: "105" },
      true,
    );
    assert.equal(badRisk.errorKey, "exitGuard.errInvalidRisk");

    // Reject enabled failover without fallback target
    const missingFb = helpers.buildAndValidateExitGuardConfig(
      { ...validDraft, fallbackTarget: "   " },
      true,
    );
    assert.equal(missingFb.errorKey, "exitGuard.errMissingFallback");

    // Reject Kill Switch failover pointing to DIRECT / PASS / COMPATIBLE
    for (const directTarget of ["DIRECT", "pass", "Compatible"]) {
      const ksBad = helpers.buildAndValidateExitGuardConfig(
        { ...validDraft, fallbackTarget: directTarget },
        true,
      );
      assert.equal(ksBad.errorKey, "exitGuard.errKsDirectFallback");
    }
  });

  it("detects Country vs ExactIp drift and collects dashboard alert banner items", () => {
    const rule = {
      id: "r-1",
      name: "Cursor",
      enabled: true,
      match_mode: "process_name",
      pattern: "cursor.exe",
      include_children: true,
      kill_switch: true,
      action: { type: "proxy", proxy_id: types.BUILTIN_MIHOMO_PROXY_ID },
      exit_guard: {
        enabled: true,
        drift_mode: "country",
        pinned_ip: "1.1.1.1",
        pinned_country_code: "US",
      },
    };
    const sameCountry = {
      rule_id: "r-1",
      phase: "healthy",
      last_probe: { ip: "2.2.2.2", country_code: "US" },
    };
    assert.equal(helpers.isExitGuardDriftTriggered(rule, sameCountry), false);

    const driftedCountry = {
      rule_id: "r-1",
      phase: "tripped_block",
      reason: "出口国家/地区发生漂移：US -> DE",
      last_probe: { ip: "3.3.3.3", country_code: "DE" },
    };
    assert.equal(helpers.isExitGuardDriftTriggered(rule, driftedCountry), true);

    const exactIpRule = {
      ...rule,
      exit_guard: { ...rule.exit_guard, drift_mode: "exact_ip" },
    };
    assert.equal(helpers.isExitGuardDriftTriggered(exactIpRule, sameCountry), true);

    const alerts = helpers.collectDashboardExitGuardAlerts(
      [
        driftedCountry,
        { rule_id: "r-2", phase: "healthy" },
        { rule_id: "r-3", phase: "failover_active", active_target: "JP-Backup", reason: "High risk" },
        { rule_id: "r-4", phase: "alert", reason: "Alert only" },
      ],
      [rule, { ...rule, id: "r-3", name: "Claude" }],
    );
    assert.equal(alerts.length, 2);
    assert.equal(alerts[0].ruleName, "Cursor");
    assert.equal(alerts[0].phase, "tripped_block");
    assert.equal(alerts[1].ruleName, "Claude");
    assert.equal(alerts[1].phase, "failover_active");
  });

  it("gates TrafficStats domain-to-split-lane action strictly to elevated real Proxy rules and real domains", () => {
    const proxyRule = {
      id: "rule-proxy-1",
      name: "Cursor",
      enabled: true,
      match_mode: "process_name",
      pattern: "cursor.exe",
      include_children: true,
      kill_switch: true,
      action: { type: "proxy", proxy_id: types.BUILTIN_MIHOMO_PROXY_ID },
    };
    const directRule = {
      ...proxyRule,
      id: "rule-direct-1",
      action: { type: "direct" },
    };
    const rules = [proxyRule, directRule];

    assert.equal(
      helpers.canAddTrafficDomainToSplitLane({
        isElevated: true,
        ruleKey: "rule-proxy-1",
        domain: "crates.io",
        rules,
      })?.id,
      "rule-proxy-1",
    );

    // Non-elevated users never see the action
    assert.equal(
      helpers.canAddTrafficDomainToSplitLane({
        isElevated: false,
        ruleKey: "rule-proxy-1",
        domain: "crates.io",
        rules,
      }),
      null,
    );

    // Sentinel domains are excluded
    assert.equal(
      helpers.canAddTrafficDomainToSplitLane({
        isElevated: true,
        ruleKey: "rule-proxy-1",
        domain: types.TRAFFIC_OTHER_DOMAINS_KEY,
        rules,
      }),
      null,
    );
    assert.equal(
      helpers.canAddTrafficDomainToSplitLane({
        isElevated: true,
        ruleKey: "rule-proxy-1",
        domain: types.TRAFFIC_UNRESOLVED_DOMAIN_KEY,
        rules,
      }),
      null,
    );

    // Non-proxy rules & synthetic buckets are excluded
    assert.equal(
      helpers.canAddTrafficDomainToSplitLane({
        isElevated: true,
        ruleKey: "rule-direct-1",
        domain: "crates.io",
        rules,
      }),
      null,
    );
    assert.equal(
      helpers.canAddTrafficDomainToSplitLane({
        isElevated: true,
        ruleKey: types.TRAFFIC_MIXED_PORT_KEY,
        domain: "crates.io",
        rules,
      }),
      null,
    );

    assert.equal(helpers.buildSplitLaneDraftNameForDomain("+.crates.io"), "crates.io");
    assert.equal(helpers.countryCodeToFlagEmoji("US"), "🇺🇸");
    assert.equal(helpers.getExitGuardPhaseBadgeMeta("tripped_block").tone, "danger");
  });

  it("defines Exit Guard, Desktop Notifications, and Split-Lane jump keys across all 4 locales", () => {
    const i18nSrc = fs.readFileSync(path.join(uiRoot, "src/i18n.ts"), "utf8");
    const requiredKeys = [
      "settings.desktopNotificationsTitle",
      "settings.testNotificationBtn",
      "traffic.addToSplitLane",
      "exitGuard.sectionTitle",
      "exitGuard.sectionSubtitle",
      "exitGuard.driftCountry",
      "exitGuard.driftExactIp",
      "exitGuard.actionFailover",
      "exitGuard.blockUntilVerifiedLabel",
      "exitGuard.dashboardBannerBlocked",
      "exitGuard.acceptBaseline",
      "exitGuard.pause30m",
      "exitGuard.resumeGuard",
    ];
    for (const key of requiredKeys) {
      const matches = i18nSrc.match(new RegExp(`"${key.replace(".", "\\.")}":`, "g")) ?? [];
      assert.equal(
        matches.length,
        4,
        `Expected key "${key}" to appear in all 4 locales, found ${matches.length}`,
      );
    }
  });

  it("enforces shared collapsible panel markup, flex spacing, and rounded-rectangle geometry", () => {
    const rulesSrc = fs.readFileSync(path.join(uiRoot, "src/pages/RulesPage.tsx"), "utf8");
    const stylesSrc = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");

    assert.match(rulesSrc, /className="rule-adv-net rule-exit-guard-panel"/);
    assert.doesNotMatch(rulesSrc, /rule-adv-net-box|rule-adv-net-trigger/);

    const egControls = collectExitGuardSegmentedControls(rulesSrc);
    assert.ok(egControls, "Expected rule-exit-guard-body JSX element in RulesPage.tsx");
    assert.equal(
      egControls.length,
      3,
      `Expected 3 SegmentedControl components inside rule-exit-guard-body, found ${egControls.length}`,
    );
    assert.deepEqual(
      egControls.map((c) => c.ariaLabel).sort(),
      [
        "exitGuard.actionLabel",
        "exitGuard.driftModeLabel",
        "exitGuard.intervalLabel",
      ],
    );
    for (const ctrl of egControls) {
      assert.ok(
        ctrl.size === undefined || ctrl.size === "default",
        `Expected ${ctrl.ariaLabel} SegmentedControl to use default --control-height-md, got size=${JSON.stringify(ctrl.size)}`,
      );
    }

    // Sanity-check that the AST parser catches size="sm" even on generic <SegmentedControl<...>> elements.
    const genericSample = collectExitGuardSegmentedControls(
      `<div className="rule-exit-guard-body"><SegmentedControl<"a" | "b"> size="sm" ariaLabel={t("exitGuard.driftModeLabel")} /></div>`,
    );
    assert.deepEqual(genericSample, [
      { ariaLabel: "exitGuard.driftModeLabel", size: "sm" },
    ]);

    assert.doesNotMatch(
      stylesSrc,
      /\.rule-split-lane-panel\s*\{[^}]*margin-top\s*:/,
    );
    assert.match(
      stylesSrc,
      /\.rule-exit-guard-body\s*\{[^}]*padding:\s*12px\s+14px;/,
    );

    for (const cls of ["rule-eg-chip", "rule-exit-capsule", "rule-split-lane-chip"]) {
      const m = stylesSrc.match(new RegExp(`\\.${cls}\\s*\\{[^}]*border-radius:\\s*([^;]+);`));
      assert.ok(m, `Expected border-radius declaration for .${cls}`);
      assert.equal(m[1].trim(), "6px", `Expected .${cls} to use border-radius: 6px`);
    }

    const allowedPillSelector =
      /(::-webkit-scrollbar-thumb|-dot$|-track$|-bar$|\.dash-lane-legend\s*>\s*span::before$)/;
    const ruleRegex = /([^{}]+)\{([^{}]*)\}/g;
    let match;
    while ((match = ruleRegex.exec(stylesSrc)) !== null) {
      const rawSelectors = match[1].trim();
      const body = match[2];
      if (!/border-radius\s*:\s*9999?px/.test(body)) continue;
      for (const sel of rawSelectors.split(",").map((s) => s.trim()).filter(Boolean)) {
        assert.match(
          sel,
          allowedPillSelector,
          `Unexpected pill border-radius (999px) on selector "${sel}"`,
        );
      }
    }
  });
});
