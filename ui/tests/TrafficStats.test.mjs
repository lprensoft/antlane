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
let mod;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-traffic-stats-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * from "./src/trafficStatsHelpers.ts";
        export {
          TRAFFIC_OTHER_DOMAINS_KEY,
          TRAFFIC_UNRESOLVED_DOMAIN_KEY,
        } from "./src/types.ts";
        export {
          buildRelaunchViewState,
          sanitizeRelaunchViewState,
        } from "./src/relaunchViewState.ts";
        export { translate } from "./src/i18n.ts";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    outfile: outFile,
  });

  mod = require(outFile);
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("TrafficStats sort state transitions", () => {
  it("defaults Name column to ascending and numeric columns to descending, then toggles", () => {
    assert.deepEqual(mod.getNextTrafficSort("download", "desc", "name"), {
      col: "name",
      dir: "asc",
    });
    assert.deepEqual(mod.getNextTrafficSort("name", "asc", "name"), {
      col: "name",
      dir: "desc",
    });
    assert.deepEqual(mod.getNextTrafficSort("name", "desc", "name"), {
      col: "name",
      dir: "asc",
    });
    assert.deepEqual(mod.getNextTrafficSort("name", "asc", "upload"), {
      col: "upload",
      dir: "desc",
    });
    assert.deepEqual(mod.getNextTrafficSort("upload", "desc", "upload"), {
      col: "upload",
      dir: "asc",
    });
    assert.deepEqual(mod.getNextTrafficSort("upload", "asc", "connections"), {
      col: "connections",
      dir: "desc",
    });
  });
});

describe("TrafficStats name sorting & sentinel pinning", () => {
  const resolveDomainLabel = (domain) => {
    if (domain === mod.TRAFFIC_OTHER_DOMAINS_KEY) return "AAA Other Domains";
    if (domain === mod.TRAFFIC_UNRESOLVED_DOMAIN_KEY) return "AAA Unresolved";
    return domain;
  };

  const getSampleDomains = () => [
    {
      domain: mod.TRAFFIC_OTHER_DOMAINS_KEY,
      upload_bytes: 5000,
      download_bytes: 9000,
      connections: 50,
    },
    {
      domain: "cdn10.example.com",
      upload_bytes: 100,
      download_bytes: 200,
      connections: 2,
    },
    {
      domain: mod.TRAFFIC_UNRESOLVED_DOMAIN_KEY,
      upload_bytes: 4000,
      download_bytes: 8000,
      connections: 40,
    },
    {
      domain: "cdn2.example.com",
      upload_bytes: 300,
      download_bytes: 600,
      connections: 6,
    },
    {
      domain: "Alpha.example.com",
      upload_bytes: 50,
      download_bytes: 150,
      connections: 1,
    },
  ];

  it("sorts domains numerically/case-insensitively and pins sentinels to bottom in both asc and desc", () => {
    const sampleDomains = getSampleDomains();
    const asc = mod.filterAndSortTrafficDomains({
      domains: sampleDomains,
      sortCol: "name",
      sortDir: "asc",
      locale: "en",
      searchQuery: "",
      resolveDomainLabel,
    });
    assert.deepEqual(
      asc.map((d) => d.domain),
      [
        "Alpha.example.com",
        "cdn2.example.com",
        "cdn10.example.com",
        mod.TRAFFIC_UNRESOLVED_DOMAIN_KEY,
        mod.TRAFFIC_OTHER_DOMAINS_KEY,
      ],
    );

    const desc = mod.filterAndSortTrafficDomains({
      domains: sampleDomains,
      sortCol: "name",
      sortDir: "desc",
      locale: "en",
      searchQuery: "",
      resolveDomainLabel,
    });
    assert.deepEqual(
      desc.map((d) => d.domain),
      [
        "cdn10.example.com",
        "cdn2.example.com",
        "Alpha.example.com",
        mod.TRAFFIC_UNRESOLVED_DOMAIN_KEY,
        mod.TRAFFIC_OTHER_DOMAINS_KEY,
      ],
    );
  });

  it("sorts sentinel domains normally by numeric metric when sorting by download/upload/connections", () => {
    const byDown = mod.filterAndSortTrafficDomains({
      domains: getSampleDomains(),
      sortCol: "download",
      sortDir: "desc",
      locale: "en",
      searchQuery: "",
      resolveDomainLabel,
    });
    assert.equal(byDown[0].domain, mod.TRAFFIC_OTHER_DOMAINS_KEY);
    assert.equal(byDown[1].domain, mod.TRAFFIC_UNRESOLVED_DOMAIN_KEY);
    assert.equal(byDown[2].domain, "cdn2.example.com");
  });

  it("applies name sorting consistently to proxies, apps, rules, and expanded rule children", () => {
    const proxies = mod.filterAndSortTrafficProxies({
      proxies: [
        { proxy_name: "HK-10", upload_bytes: 10, download_bytes: 100, connections: 1 },
        { proxy_name: "hk-2", upload_bytes: 20, download_bytes: 50, connections: 2 },
        { proxy_name: "US-1", upload_bytes: 30, download_bytes: 200, connections: 3 },
      ],
      sortCol: "name",
      sortDir: "asc",
      locale: "en",
      searchQuery: "",
    });
    assert.deepEqual(
      proxies.map((p) => p.proxy_name),
      ["hk-2", "HK-10", "US-1"],
    );

    const apps = mod.filterAndSortTrafficApps({
      apps: [
        { app_key: "a", app_name: "Tool 10", exe_path: "C:\\t10.exe", upload_bytes: 1, download_bytes: 1, connections: 1 },
        { app_key: "b", app_name: "tool 2", exe_path: "C:\\t2.exe", upload_bytes: 1, download_bytes: 1, connections: 1 },
      ],
      sortCol: "name",
      sortDir: "asc",
      locale: "en",
      searchQuery: "",
      resolveAppLabel: (a) => a.app_name,
    });
    assert.deepEqual(
      apps.map((a) => a.app_name),
      ["tool 2", "Tool 10"],
    );

    const rules = mod.filterAndSortTrafficRules({
      rules: [
        {
          rule_key: "r2",
          rule_name: "Rule 10",
          upload_bytes: 10,
          download_bytes: 10,
          connections: 1,
          apps: [
            { app_key: "x", app_name: "worker-10.exe", exe_path: "C:\\w10.exe", upload_bytes: 1, download_bytes: 1, connections: 1 },
            { app_key: "y", app_name: "worker-2.exe", exe_path: "C:\\w2.exe", upload_bytes: 1, download_bytes: 1, connections: 1 },
          ],
          domains: getSampleDomains(),
        },
        {
          rule_key: "r1",
          rule_name: "rule 2",
          upload_bytes: 10,
          download_bytes: 10,
          connections: 1,
          apps: [],
          domains: [],
        },
      ],
      sortCol: "name",
      sortDir: "asc",
      locale: "en",
      searchQuery: "",
      isElevated: true,
      resolveRuleLabel: (r) => r.rule_name,
      resolveAppLabel: (a) => a.app_name,
      resolveDomainLabel,
    });
    assert.deepEqual(
      rules.map((r) => r.rule_name),
      ["rule 2", "Rule 10"],
    );
    assert.deepEqual(
      rules[1].apps.map((a) => a.app_name),
      ["worker-2.exe", "worker-10.exe"],
    );
    assert.deepEqual(
      rules[1].domains.map((d) => d.domain),
      [
        "Alpha.example.com",
        "cdn2.example.com",
        "cdn10.example.com",
        mod.TRAFFIC_UNRESOLVED_DOMAIN_KEY,
        mod.TRAFFIC_OTHER_DOMAINS_KEY,
      ],
    );
  });
});

describe("TrafficStats search filtering", () => {
  const resolveDomainLabel = (domain) => {
    if (domain === mod.TRAFFIC_OTHER_DOMAINS_KEY) return "Other Domains";
    if (domain === mod.TRAFFIC_UNRESOLVED_DOMAIN_KEY) return "Direct IP / Unresolved";
    return domain;
  };

  const rules = [
    {
      rule_key: "r-browser",
      rule_name: "Chrome Browser",
      upload_bytes: 100,
      download_bytes: 1000,
      connections: 10,
      apps: [
        {
          app_key: "chrome",
          app_name: "chrome.exe",
          exe_path: "C:\\Program Files\\Google\\Chrome\\chrome.exe",
          upload_bytes: 80,
          download_bytes: 800,
          connections: 8,
        },
        {
          app_key: "helper",
          app_name: "crashpad.exe",
          exe_path: "C:\\Program Files\\Google\\Chrome\\crashpad.exe",
          upload_bytes: 20,
          download_bytes: 200,
          connections: 2,
        },
      ],
      domains: [
        { domain: "api.github.com", upload_bytes: 60, download_bytes: 700, connections: 5 },
        { domain: "docs.rs", upload_bytes: 40, download_bytes: 300, connections: 5 },
      ],
    },
    {
      rule_key: "r-cli",
      rule_name: "Terminal",
      upload_bytes: 50,
      download_bytes: 200,
      connections: 3,
      apps: [
        {
          app_key: "curl",
          app_name: "curl.exe",
          exe_path: "C:\\Tools\\curl.exe",
          upload_bytes: 50,
          download_bytes: 200,
          connections: 3,
        },
      ],
      domains: [
        { domain: "registry.npmjs.org", upload_bytes: 50, download_bytes: 200, connections: 3 },
      ],
    },
  ];

  it("matches rules by label, child app exe_path, or child domain and filters children accordingly", () => {
    // Match by child domain -> filters child domains and auto-prefers domains view
    const byDomain = mod.filterAndSortTrafficRules({
      rules,
      sortCol: "download",
      sortDir: "desc",
      locale: "en",
      searchQuery: "GITHUB",
      isElevated: true,
      resolveRuleLabel: (r) => r.rule_name,
      resolveAppLabel: (a) => a.app_name,
      resolveDomainLabel,
    });
    assert.equal(byDomain.length, 1);
    assert.equal(byDomain[0].rule_key, "r-browser");
    assert.equal(byDomain[0].autoPreferDomains, true);
    assert.deepEqual(
      byDomain[0].domains.map((d) => d.domain),
      ["api.github.com"],
    );
    assert.equal(byDomain[0].apps.length, 0);

    // Match by child exe_path -> keeps matching child app only
    const byPath = mod.filterAndSortTrafficRules({
      rules,
      sortCol: "download",
      sortDir: "desc",
      locale: "en",
      searchQuery: "c:\\tools",
      isElevated: true,
      resolveRuleLabel: (r) => r.rule_name,
      resolveAppLabel: (a) => a.app_name,
      resolveDomainLabel,
    });
    assert.equal(byPath.length, 1);
    assert.equal(byPath[0].rule_key, "r-cli");
    assert.equal(byPath[0].autoPreferDomains, false);
    assert.deepEqual(
      byPath[0].apps.map((a) => a.app_name),
      ["curl.exe"],
    );

    // Match by rule label -> preserves all children
    const byRule = mod.filterAndSortTrafficRules({
      rules,
      sortCol: "download",
      sortDir: "desc",
      locale: "en",
      searchQuery: "chrome",
      isElevated: true,
      resolveRuleLabel: (r) => r.rule_name,
      resolveAppLabel: (a) => a.app_name,
      resolveDomainLabel,
    });
    assert.equal(byRule.length, 1);
    assert.equal(byRule[0].apps.length, 2);
    assert.equal(byRule[0].domains.length, 2);
  });

  it("never leaks or matches child domains for standard users", () => {
    const stdByDomain = mod.filterAndSortTrafficRules({
      rules,
      sortCol: "download",
      sortDir: "desc",
      locale: "en",
      searchQuery: "github",
      isElevated: false,
      resolveRuleLabel: (r) => r.rule_name,
      resolveAppLabel: (a) => a.app_name,
      resolveDomainLabel,
    });
    assert.equal(stdByDomain.length, 0);

    const stdAll = mod.filterAndSortTrafficRules({
      rules,
      sortCol: "download",
      sortDir: "desc",
      locale: "en",
      searchQuery: "",
      isElevated: false,
      resolveRuleLabel: (r) => r.rule_name,
      resolveAppLabel: (a) => a.app_name,
      resolveDomainLabel,
    });
    assert.ok(stdAll.every((r) => r.domains.length === 0));
  });

  it("filters domains by raw domain or localized sentinel label", () => {
    const res = mod.filterAndSortTrafficDomains({
      domains: [
        { domain: "api.github.com", upload_bytes: 10, download_bytes: 20, connections: 1 },
        { domain: mod.TRAFFIC_UNRESOLVED_DOMAIN_KEY, upload_bytes: 5, download_bytes: 15, connections: 1 },
      ],
      sortCol: "download",
      sortDir: "desc",
      locale: "en",
      searchQuery: "direct ip",
      resolveDomainLabel,
    });
    assert.deepEqual(
      res.map((d) => d.domain),
      [mod.TRAFFIC_UNRESOLVED_DOMAIN_KEY],
    );
  });
});

describe("TrafficStats domains tab state & privilege enforcement", () => {
  it("redirects standard users from domains and apps tabs to rules", () => {
    assert.equal(mod.normalizeTrafficTabForPrivilege("domains", false), "rules");
    assert.equal(mod.normalizeTrafficTabForPrivilege("apps", false), "rules");
    assert.equal(mod.normalizeTrafficTabForPrivilege("proxies", false), "proxies");
    assert.equal(mod.normalizeTrafficTabForPrivilege("rules", false), "rules");

    assert.equal(mod.normalizeTrafficTabForPrivilege("domains", true), "domains");
    assert.equal(mod.normalizeTrafficTabForPrivilege("apps", true), "apps");
    assert.equal(mod.normalizeTrafficTabForPrivilege("domains", null), "domains");
  });

  it("preserves domains tab in relaunch view state", () => {
    const built = mod.buildRelaunchViewState({
      page: "traffic",
      trafficTab: "domains",
      trafficRange: "last_24h",
      scrollTop: 120,
    });
    assert.deepEqual(built, {
      page: "traffic",
      traffic_tab: "domains",
      traffic_range: "last_24h",
      scroll_top: 120,
    });

    const sanitized = mod.sanitizeRelaunchViewState(built);
    assert.deepEqual(sanitized, built);
  });

  it("includes all required new traffic i18n keys in all 4 locales", () => {
    const requiredKeys = [
      "traffic.tabDomains",
      "traffic.colName",
      "traffic.searchPlaceholder",
      "traffic.searchAria",
      "traffic.searchEmptyTitle",
      "traffic.searchEmptyDesc",
      "traffic.childViewApps",
      "traffic.childViewDomains",
      "traffic.childViewAria",
      "traffic.otherDomainsLabel",
      "traffic.unresolvedDomainLabel",
    ];
    for (const locale of ["zh-CN", "zh-TW", "en", "ru"]) {
      for (const key of requiredKeys) {
        const value = mod.translate(locale, key, { query: "test" });
        assert.equal(
          typeof value,
          "string",
          `missing key ${key} in locale ${locale}`,
        );
        assert.ok(
          value.trim().length > 0 && value !== key,
          `missing or untranslated key ${key} in locale ${locale}: ${value}`,
        );
      }
    }
  });
});
