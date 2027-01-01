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
let MAX_RESTORE_SCROLL_TOP;
let clampRestoreScrollTop;
let buildRelaunchViewState;
let sanitizeRelaunchViewState;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-view-state-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          MAX_RESTORE_SCROLL_TOP,
          clampRestoreScrollTop,
          buildRelaunchViewState,
          sanitizeRelaunchViewState,
        } from "./src/relaunchViewState.ts";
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
  MAX_RESTORE_SCROLL_TOP = mod.MAX_RESTORE_SCROLL_TOP;
  clampRestoreScrollTop = mod.clampRestoreScrollTop;
  buildRelaunchViewState = mod.buildRelaunchViewState;
  sanitizeRelaunchViewState = mod.sanitizeRelaunchViewState;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("buildRelaunchViewState", () => {
  it("keeps only page-relevant sub-tabs and omits zero scroll", () => {
    assert.deepEqual(
      buildRelaunchViewState({
        page: "proxies",
        proxySubTab: "groups",
        scrollTop: 0,
      }),
      {
        page: "proxies",
        proxy_sub_tab: "groups",
      },
    );

    assert.deepEqual(
      buildRelaunchViewState({
        page: "proxies",
        proxySubTab: "providers",
        routingSubTab: "templates",
        logsSubTab: "mihomo",
        trafficTab: "apps",
        trafficRange: "last_30d",
        scrollTop: 0,
      }),
      {
        page: "proxies",
        proxy_sub_tab: "providers",
      },
    );

    assert.deepEqual(
      buildRelaunchViewState({
        page: "routing",
        proxySubTab: "external",
        routingSubTab: "custom",
        scrollTop: 185.6,
      }),
      {
        page: "routing",
        routing_sub_tab: "custom",
        scroll_top: 186,
      },
    );

    assert.deepEqual(
      buildRelaunchViewState({
        page: "rules",
        rulesSubTab: "inbounds",
        proxySubTab: "external",
      }),
      {
        page: "rules",
        rules_sub_tab: "inbounds",
      },
    );

    assert.deepEqual(
      buildRelaunchViewState({
        page: "logs",
        logsSubTab: "mihomo",
      }),
      {
        page: "logs",
        logs_sub_tab: "mihomo",
      },
    );

    assert.deepEqual(
      buildRelaunchViewState({
        page: "traffic",
        trafficTab: "proxies",
        trafficRange: "last_month",
        scrollTop: 420,
      }),
      {
        page: "traffic",
        traffic_tab: "proxies",
        traffic_range: "last_month",
        scroll_top: 420,
      },
    );
  });

  it("clamps large scroll values and ignores invalid numbers", () => {
    assert.equal(clampRestoreScrollTop(-5), undefined);
    assert.equal(clampRestoreScrollTop(0), undefined);
    assert.equal(clampRestoreScrollTop(Number.NaN), undefined);
    assert.equal(clampRestoreScrollTop(Number.POSITIVE_INFINITY), undefined);
    assert.equal(clampRestoreScrollTop("120"), undefined);
    assert.equal(clampRestoreScrollTop(999_999), MAX_RESTORE_SCROLL_TOP);
    assert.equal(clampRestoreScrollTop(42.4), 42);
  });
});

describe("sanitizeRelaunchViewState", () => {
  it("accepts all valid pages and strips mismatched or unknown fields", () => {
    const pages = [
      "dashboard",
      "proxies",
      "rules",
      "routing",
      "profiles",
      "presets",
      "automation",
      "connections",
      "traffic",
      "logs",
      "settings",
    ];
    assert.deepEqual(
      sanitizeRelaunchViewState({
        page: "proxies",
        proxy_sub_tab: "groups",
        scroll_top: 120,
      }),
      {
        page: "proxies",
        proxy_sub_tab: "groups",
        scroll_top: 120,
      },
    );

    for (const page of pages) {
      const cleaned = sanitizeRelaunchViewState({
        page,
        proxy_sub_tab: "external",
        routing_sub_tab: "providers",
        rules_sub_tab: "inbounds",
        logs_sub_tab: "antlane",
        traffic_tab: "apps",
        traffic_range: "today",
        scroll_top: 240,
      });
      assert.ok(cleaned);
      assert.equal(cleaned.page, page);
      assert.equal(cleaned.scroll_top, 240);
      assert.equal(
        cleaned.proxy_sub_tab,
        page === "proxies" ? "external" : undefined,
      );
      assert.equal(
        cleaned.routing_sub_tab,
        page === "routing" ? "providers" : undefined,
      );
      assert.equal(
        cleaned.rules_sub_tab,
        page === "rules" ? "inbounds" : undefined,
      );
      assert.equal(
        cleaned.logs_sub_tab,
        page === "logs" ? "antlane" : undefined,
      );
      assert.equal(cleaned.traffic_tab, page === "traffic" ? "apps" : undefined);
      assert.equal(
        cleaned.traffic_range,
        page === "traffic" ? "today" : undefined,
      );
    }
  });

  it("rejects invalid pages and drops invalid sub-tabs or ranges", () => {
    assert.equal(sanitizeRelaunchViewState(null), null);
    assert.equal(sanitizeRelaunchViewState({}), null);
    assert.equal(sanitizeRelaunchViewState({ page: "invalid" }), null);

    assert.deepEqual(
      sanitizeRelaunchViewState({
        page: "traffic",
        traffic_tab: "domains",
        traffic_range: "last_24h",
      }),
      {
        page: "traffic",
        traffic_tab: "domains",
        traffic_range: "last_24h",
      },
    );

    assert.deepEqual(
      sanitizeRelaunchViewState({
        page: "traffic",
        traffic_tab: "invalid_tab",
        traffic_range: "last_7d",
        scroll_top: 500_000,
      }),
      {
        page: "traffic",
        scroll_top: MAX_RESTORE_SCROLL_TOP,
      },
    );
  });
});
