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
let compactConnectionEvents;
let resolveSelectedConnectionDetail;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-conn-log-detail-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          compactConnectionEvents,
          resolveSelectedConnectionDetail,
        } from "./src/connectionLogHelpers.ts";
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
  compactConnectionEvents = mod.compactConnectionEvents;
  resolveSelectedConnectionDetail = mod.resolveSelectedConnectionDetail;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function makeEvent(overrides = {}) {
  return {
    id: 1,
    timestamp_ms: 1000,
    pid: 1234,
    process_name: "chrome.exe",
    process_path: "C:\\chrome.exe",
    protocol: "TCP",
    dst_ip: "104.26.3.109",
    dst_port: 443,
    domain_sni: "cdk.hybgzs.com",
    decision: "PROXY",
    rule_name: "浏览器",
    ...overrides,
  };
}

describe("connectionLogHelpers", () => {
  it("resolves live enriched event from raw events even after it is filtered out of compactEvents", () => {
    const initial = makeEvent({ id: 10, mihomo_outbound: null, mihomo_rule: null });
    const enriched = makeEvent({
      id: 10,
      mihomo_outbound: "DIRECT",
      mihomo_rule: "DomainKeyword, hybgzs",
      mihomo_chains: ["DIRECT"],
    });

    // Under "proxy" filter, the enriched DIRECT event is excluded from compactEvents
    const rawEvents = [enriched];
    const filteredOut = [];
    const compactRows = compactConnectionEvents(filteredOut);

    const detail = resolveSelectedConnectionDetail(initial, rawEvents, compactRows);
    assert.ok(detail);
    assert.equal(detail.event.id, 10);
    assert.equal(detail.event.mihomo_outbound, "DIRECT");
    assert.equal(detail.event.mihomo_rule, "DomainKeyword, hybgzs");
    assert.equal(detail.count, 1);
  });

  it("tracks merged memberIds and returns live event with accurate merged count", () => {
    const older = makeEvent({
      id: 21,
      timestamp_ms: 1000,
      mihomo_outbound: null,
    });
    const newer = makeEvent({
      id: 22,
      timestamp_ms: 1100,
      mihomo_outbound: "DIRECT",
      mihomo_rule: "DomainKeyword, hybgzs",
    });
    const olderEnriched = {
      ...older,
      mihomo_outbound: "DIRECT",
      mihomo_rule: "DomainKeyword, hybgzs",
    };

    // UI displays newest-first: [newer, olderEnriched]
    const rawEvents = [olderEnriched, newer];
    const compactRows = compactConnectionEvents([newer, olderEnriched]);
    assert.equal(compactRows.length, 1);
    assert.equal(compactRows[0].event.id, 22);
    assert.equal(compactRows[0].count, 2);
    assert.deepEqual(compactRows[0].memberIds, [22, 21]);

    // Modal was opened on older event id=21 before enrichment arrived
    const detail = resolveSelectedConnectionDetail(older, rawEvents, compactRows);
    assert.ok(detail);
    assert.equal(detail.event.id, 21);
    assert.equal(detail.event.mihomo_outbound, "DIRECT");
    assert.equal(detail.count, 2);
  });

  it("returns null when no event is selected", () => {
    assert.equal(resolveSelectedConnectionDetail(null, [], []), null);
  });
});
