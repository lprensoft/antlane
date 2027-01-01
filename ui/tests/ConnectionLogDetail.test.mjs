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
let resolveConnectionLogMetaDisplay;
let resolveConnectionProtocolDisplay;
let resolveSelectedConnectionDetail;
let translate;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-conn-log-detail-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          compactConnectionEvents,
          resolveConnectionLogMetaDisplay,
          resolveConnectionProtocolDisplay,
          resolveSelectedConnectionDetail,
        } from "./src/connectionLogHelpers.ts";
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
  const mod = require(outFile);
  compactConnectionEvents = mod.compactConnectionEvents;
  resolveConnectionLogMetaDisplay = mod.resolveConnectionLogMetaDisplay;
  resolveConnectionProtocolDisplay = mod.resolveConnectionProtocolDisplay;
  resolveSelectedConnectionDetail = mod.resolveSelectedConnectionDetail;
  translate = mod.translate;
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

  it("shows both rule text and outbound badge for App Rule rows with distinct proxy node", () => {
    const ev = makeEvent({
      rule_name: "Antigravity",
      mihomo_outbound: "TW 01",
      mihomo_chains: ["TW 01", "Proxy"],
      mihomo_rule: "MATCH",
    });
    const meta = resolveConnectionLogMetaDisplay(ev);
    assert.equal(meta.showRuleText, true);
    assert.equal(meta.showOutboundBadge, true);
    assert.equal(meta.outboundTooltip, "Proxy → TW 01\nMATCH");
  });

  it("hides duplicate rule text and shows outbound badge with tooltip for Mixed Port rows", () => {
    const ev = makeEvent({
      rule_name: "TW 01",
      mihomo_outbound: "TW 01",
      mihomo_chains: ["TW 01", "Proxy"],
      mihomo_rule: "DomainSuffix, google.com",
    });
    const meta = resolveConnectionLogMetaDisplay(ev);
    assert.equal(meta.showRuleText, false);
    assert.equal(meta.showOutboundBadge, true);
    assert.equal(meta.outboundTooltip, "Proxy → TW 01\nDomainSuffix, google.com");
  });

  it("hides outbound badge for DIRECT, REJECT, and REJECT-DROP rows", () => {
    for (const outbound of ["DIRECT", "direct", "REJECT", "REJECT-DROP"]) {
      const ev = makeEvent({
        rule_name: "Antigravity",
        mihomo_outbound: outbound,
        mihomo_chains: [outbound],
        mihomo_rule: "MATCH",
      });
      const meta = resolveConnectionLogMetaDisplay(ev);
      assert.equal(meta.showOutboundBadge, false, `Expected badge hidden for ${outbound}`);
      assert.equal(meta.showRuleText, true, `Expected rule text preserved for ${outbound}`);
      assert.equal(meta.outboundTooltip, "");
    }
  });

  it("styles .conn-outbound-text with rounded-rect border-radius instead of pill 999px", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src", "styles.css"), "utf8");
    const match = css.match(/\.conn-outbound-text\s*\{([^}]*)\}/);
    assert.ok(match, "Expected .conn-outbound-text CSS rule in styles.css");
    const block = match[1];
    assert.match(block, /border-radius:\s*6px;/);
    assert.doesNotMatch(block, /border-radius:\s*999px;/);
  });

  it("keeps .btn.is-warn neutral and unbolded at rest while preserving danger hover styling", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src", "styles.css"), "utf8");
    const warnMatch = css.match(/\.btn\.is-warn\s*\{([^}]*)\}/);
    assert.ok(warnMatch, "Expected .btn.is-warn CSS rule in styles.css");
    const warnBlock = warnMatch[1];
    assert.match(warnBlock, /border-color:\s*var\(--border\);/);
    assert.doesNotMatch(warnBlock, /font-weight:\s*600/);

    const hoverMatch = css.match(/\.btn\.is-warn:hover:not\(:disabled\)\s*\{([^}]*)\}/);
    assert.ok(hoverMatch, "Expected .btn.is-warn:hover:not(:disabled) CSS rule in styles.css");
    const hoverBlock = hoverMatch[1];
    assert.match(
      hoverBlock,
      /background:\s*color-mix\(in srgb,\s*var\(--danger\)\s*var\(--danger-soft-pct,\s*10%\),\s*var\(--input-bg\)\);/,
    );
    assert.match(hoverBlock, /border-color:\s*var\(--danger-border\);/);
    assert.match(hoverBlock, /color:\s*var\(--danger\);/);
  });

  it("defines understated text-only UDP/DNS protocol colors in both themes", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src", "styles.css"), "utf8");
    const darkMatch = css.match(/:root,\s*\[data-theme="dark"\]\s*\{([^}]*)\}/);
    const lightMatch = css.match(/\[data-theme="light"\]\s*\{([^}]*)\}/);
    assert.ok(darkMatch, "Expected dark theme block in styles.css");
    assert.ok(lightMatch, "Expected light theme block in styles.css");
    assert.match(darkMatch[1], /--proto-udp:\s*#[0-9a-fA-F]{6};/);
    assert.match(darkMatch[1], /--proto-dns:\s*#[0-9a-fA-F]{6};/);
    assert.match(lightMatch[1], /--proto-udp:\s*#[0-9a-fA-F]{6};/);
    assert.match(lightMatch[1], /--proto-dns:\s*#[0-9a-fA-F]{6};/);

    for (const [selector, token] of [
      [".conn-proto.is-udp", "--proto-udp"],
      [".conn-proto.is-dns", "--proto-dns"],
    ]) {
      const escaped = selector.replace(/\./g, "\\.");
      const match = css.match(new RegExp(`${escaped}\\s*\\{([^}]*)\\}`));
      assert.ok(match, `Expected ${selector} CSS rule in styles.css`);
      const block = match[1];
      assert.match(block, new RegExp(`color:\\s*var\\(${token}\\);`));
      assert.doesNotMatch(block, /background\s*:/);
      assert.doesNotMatch(block, /border\s*:/);
    }
  });

  it("resolves protocol display labels and tone classes with DNS priority and case tolerance", () => {
    for (const protocol of ["TCP", "tcp", " tcp "]) {
      assert.deepEqual(
        resolveConnectionProtocolDisplay({ protocol, decision: "proxy" }),
        { label: "TCP", toneClass: "" },
      );
    }

    for (const protocol of ["UDP", "udp", " udp "]) {
      assert.deepEqual(
        resolveConnectionProtocolDisplay({ protocol, decision: "proxy" }),
        { label: "UDP", toneClass: "is-udp" },
      );
    }

    for (const decision of ["dns_proxy", "DNS_PROXY", " dns_proxy "]) {
      for (const protocol of ["UDP", "TCP"]) {
        assert.deepEqual(
          resolveConnectionProtocolDisplay({ protocol, decision }),
          { label: "DNS", toneClass: "is-dns" },
        );
      }
    }

    assert.deepEqual(
      resolveConnectionProtocolDisplay({ protocol: "icmp", decision: "direct" }),
      { label: "ICMP", toneClass: "" },
    );
  });

  it("wires resolveConnectionProtocolDisplay and warn clear-logs button in ConnectionsPage", () => {
    const src = fs.readFileSync(
      path.join(uiRoot, "src", "pages", "ConnectionsPage.tsx"),
      "utf8",
    );
    assert.match(src, /resolveConnectionProtocolDisplay\(ev\)/);
    assert.match(
      src,
      /<Button\b(?:(?!<\/Button>)[\s\S])*?variant="warn"(?:(?!<\/Button>)[\s\S])*?t\("conn\.clearLogs"\)(?:(?!<\/Button>)[\s\S])*?<\/Button>/,
    );
  });

  it("unifies the live refresh indicator dot to accent green without legacy is-live-accent override", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src", "styles.css"), "utf8");
    const sysLogsSrc = fs.readFileSync(
      path.join(uiRoot, "src", "pages", "SystemLogsPage.tsx"),
      "utf8",
    );
    const dotMatch = css.match(
      /\.conn-recording-toggle\.is-recording\s+\.conn-recording-dot\s*\{([^}]*)\}/,
    );
    assert.ok(dotMatch, "Expected active .conn-recording-dot rule in styles.css");
    assert.match(dotMatch[1], /background:\s*var\(--accent\);/);
    assert.doesNotMatch(dotMatch[1], /var\(--danger\)/);
    assert.doesNotMatch(css, /is-live-accent/);
    assert.doesNotMatch(sysLogsSrc, /is-live-accent/);
  });

  it("aligns Connection Logs live refresh copy with System Logs across all locales", () => {
    for (const locale of ["zh-CN", "zh-TW", "en", "ru"]) {
      assert.equal(
        translate(locale, "conn.recording"),
        translate(locale, "logs.liveOn"),
        `Expected conn.recording to match logs.liveOn for ${locale}`,
      );
      assert.equal(
        translate(locale, "conn.paused"),
        translate(locale, "logs.livePaused"),
        `Expected conn.paused to match logs.livePaused for ${locale}`,
      );
      const aria = translate(locale, "conn.recordingAria");
      assert.ok(aria && aria.trim().length > 0, `Expected non-empty conn.recordingAria for ${locale}`);
    }
  });
});
