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
let formatDnsNameserverPolicyInput;
let parseDnsNameserverPolicyInput;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-dns-policy-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          formatDnsNameserverPolicyInput,
          parseDnsNameserverPolicyInput,
        } from "./src/dnsPolicy.ts";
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
  formatDnsNameserverPolicyInput = mod.formatDnsNameserverPolicyInput;
  parseDnsNameserverPolicyInput = mod.parseDnsNameserverPolicyInput;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("dnsPolicy helpers", () => {
  it("parses single/multiple servers, preserves '=' in params and spaces in #tags", () => {
    const input = [
      "",
      "  +.corp.example.com = 10.0.0.53 , https://dns.corp.example/dns-query?ecs=1#h3=true ",
      "+.ts.net, +.internal.local = 100.100.100.100",
      "+.overseas.example = https://1.1.1.1/dns-query#🚀 节点, 8.8.8.8",
      "   ",
    ].join("\n");

    const parsed = parseDnsNameserverPolicyInput(input);
    assert.equal(parsed.error, undefined);
    assert.deepEqual(parsed.entries, [
      {
        pattern: "+.corp.example.com",
        servers: ["10.0.0.53", "https://dns.corp.example/dns-query?ecs=1#h3=true"],
      },
      {
        pattern: "+.ts.net,+.internal.local",
        servers: ["100.100.100.100"],
      },
      {
        pattern: "+.overseas.example",
        servers: ["https://1.1.1.1/dns-query#🚀 节点", "8.8.8.8"],
      },
    ]);

    const formatted = formatDnsNameserverPolicyInput(parsed.entries);
    const reparsed = parseDnsNameserverPolicyInput(formatted);
    assert.equal(reparsed.error, undefined);
    assert.deepEqual(reparsed.entries, parsed.entries);
  });

  it("handles empty inputs", () => {
    assert.equal(formatDnsNameserverPolicyInput([]), "");
    assert.equal(formatDnsNameserverPolicyInput(undefined), "");
    assert.deepEqual(parseDnsNameserverPolicyInput("  \n\r\n "), { entries: [] });
  });

  it("reports missing_separator", () => {
    const res = parseDnsNameserverPolicyInput("+.corp.example.com 10.0.0.53");
    assert.deepEqual(res.error, {
      lineNumber: 1,
      line: "+.corp.example.com 10.0.0.53",
      reason: "missing_separator",
    });
  });

  it("reports empty_pattern for blank, whitespace, and empty comma segments", () => {
    assert.equal(
      parseDnsNameserverPolicyInput(" = 10.0.0.53").error?.reason,
      "empty_pattern",
    );
    assert.equal(
      parseDnsNameserverPolicyInput("+.corp example.com = 10.0.0.53").error?.reason,
      "empty_pattern",
    );
    assert.equal(
      parseDnsNameserverPolicyInput("+.a.internal,,+.b.internal = 10.0.0.53").error?.reason,
      "empty_pattern",
    );
  });

  it("reports empty_servers", () => {
    const res = parseDnsNameserverPolicyInput("\n+.ts.net = , , ");
    assert.deepEqual(res.error, {
      lineNumber: 2,
      line: "+.ts.net = , ,",
      reason: "empty_servers",
    });
  });

  it("reports duplicate_pattern case-insensitively", () => {
    const res = parseDnsNameserverPolicyInput(
      "+.ts.net = 100.100.100.100\n+.TS.NET = 10.0.0.53",
    );
    assert.deepEqual(res.error, {
      lineNumber: 2,
      line: "+.TS.NET = 10.0.0.53",
      reason: "duplicate_pattern",
    });
  });

  it("normalizes domain:/suffix:/full: and geosite:/rule-set: expressions", () => {
    const res = parseDnsNameserverPolicyInput(
      [
        "domain:corp.localtest, suffix:.sub.localtest, full:dc01.corp.localtest = 10.0.0.53",
        "GeoSite: cn , private = 10.0.0.54",
        "rule-set: corp , internal = 10.0.0.55",
      ].join("\n"),
    );
    assert.equal(res.error, undefined);
    assert.deepEqual(res.entries, [
      {
        pattern: "+.corp.localtest,+.sub.localtest,dc01.corp.localtest",
        servers: ["10.0.0.53"],
      },
      {
        pattern: "geosite:cn,private",
        servers: ["10.0.0.54"],
      },
      {
        pattern: "rule-set:corp,internal",
        servers: ["10.0.0.55"],
      },
    ]);
  });

  it("detects duplicates after normalization and across/within comma-combined keys", () => {
    for (const input of [
      "domain:corp.example.com = 10.0.0.53\n+.corp.example.com = 10.0.0.54",
      "+.lan,+.LAN = 10.0.0.53",
      "domain:corp.example.com,+.corp.example.com = 10.0.0.53",
      "+.lan,+.local = 10.0.0.53\n+.local = 10.0.0.54",
    ]) {
      assert.equal(
        parseDnsNameserverPolicyInput(input).error?.reason,
        "duplicate_pattern",
        `expected duplicate_pattern for:\n${input}`,
      );
    }
  });

  it("rejects unsupported prefixes and mixed geosite:/rule-set: lines", () => {
    for (const bad of [
      "keyword:foo = 10.0.0.53",
      "regexp:.* = 10.0.0.53",
      "+.a.com,geosite:cn = 10.0.0.53",
      "geosite:cn,+.a.com = 10.0.0.53",
      "geosite:cn,domain:foo = 10.0.0.53",
      "domain: = 10.0.0.53",
    ]) {
      assert.equal(
        parseDnsNameserverPolicyInput(bad).error?.reason,
        "invalid_pattern",
        `expected invalid_pattern for: ${bad}`,
      );
    }
    assert.equal(
      parseDnsNameserverPolicyInput("geosite: = 10.0.0.53").error?.reason,
      "empty_pattern",
    );
  });
});
