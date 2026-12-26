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
let shimHelpers;
let relaunchHelpers;
let types;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-shims-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as shimHelpers from "./src/shimHelpers.ts";
        export * as relaunchHelpers from "./src/relaunchViewState.ts";
        export * as types from "./src/types.ts";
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
  shimHelpers = mod.shimHelpers;
  relaunchHelpers = mod.relaunchHelpers;
  types = mod.types;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("shimHelpers", () => {
  it("validates and normalizes shim command names", () => {
    assert.deepEqual(shimHelpers.validateShimName("  Claude  "), {
      normalized: "claude",
      error: null,
    });
    assert.deepEqual(shimHelpers.validateShimName("my-tool_2"), {
      normalized: "my-tool_2",
      error: null,
    });
    assert.equal(shimHelpers.validateShimName("").error, "empty");
    assert.equal(shimHelpers.validateShimName("claude.exe").error, "has_dot");
    assert.equal(shimHelpers.validateShimName("sub/claude").error, "has_path");
    assert.equal(shimHelpers.validateShimName("-bad").error, "invalid_chars");
    assert.equal(shimHelpers.validateShimName("antlane").error, "reserved");
    assert.equal(shimHelpers.validateShimName("PowerShell").error, "reserved");
    assert.equal(shimHelpers.validateShimName("cmd").error, "reserved");
  });

  it("encodes and decodes unified proxy route selections losslessly", () => {
    assert.deepEqual(shimHelpers.encodeShimRouteSelection(""), {
      mihomo_target: null,
      proxy_selector: null,
    });
    assert.deepEqual(
      shimHelpers.encodeShimRouteSelection(
        shimHelpers.makeShimMihomoRouteOptionValue("Japan"),
      ),
      {
        mihomo_target: "Japan",
        proxy_selector: null,
      },
    );
    assert.equal(
      shimHelpers.decodeShimRouteSelection({
        mihomo_target: "US-Auto",
        proxy_selector: null,
      }),
      shimHelpers.makeShimMihomoRouteOptionValue("US-Auto"),
    );

    // UUID-based standalone proxy round-trip
    const proxyId = "11111111-2222-4333-8444-555555555555";
    const encodedUuid = shimHelpers.decodeShimRouteSelection({
      mihomo_target: null,
      proxy_selector: proxyId,
    });
    assert.equal(encodedUuid, shimHelpers.makeShimProxyRouteOptionValue(proxyId));
    assert.deepEqual(shimHelpers.encodeShimRouteSelection(encodedUuid), {
      mihomo_target: null,
      proxy_selector: proxyId,
    });

    // Standalone proxy referenced by NAME (even if missing from live proxies list)
    const encodedName = shimHelpers.decodeShimRouteSelection({
      mihomo_target: null,
      proxy_selector: "Tokyo-SOCKS",
    });
    assert.equal(encodedName, shimHelpers.makeShimProxyRouteOptionValue("Tokyo-SOCKS"));
    assert.deepEqual(shimHelpers.encodeShimRouteSelection(encodedName), {
      mihomo_target: null,
      proxy_selector: "Tokyo-SOCKS",
    });

    // Legacy antlane-custom-<hex> string still decodes cleanly to proxy_selector
    const encodedCustom = types.customProxyMihomoName(proxyId);
    assert.deepEqual(shimHelpers.encodeShimRouteSelection(encodedCustom), {
      mihomo_target: null,
      proxy_selector: proxyId,
    });
  });

  it("ui create save path passes overwrite: false and expected_updated_at_ms", () => {
    const src = fs.readFileSync(
      path.join(uiRoot, "src/components/ShimsTabPanel.tsx"),
      "utf8",
    );
    assert.match(
      src,
      /original_name:\s*editingOriginalName,\s*overwrite:\s*false,\s*expected_updated_at_ms:\s*editingOriginalName\s*\?\s*editingExpectedUpdatedAtMs\s*:\s*null/,
    );
  });

  it("extracts health flags and mode micro-tags", () => {
    const doctor = {
      shadowed_shims: ["claude"],
      missing_target_shims: ["codex"],
      missing_binary_shims: [],
      outdated_shims: ["claude"],
      resolved_targets: { claude: "C:\\tools\\claude.exe" },
    };
    assert.deepEqual(shimHelpers.getShimHealthFlags("Claude", doctor), {
      shadowed: true,
      missingTarget: false,
      missingBinary: false,
      outdated: true,
      resolvedTarget: "C:\\tools\\claude.exe",
    });

    assert.deepEqual(
      shimHelpers.formatShimModeTags({
        name: "claude",
        enabled: true,
        target_command: "claude.exe",
        fail_closed: true,
        include_children: false,
        allow_quic: true,
        bypass_tailscale: true,
        bypass_lan_direct: true,
        extra_args: [],
        created_at_ms: 0,
        updated_at_ms: 0,
      }),
      ["strict", "root_only", "quic", "bypass_ts", "bypass_lan"],
    );

    const tools = [
      { name: "claude", already_shimmed: true },
      { name: "codex", already_shimmed: false },
    ];
    assert.deepEqual(
      shimHelpers.filterUnshimmedDiscoveredTools(tools).map((t) => t.name),
      ["codex"],
    );
  });
});

describe("relaunchViewState shims sub-tab", () => {
  it("preserves rules_sub_tab = 'shims' across relaunch state sanitization", () => {
    const built = relaunchHelpers.buildRelaunchViewState({
      page: "rules",
      rulesSubTab: "shims",
    });
    assert.deepEqual(built, { page: "rules", rules_sub_tab: "shims" });
    assert.deepEqual(relaunchHelpers.sanitizeRelaunchViewState(built), built);
  });
});

describe("Shims UI conventions", () => {
  it("keeps shims CSS strictly rounded-rectangle with no pill radii", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");
    const marker = "/* ---- CLI Command Shims Tab";
    const start = css.indexOf(marker);
    assert.ok(start >= 0, "expected shims CSS section marker");
    const section = css.slice(start);
    assert.doesNotMatch(section, /border-radius\s*:\s*(999|9999)px/);
  });

  it("wires Shims tab cleanly into RulesPage ordered apps | shims | inbounds", () => {
    const src = fs.readFileSync(path.join(uiRoot, "src/pages/RulesPage.tsx"), "utf8");
    const appsIdx = src.indexOf('value: "apps"');
    const shimsIdx = src.indexOf('value: "shims"');
    const inboundsIdx = src.indexOf('value: "inbounds"');
    assert.ok(appsIdx > 0 && shimsIdx > appsIdx && inboundsIdx > shimsIdx);
    assert.ok(src.includes("<ShimsTabPanel"));
  });

  it("defines shims keys in all 4 locales", () => {
    const i18n = fs.readFileSync(path.join(uiRoot, "src/i18n.ts"), "utf8");
    const tabMatches = i18n.match(/"rules\.tabShims":/g) ?? [];
    assert.equal(tabMatches.length, 4);
    const titleMatches = i18n.match(/"shims\.pathTitle":/g) ?? [];
    assert.equal(titleMatches.length, 4);
  });
});
