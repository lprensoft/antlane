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
const repoRoot = path.resolve(uiRoot, "..");
const require = createRequire(path.join(uiRoot, "package.json"));
const esbuild = require("esbuild");

let tmpDir;
let React;
let renderToStaticMarkup;
let LaneMap;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-lane-map-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export { LaneMap } from "./src/components/LaneMap.tsx";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    jsx: "automatic",
    outfile: outFile,
  });

  const mod = require(outFile);
  React = mod.React;
  renderToStaticMarkup = mod.renderToStaticMarkup;
  LaneMap = mod.LaneMap;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("LaneMap monochrome hub mark", () => {
  it("renders transparent monochrome inline SVG hub mark when unlocked", () => {
    const html = renderToStaticMarkup(
      React.createElement(LaneMap, {
        apps: [],
        outputs: [],
        state: "ok",
        hubLabel: "Antlane",
        hubSub: "Protected",
        speed: 2,
        killSwitchLabel: "Kill Switch",
      }),
    );

    const svgMatch = html.match(/<svg\b[^>]*class="lane-hub-logo"[^>]*>[\s\S]*?<\/svg>/);
    assert.ok(svgMatch, "expected inline <svg class=\"lane-hub-logo\"> in hub");
    assert.match(svgMatch[0], /viewBox="6 5 87 87"/);

    const paths = svgMatch[0].match(/<path\b[^>]*>/g) ?? [];
    assert.equal(paths.length, 2, "expected exactly 2 foreground paths without background tile");
    for (const p of paths) {
      assert.match(p, /fill="currentColor"/);
    }

    assert.doesNotMatch(html, /<img\b/i);
    assert.doesNotMatch(html, /app-icon\.png/i);
    assert.doesNotMatch(html, /#142748/i);
    assert.doesNotMatch(html, /lane-hub-lock/);
  });

  it("renders lock icon instead of hub logo when locked", () => {
    const html = renderToStaticMarkup(
      React.createElement(LaneMap, {
        apps: [],
        outputs: [],
        state: "locked",
        hubLabel: "Antlane",
        hubSub: "Locked",
        speed: 2,
        killSwitchLabel: "Kill Switch",
      }),
    );

    assert.match(html, /lane-hub-lock/);
    assert.doesNotMatch(html, /lane-hub-logo/);
  });

  it("uses theme text/muted colors in styles.css and drops unused app-icon.png", () => {
    const styles = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");

    const logoBlock = styles.match(/\.lane-hub-logo\s*\{([^}]*)\}/);
    assert.ok(logoBlock, "expected .lane-hub-logo rule in styles.css");
    assert.match(logoBlock[1], /\bcolor:\s*var\(--text\)\s*;/);

    const inactiveBlock = styles.match(
      /\.lane-map:not\(\.is-ok\):not\(\.is-locked\)\s+\.lane-hub-logo\s*\{([^}]*)\}/,
    );
    assert.ok(inactiveBlock, "expected inactive .lane-hub-logo rule in styles.css");
    assert.match(inactiveBlock[1], /\bcolor:\s*var\(--muted\)\s*;/);
    assert.doesNotMatch(inactiveBlock[1], /filter:\s*grayscale\(1\)/);

    assert.equal(
      fs.existsSync(path.join(uiRoot, "public/app-icon.png")),
      false,
      "ui/public/app-icon.png should be removed",
    );

    const genIconsScript = fs.readFileSync(
      path.join(repoRoot, "scripts/gen-icons.ps1"),
      "utf8",
    );
    assert.doesNotMatch(genIconsScript, /app-icon\.png/i);
  });
});
