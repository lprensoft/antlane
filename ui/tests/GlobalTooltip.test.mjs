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
let React;
let renderToStaticMarkup;
let mod;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-tooltip-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export {
          GlobalTooltip,
          DEFAULT_TOOLTIP_DELAY_MS,
          WARM_TOOLTIP_DELAY_MS,
          WARM_TOOLTIP_WINDOW_MS,
          DEFAULT_TOOLTIP_GAP,
          DEFAULT_TOOLTIP_MARGIN,
          normalizeTooltipText,
          parseTooltipPlacement,
          resolveTooltipDelay,
          computeTooltipPosition,
        } from "./src/components/ui/GlobalTooltip.tsx";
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

  mod = require(outFile);
  React = mod.React;
  renderToStaticMarkup = mod.renderToStaticMarkup;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("normalizeTooltipText", () => {
  it("trims non-empty strings and rejects empty or nullish values", () => {
    assert.equal(mod.normalizeTooltipText("  最大化  "), "最大化");
    assert.equal(mod.normalizeTooltipText("   "), null);
    assert.equal(mod.normalizeTooltipText(""), null);
    assert.equal(mod.normalizeTooltipText(null), null);
    assert.equal(mod.normalizeTooltipText(undefined), null);
  });
});

describe("parseTooltipPlacement", () => {
  it("accepts valid placements and defaults to bottom", () => {
    assert.equal(mod.parseTooltipPlacement("bottom"), "bottom");
    assert.equal(mod.parseTooltipPlacement("top"), "top");
    assert.equal(mod.parseTooltipPlacement("left"), "left");
    assert.equal(mod.parseTooltipPlacement("right"), "right");
    assert.equal(mod.parseTooltipPlacement("invalid"), "bottom");
    assert.equal(mod.parseTooltipPlacement(null), "bottom");
    assert.equal(mod.parseTooltipPlacement(undefined), "bottom");
  });
});

describe("resolveTooltipDelay", () => {
  it("returns default delay when cold or outside warm window", () => {
    assert.equal(mod.resolveTooltipDelay(1000, null), mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(
      mod.resolveTooltipDelay(1000 + mod.WARM_TOOLTIP_WINDOW_MS + 1, 1000),
      mod.DEFAULT_TOOLTIP_DELAY_MS,
    );
    assert.equal(mod.resolveTooltipDelay(900, 1000), mod.DEFAULT_TOOLTIP_DELAY_MS);
  });

  it("returns warm delay within warm window", () => {
    assert.equal(mod.resolveTooltipDelay(1000, 1000), mod.WARM_TOOLTIP_DELAY_MS);
    assert.equal(
      mod.resolveTooltipDelay(1000 + mod.WARM_TOOLTIP_WINDOW_MS, 1000),
      mod.WARM_TOOLTIP_DELAY_MS,
    );
  });

  it("respects valid custom delay overrides including zero", () => {
    assert.equal(mod.resolveTooltipDelay(1000, null, "0"), 0);
    assert.equal(mod.resolveTooltipDelay(1000, 950, 0), 0);
    assert.equal(mod.resolveTooltipDelay(1000, 950, "250"), 250);
    assert.equal(mod.resolveTooltipDelay(1000, null, "-10"), mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(mod.resolveTooltipDelay(1000, null, "abc"), mod.DEFAULT_TOOLTIP_DELAY_MS);
  });
});

describe("computeTooltipPosition", () => {
  const viewport = { width: 1000, height: 700 };
  const tip = { width: 80, height: 28 };

  it("places tooltip centered below anchor by default", () => {
    const pos = mod.computeTooltipPosition(
      { top: 100, left: 460, bottom: 130, right: 540, width: 80, height: 30 },
      tip,
      viewport,
    );
    assert.equal(pos.placement, "bottom");
    assert.equal(pos.top, 130 + mod.DEFAULT_TOOLTIP_GAP);
    assert.equal(pos.left, 460);
  });

  it("clamps right-edge TitleBar buttons inside viewport margin", () => {
    const pos = mod.computeTooltipPosition(
      { top: 0, left: 954, bottom: 38, right: 1000, width: 46, height: 38 },
      { width: 64, height: 28 },
      viewport,
      "bottom",
    );
    assert.equal(pos.placement, "bottom");
    assert.equal(pos.top, 38 + mod.DEFAULT_TOOLTIP_GAP);
    assert.equal(pos.left, viewport.width - 64 - mod.DEFAULT_TOOLTIP_MARGIN);
    assert.ok(pos.left + 64 <= viewport.width - mod.DEFAULT_TOOLTIP_MARGIN);
  });

  it("clamps left-edge anchors inside viewport margin", () => {
    const pos = mod.computeTooltipPosition(
      { top: 100, left: 0, bottom: 128, right: 24, width: 24, height: 28 },
      { width: 120, height: 28 },
      viewport,
      "bottom",
    );
    assert.equal(pos.placement, "bottom");
    assert.equal(pos.left, mod.DEFAULT_TOOLTIP_MARGIN);
  });

  it("auto-flips from bottom to top near bottom viewport edge", () => {
    const pos = mod.computeTooltipPosition(
      { top: 660, left: 400, bottom: 690, right: 480, width: 80, height: 30 },
      tip,
      viewport,
      "bottom",
    );
    assert.equal(pos.placement, "top");
    assert.equal(pos.top, 660 - mod.DEFAULT_TOOLTIP_GAP - tip.height);
  });

  it("auto-flips from top to bottom near top viewport edge", () => {
    const pos = mod.computeTooltipPosition(
      { top: 4, left: 400, bottom: 34, right: 480, width: 80, height: 30 },
      tip,
      viewport,
      "top",
    );
    assert.equal(pos.placement, "bottom");
    assert.equal(pos.top, 34 + mod.DEFAULT_TOOLTIP_GAP);
  });

  it("supports left and right placements with horizontal auto-flip", () => {
    const rightPos = mod.computeTooltipPosition(
      { top: 300, left: 200, bottom: 330, right: 240, width: 40, height: 30 },
      tip,
      viewport,
      "right",
    );
    assert.equal(rightPos.placement, "right");
    assert.equal(rightPos.left, 240 + mod.DEFAULT_TOOLTIP_GAP);
    assert.equal(rightPos.top, 301);

    const flippedLeft = mod.computeTooltipPosition(
      { top: 300, left: 950, bottom: 330, right: 990, width: 40, height: 30 },
      tip,
      viewport,
      "right",
    );
    assert.equal(flippedLeft.placement, "left");
    assert.equal(flippedLeft.left, 950 - mod.DEFAULT_TOOLTIP_GAP - tip.width);

    const flippedRight = mod.computeTooltipPosition(
      { top: 300, left: 10, bottom: 330, right: 50, width: 40, height: 30 },
      tip,
      viewport,
      "left",
    );
    assert.equal(flippedRight.placement, "right");
    assert.equal(flippedRight.left, 50 + mod.DEFAULT_TOOLTIP_GAP);
  });
});

describe("GlobalTooltip SSR safety", () => {
  it("renders empty markup in Node without throwing", () => {
    const html = renderToStaticMarkup(React.createElement(mod.GlobalTooltip));
    assert.equal(html, "");
  });
});
