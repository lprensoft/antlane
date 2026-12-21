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
let SegmentedControl;
let resolveRadioGroupTabStopIndex;
let resolveRadioGroupKeyTargetIndex;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-seg-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export {
          SegmentedControl,
          resolveRadioGroupTabStopIndex,
          resolveRadioGroupKeyTargetIndex,
        } from "./src/components/ui/SegmentedControl.tsx";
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
  SegmentedControl = mod.SegmentedControl;
  resolveRadioGroupTabStopIndex = mod.resolveRadioGroupTabStopIndex;
  resolveRadioGroupKeyTargetIndex = mod.resolveRadioGroupKeyTargetIndex;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("resolveRadioGroupTabStopIndex", () => {
  it("selects the active enabled option", () => {
    const opts = [
      { value: "system" },
      { value: "light" },
      { value: "dark" },
    ];
    assert.equal(resolveRadioGroupTabStopIndex(opts, "system"), 0);
    assert.equal(resolveRadioGroupTabStopIndex(opts, "light"), 1);
    assert.equal(resolveRadioGroupTabStopIndex(opts, "dark"), 2);
  });

  it("falls back to the first enabled option when active option is disabled or unmatched", () => {
    const opts = [
      { value: "system", disabled: true },
      { value: "light" },
      { value: "dark" },
    ];
    assert.equal(resolveRadioGroupTabStopIndex(opts, "system"), 1);
    assert.equal(resolveRadioGroupTabStopIndex(opts, "unknown"), 1);
  });

  it("returns -1 when group or all options are disabled", () => {
    const opts = [
      { value: "system", disabled: true },
      { value: "light", disabled: true },
    ];
    assert.equal(resolveRadioGroupTabStopIndex(opts, "system"), -1);
    assert.equal(
      resolveRadioGroupTabStopIndex([{ value: "a" }], "a", true),
      -1,
    );
  });
});

describe("resolveRadioGroupKeyTargetIndex", () => {
  it("wraps cyclically on ArrowRight/ArrowDown and ArrowLeft/ArrowUp", () => {
    const opts = [{}, {}, {}];
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 0, "ArrowRight"), 1);
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 2, "ArrowRight"), 0);
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 2, "ArrowDown"), 0);
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 0, "ArrowLeft"), 2);
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 0, "ArrowUp"), 2);
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 2, "ArrowLeft"), 1);
  });

  it("skips disabled options during arrow and Home/End navigation", () => {
    const opts = [
      { disabled: true },
      {},
      { disabled: true },
      {},
      { disabled: true },
    ];
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 1, "ArrowRight"), 3);
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 3, "ArrowRight"), 1);
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 1, "ArrowLeft"), 3);
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 3, "Home"), 1);
    assert.equal(resolveRadioGroupKeyTargetIndex(opts, 1, "End"), 3);
  });

  it("returns current index when only one enabled option exists and null for disabled/unrelated keys", () => {
    const singleEnabled = [{ disabled: true }, {}, { disabled: true }];
    assert.equal(
      resolveRadioGroupKeyTargetIndex(singleEnabled, 1, "ArrowRight"),
      1,
    );
    assert.equal(resolveRadioGroupKeyTargetIndex([{}, {}], 0, "Enter"), null);
    assert.equal(resolveRadioGroupKeyTargetIndex([{}, {}], 0, "Tab"), null);
    assert.equal(
      resolveRadioGroupKeyTargetIndex([{}, {}], 0, "ArrowRight", true),
      null,
    );
  });
});

describe("SegmentedControl markup", () => {
  it("renders roving tabindex, radio role, aria-checked, and aria-label in radiogroup mode", () => {
    const html = renderToStaticMarkup(
      React.createElement(SegmentedControl, {
        role: "radiogroup",
        tone: "surface",
        className: "theme-segmented",
        ariaLabel: "Select theme mode",
        value: "light",
        onChange: () => {},
        options: [
          {
            value: "system",
            label: "S",
            title: "Follow System",
            ariaLabel: "Follow System",
          },
          {
            value: "light",
            label: "L",
            title: "Light",
            ariaLabel: "Light",
          },
          {
            value: "dark",
            label: "D",
            title: "Dark",
            ariaLabel: "Dark",
          },
        ],
      }),
    );

    assert.match(html, /role="radiogroup"/);
    assert.match(html, /aria-label="Select theme mode"/);
    const buttons = html.match(/<button\b[^>]*>/g) ?? [];
    assert.equal(buttons.length, 3);
    assert.match(buttons[0], /role="radio"/);
    assert.match(buttons[0], /tabindex="-1"/);
    assert.match(buttons[0], /aria-checked="false"/);
    assert.match(buttons[0], /aria-label="Follow System"/);
    assert.match(buttons[1], /tabindex="0"/);
    assert.match(buttons[1], /aria-checked="true"/);
    assert.match(buttons[2], /tabindex="-1"/);
    assert.match(buttons[2], /aria-checked="false"/);
  });

  it("preserves aria-pressed and normal button tab order in group mode", () => {
    const html = renderToStaticMarkup(
      React.createElement(SegmentedControl, {
        ariaLabel: "Filter",
        value: "all",
        onChange: () => {},
        options: [
          { value: "all", label: "All" },
          { value: "proxy", label: "Proxy" },
        ],
      }),
    );

    assert.match(html, /role="group"/);
    assert.doesNotMatch(html, /role="radio"/);
    assert.doesNotMatch(html, /tabindex="-1"/);
    assert.match(html, /aria-pressed="true"/);
    assert.match(html, /aria-pressed="false"/);
  });

  it("renders group-level title on options and lets opt.title take precedence", () => {
    const html = renderToStaticMarkup(
      React.createElement(SegmentedControl, {
        ariaLabel: "Fallback",
        title: "Requires admin",
        disabled: true,
        value: "a",
        onChange: () => {},
        options: [
          { value: "a", label: "A" },
          { value: "b", label: "B", title: "Custom option tip" },
        ],
      }),
    );

    const buttons = html.match(/<button\b[^>]*>/g) ?? [];
    assert.equal(buttons.length, 2);
    assert.match(buttons[0], /title="Requires admin"/);
    assert.match(buttons[1], /title="Custom option tip"/);
  });
});
