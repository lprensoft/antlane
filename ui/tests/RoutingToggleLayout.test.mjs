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
let ToggleSwitch;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-routing-toggle-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export { ToggleSwitch } from "./src/components/Controls.tsx";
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
  ToggleSwitch = mod.ToggleSwitch;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("ToggleSwitch id forwarding", () => {
  it("forwards optional id onto the rendered switch button", () => {
    const html = renderToStaticMarkup(
      React.createElement(ToggleSwitch, {
        id: "routing-hide-injected-switch",
        checked: false,
        onChange: () => {},
        ariaLabel: "Hide app bindings",
        size: "sm",
      }),
    );
    assert.match(html, /id="routing-hide-injected-switch"/);
    assert.match(html, /role="switch"/);
  });
});

describe("RoutingRulesPage inline toggle styling and layout", () => {
  it("keeps .routing-hide-injected-toggle borderless and matching toolbar label style", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src", "styles.css"), "utf8");
    const match = css.match(/\.routing-hide-injected-toggle\s*\{([^}]*)\}/);
    assert.ok(match, "Expected .routing-hide-injected-toggle CSS rule in styles.css");
    const block = match[1];
    assert.doesNotMatch(block, /border\s*:/);
    assert.doesNotMatch(block, /background\s*:/);
    assert.match(block, /height:\s*var\(--control-height-sm\);/);
    assert.match(block, /font-weight:\s*500;/);
  });

  it("orders hide-app-bindings as label -> HelpTooltip -> ToggleSwitch linked by htmlFor/id", () => {
    const src = fs.readFileSync(
      path.join(uiRoot, "src", "pages", "RoutingRulesPage.tsx"),
      "utf8",
    );
    const start = src.indexOf('className="routing-hide-injected-toggle"');
    assert.ok(start >= 0, "Expected routing-hide-injected-toggle container");
    const section = src.slice(start, start + 1200);
    const labelCloseIdx = section.indexOf("</label>");
    const tooltipIdx = section.indexOf("<HelpTooltip");
    const switchIdx = section.indexOf("<ToggleSwitch");
    assert.ok(labelCloseIdx > 0, "Expected closing </label>");
    assert.ok(tooltipIdx > 0, "Expected <HelpTooltip>");
    assert.ok(switchIdx > 0, "Expected <ToggleSwitch>");
    assert.ok(labelCloseIdx < tooltipIdx, "Expected label to close before HelpTooltip");
    assert.ok(tooltipIdx < switchIdx, "Expected HelpTooltip before ToggleSwitch");
    assert.match(section, /htmlFor="routing-hide-injected-switch"/);
    assert.match(section, /id="routing-hide-injected-switch"/);
  });

  it("orders no-resolve toggle as label left and ToggleSwitch right", () => {
    const src = fs.readFileSync(
      path.join(uiRoot, "src", "pages", "RoutingRulesPage.tsx"),
      "utf8",
    );
    const start = src.indexOf('className="routing-no-resolve-toggle"');
    assert.ok(start >= 0, "Expected routing-no-resolve-toggle label");
    const end = src.indexOf("</label>", start);
    assert.ok(end > start, "Expected closing </label> for no-resolve toggle");
    const block = src.slice(start, end);
    const textIdx = block.indexOf('t("routing.noResolveLabel")');
    const switchIdx = block.indexOf("<ToggleSwitch");
    assert.ok(textIdx > 0 && switchIdx > 0, "Expected label text and ToggleSwitch");
    assert.ok(textIdx < switchIdx, "Expected no-resolve label before ToggleSwitch");
  });
});
