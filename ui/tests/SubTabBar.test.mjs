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
let SubTabBar;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-subtab-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export { SubTabBar } from "./src/components/ui/SubTabBar.tsx";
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
  SubTabBar = mod.SubTabBar;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("SubTabBar markup", () => {
  it("renders tablist, tabs, active state, compact class, and optional extra slot", () => {
    const html = renderToStaticMarkup(
      React.createElement(SubTabBar, {
        value: "mihomo",
        compact: true,
        ariaLabel: "System Logs",
        className: "custom-tabs",
        onChange: () => {},
        tabs: [
          { value: "antlane", label: "Antlane" },
          { value: "mihomo", label: "Built-in Core", count: 64 },
        ],
        extra: React.createElement("span", { className: "extra-slot" }, "log-level: info"),
      }),
    );

    assert.match(html, /class="subtab-row is-compact custom-tabs"/);
    assert.match(html, /role="tablist"/);
    assert.match(html, /aria-label="System Logs"/);
    assert.match(html, /class="subtab-row-extra"><span class="extra-slot">log-level: info<\/span><\/div>/);

    const buttons = html.match(/<button\b[^>]*>.*?<\/button>/g) ?? [];
    assert.equal(buttons.length, 2);
    assert.match(buttons[0], /role="tab"/);
    assert.match(buttons[0], /aria-selected="false"/);
    assert.match(buttons[0], /class="subtab-btn\s*"/);
    assert.match(buttons[0], /<span class="subtab-label">Antlane<\/span>/);
    assert.doesNotMatch(buttons[0], /subtab-count/);

    assert.match(buttons[1], /role="tab"/);
    assert.match(buttons[1], /aria-selected="true"/);
    assert.match(buttons[1], /class="subtab-btn active"/);
    assert.match(buttons[1], /<span class="subtab-label">Built-in Core<\/span>/);
    assert.match(buttons[1], /<span class="subtab-count">64<\/span>/);
  });

  it("renders count badge for 0 and omits it when count is undefined", () => {
    const html = renderToStaticMarkup(
      React.createElement(SubTabBar, {
        value: "mihomo",
        onChange: () => {},
        tabs: [
          { value: "mihomo", label: "Core" },
          { value: "providers", label: "Providers", count: 0 },
          { value: "external", label: "External", count: undefined },
        ],
      }),
    );

    const buttons = html.match(/<button\b[^>]*>.*?<\/button>/g) ?? [];
    assert.equal(buttons.length, 3);
    assert.doesNotMatch(buttons[0], /subtab-count/);
    assert.match(buttons[1], /<span class="subtab-count">0<\/span>/);
    assert.doesNotMatch(buttons[2], /subtab-count/);
    assert.doesNotMatch(html, /subtab-row-extra/);
  });

  it("applies disabled attribute when a tab is disabled", () => {
    const html = renderToStaticMarkup(
      React.createElement(SubTabBar, {
        value: "a",
        onChange: () => {},
        tabs: [
          { value: "a", label: "Enabled" },
          { value: "b", label: "Disabled", disabled: true },
        ],
      }),
    );

    const buttons = html.match(/<button\b[^>]*>/g) ?? [];
    assert.equal(buttons.length, 2);
    assert.doesNotMatch(buttons[0], /\bdisabled\b/);
    assert.match(buttons[1], /\bdisabled=""/);
  });
});
