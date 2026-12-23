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
let scrollActiveSubTabIntoView;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-subtab-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export {
          SubTabBar,
          scrollActiveSubTabIntoView,
        } from "./src/components/ui/SubTabBar.tsx";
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
  scrollActiveSubTabIntoView = mod.scrollActiveSubTabIntoView;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function extractCssBlockVars(css, headerPattern) {
  const match = headerPattern.exec(css);
  assert.ok(match, `Missing CSS block matching ${headerPattern}`);
  const start = css.indexOf("{", match.index) + 1;
  let depth = 1;
  let idx = start;
  while (idx < css.length && depth > 0) {
    if (css[idx] === "{") depth += 1;
    else if (css[idx] === "}") depth -= 1;
    idx += 1;
  }
  const body = css.slice(start, idx - 1);
  const vars = {};
  for (const [, name, value] of body.matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
    vars[name] = value.trim();
  }
  return vars;
}

function resolveCssVar(vars, value) {
  let current = value.trim();
  for (let i = 0; i < 6; i += 1) {
    const varMatch = /^var\(\s*(--[a-z0-9-]+)\s*\)$/i.exec(current);
    if (!varMatch) return current;
    assert.ok(vars[varMatch[1]], `Unresolved CSS custom property ${varMatch[1]}`);
    current = vars[varMatch[1]].trim();
  }
  assert.fail(`Cyclic CSS custom property reference: ${value}`);
}

function parseColor(raw) {
  const hex = /^#([0-9a-f]{6})$/i.exec(raw);
  if (hex) {
    return {
      r: parseInt(hex[1].slice(0, 2), 16),
      g: parseInt(hex[1].slice(2, 4), 16),
      b: parseInt(hex[1].slice(4, 6), 16),
      a: 1,
    };
  }
  const rgba = /^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$/i.exec(raw);
  if (rgba) {
    return {
      r: Number(rgba[1]),
      g: Number(rgba[2]),
      b: Number(rgba[3]),
      a: rgba[4] === undefined ? 1 : Number(rgba[4]),
    };
  }
  assert.fail(`Unsupported CSS color value: ${raw}`);
}

function blendOver(fg, bg) {
  return {
    r: Math.round(fg.r * fg.a + bg.r * (1 - fg.a)),
    g: Math.round(fg.g * fg.a + bg.g * (1 - fg.a)),
    b: Math.round(fg.b * fg.a + bg.b * (1 - fg.a)),
    a: 1,
  };
}

function relativeLuminance({ r, g, b }) {
  const chan = (v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * chan(r) + 0.7152 * chan(g) + 0.0722 * chan(b);
}

function contrastRatio(fg, bg) {
  const l1 = relativeLuminance(fg);
  const l2 = relativeLuminance(bg);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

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

describe("scrollActiveSubTabIntoView", () => {
  it("scrolls the selected tab into view with nearest alignment", () => {
    const calls = [];
    const tablist = {
      querySelector(selector) {
        assert.equal(selector, '[role="tab"][aria-selected="true"]');
        return {
          scrollIntoView(opts) {
            calls.push(opts);
          },
        };
      },
    };

    scrollActiveSubTabIntoView(tablist);
    assert.deepEqual(calls, [{ block: "nearest", inline: "nearest" }]);
  });

  it("safely no-ops when tablist is null, has no active tab, or lacks scrollIntoView", () => {
    assert.doesNotThrow(() => scrollActiveSubTabIntoView(null));
    assert.doesNotThrow(() =>
      scrollActiveSubTabIntoView({ querySelector: () => null }),
    );
    assert.doesNotThrow(() =>
      scrollActiveSubTabIntoView({ querySelector: () => ({}) }),
    );
  });
});

describe("SubTabBar CSS contrast and narrow-window layout", () => {
  const css = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");

  it("keeps count badge text at or above WCAG AA 4.5:1 contrast in light and dark themes", () => {
    const darkVars = extractCssBlockVars(css, /:root,\s*\[data-theme="dark"\]\s*\{/);
    const lightVars = {
      ...darkVars,
      ...extractCssBlockVars(css, /\[data-theme="light"\]\s*\{/),
    };

    const inactiveRule = /\.subtab-count\s*\{([^}]*background:[^}]*)\}/.exec(css);
    const activeRule = /\.subtab-btn\.active\s+\.subtab-count\s*\{([^}]*)\}/.exec(css);
    assert.ok(inactiveRule, "Missing .subtab-count rule");
    assert.ok(activeRule, "Missing .subtab-btn.active .subtab-count rule");
    assert.match(inactiveRule[1], /color:\s*var\(--text-secondary\)\s*;/);
    assert.match(activeRule[1], /color:\s*var\(--subtab-count-active-fg\)\s*;/);

    for (const [themeName, vars] of [
      ["dark", darkVars],
      ["light", lightVars],
    ]) {
      const paneBg = parseColor(resolveCssVar(vars, vars["--pane-bg"]));
      const inactiveBg = blendOver(
        parseColor(resolveCssVar(vars, vars["--nav-count-bg"])),
        paneBg,
      );
      const inactiveFg = parseColor(resolveCssVar(vars, vars["--text-secondary"]));
      const inactiveRatio = contrastRatio(inactiveFg, inactiveBg);
      assert.ok(
        inactiveRatio >= 4.5,
        `${themeName} inactive .subtab-count contrast ${inactiveRatio.toFixed(2)}:1 < 4.5:1`,
      );

      const activeBg = blendOver(
        parseColor(resolveCssVar(vars, vars["--accent-soft"])),
        paneBg,
      );
      const activeFg = parseColor(
        resolveCssVar(vars, vars["--subtab-count-active-fg"]),
      );
      const activeRatio = contrastRatio(activeFg, activeBg);
      assert.ok(
        activeRatio >= 4.5,
        `${themeName} active .subtab-count contrast ${activeRatio.toFixed(2)}:1 < 4.5:1`,
      );
    }
  });

  it("places compact max-width: 960px subtab overrides after base .subtab-btn rules", () => {
    const baseBtnIdx = css.indexOf(".subtab-btn {");
    assert.ok(baseBtnIdx >= 0, "Missing base .subtab-btn rule");

    const mediaBlockMatch = /@media\s*\(max-width:\s*960px\)\s*\{[\s\S]*?\.subtab-bar\s*\{[\s\S]*?\.subtab-btn\s*\{[\s\S]*?\.subtab-count\s*\{/.exec(
      css.slice(baseBtnIdx),
    );
    assert.ok(
      mediaBlockMatch,
      "Expected @media (max-width: 960px) overrides for .subtab-bar, .subtab-btn, and .subtab-count after base rules",
    );
    assert.match(css, /\.subtab-bar\s*\{[^}]*scroll-padding-inline:\s*12px\s*;/);
  });
});
