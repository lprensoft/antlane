import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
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
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-icon-font-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export * as Icons from "./src/components/Icons.tsx";
        export { UI_ICON_GLYPHS } from "./src/components/iconGlyphs.ts";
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

describe("icon font artifacts and consistency", () => {
  it("passes build-icon-font.mjs --check byte-for-byte", () => {
    const scriptPath = path.join(uiRoot, "scripts/build-icon-font.mjs");
    const output = execFileSync(process.execPath, [scriptPath, "--check"], {
      cwd: uiRoot,
      encoding: "utf8",
    });
    assert.match(output, /up to date/i);
  });

  it("produces a valid WOFF2 font header and unique PUA codepoints", () => {
    const woff2Path = path.join(uiRoot, "src/assets/fonts/antlane-icons.woff2");
    const buf = fs.readFileSync(woff2Path);
    assert.equal(buf.subarray(0, 4).toString("ascii"), "wOF2");

    const entries = Object.entries(mod.UI_ICON_GLYPHS);
    assert.equal(entries.length, 63);

    for (const name of [
      "antlane-mark",
      "chrome-minimize",
      "chrome-maximize",
      "chrome-restore",
      "chrome-close",
    ]) {
      assert.ok(name in mod.UI_ICON_GLYPHS, `missing expected glyph "${name}"`);
    }

    const seen = new Set();
    for (const [name, glyph] of entries) {
      assert.equal(glyph.length, 1, `glyph "${name}" must be a single BMP code unit`);
      const cp = glyph.codePointAt(0);
      assert.ok(
        cp >= 0xe000 && cp <= 0xf8ff,
        `glyph "${name}" codepoint 0x${cp.toString(16)} must be in Unicode PUA`,
      );
      assert.ok(!seen.has(cp), `duplicate codepoint 0x${cp.toString(16)} for "${name}"`);
      seen.add(cp);
    }
  });
});

describe("icon rendering safety and styling", () => {
  it("renders every exported icon as an empty span using data-glyph with aria-hidden", () => {
    const iconEntries = Object.entries(mod.Icons).filter(
      ([exportName, value]) => exportName.endsWith("Icon") && typeof value === "function",
    );
    assert.equal(iconEntries.length, 61);

    for (const [exportName, Component] of iconEntries) {
      const html = renderToStaticMarkup(React.createElement(Component));
      assert.match(
        html,
        /^<span\b[^>]*aria-hidden="true"[^>]*><\/span>$/,
        `${exportName} must render an empty aria-hidden span without text nodes: ${html}`,
      );
      assert.match(html, /\bdata-icon="[a-z0-9-]+"/, `${exportName} missing data-icon`);
      assert.match(html, /\bdata-glyph="[^"]+"/, `${exportName} missing data-glyph`);
      assert.ok(html.includes('class="ui-icon'), `${exportName} missing ui-icon class`);
    }
  });

  it("supports bold glyph variants for CheckIcon and XIcon", () => {
    assert.match(
      renderToStaticMarkup(React.createElement(mod.Icons.CheckIcon)),
      /data-icon="check"/,
    );
    assert.match(
      renderToStaticMarkup(React.createElement(mod.Icons.CheckIcon, { bold: true })),
      /data-icon="check-bold"/,
    );
    assert.match(
      renderToStaticMarkup(React.createElement(mod.Icons.XIcon)),
      /data-icon="x"/,
    );
    assert.match(
      renderToStaticMarkup(React.createElement(mod.Icons.XIcon, { bold: true })),
      /data-icon="x-bold"/,
    );
  });

  it("prevents text selection and renders glyphs via ::before in styles.css", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src/styles.css"), "utf8");
    const uiIconRule = /\.ui-icon\s*\{([^}]*)\}/.exec(css);
    assert.ok(uiIconRule, "missing .ui-icon CSS rule");
    assert.match(uiIconRule[1], /-webkit-user-select:\s*none\s*;/);
    assert.match(uiIconRule[1], /\buser-select:\s*none\s*;/);

    const beforeRule = /\.ui-icon::before\s*\{([^}]*)\}/.exec(css);
    assert.ok(beforeRule, "missing .ui-icon::before CSS rule");
    assert.match(beforeRule[1], /content:\s*attr\(data-glyph\)\s*;/);
  });
});
