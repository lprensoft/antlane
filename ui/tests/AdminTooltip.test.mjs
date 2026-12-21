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
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-admin-tip-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export {
          isStandardUserAdminLocked,
          getAdminRequiredTooltip,
        } from "./src/adminTooltip.ts";
        export { translate } from "./src/i18n.ts";
        export { CustomSelect } from "./src/components/Controls.tsx";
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

describe("isStandardUserAdminLocked", () => {
  it("returns true only when service is online and isElevated is strictly false", () => {
    assert.equal(mod.isStandardUserAdminLocked(false, false), true);
    assert.equal(mod.isStandardUserAdminLocked(false, true), false);
    assert.equal(mod.isStandardUserAdminLocked(false, null), false);
    assert.equal(mod.isStandardUserAdminLocked(false, undefined), false);
    assert.equal(mod.isStandardUserAdminLocked(true, false), false);
    assert.equal(mod.isStandardUserAdminLocked(true, true), false);
    assert.equal(mod.isStandardUserAdminLocked(true, null), false);
  });
});

describe("getAdminRequiredTooltip", () => {
  const t = (key) => mod.translate("en", key);

  it("returns fallbackTitle when unlocked", () => {
    assert.equal(mod.getAdminRequiredTooltip(t, false), undefined);
    assert.equal(
      mod.getAdminRequiredTooltip(t, false, {
        actionLabel: "Edit",
        fallbackTitle: "Edit rule",
      }),
      "Edit rule",
    );
  });

  it("returns unified tip when locked without actionLabel", () => {
    assert.equal(
      mod.getAdminRequiredTooltip(t, true),
      mod.translate("en", "common.adminRequiredTip"),
    );
    assert.equal(
      mod.getAdminRequiredTooltip(t, true, { actionLabel: "   " }),
      mod.translate("en", "common.adminRequiredTip"),
    );
  });

  it("prefixes actionLabel for icon-only buttons when locked", () => {
    assert.equal(
      mod.getAdminRequiredTooltip(t, true, {
        actionLabel: "Delete",
        fallbackTitle: "Delete",
      }),
      `Delete — ${mod.translate("en", "common.adminRequiredTip")}`,
    );
  });
});

describe("common.adminRequiredTip i18n coverage", () => {
  it("provides non-empty copy in all supported locales", () => {
    for (const locale of ["zh-CN", "zh-TW", "en", "ru"]) {
      const value = mod.translate(locale, "common.adminRequiredTip");
      assert.equal(
        typeof value === "string" && value.trim().length > 0,
        true,
        `Missing common.adminRequiredTip for ${locale}`,
      );
    }
  });
});

describe("CustomSelect title prop", () => {
  it("forwards title onto the trigger button when disabled", () => {
    const html = renderToStaticMarkup(
      React.createElement(mod.CustomSelect, {
        value: "info",
        options: [{ value: "info", label: "Info" }],
        onChange: () => {},
        disabled: true,
        ariaLabel: "Log level",
        title: "Requires Administrator privileges.",
      }),
    );

    assert.match(html, /<button\b[^>]*disabled=""/);
    assert.match(html, /title="Requires Administrator privileges\."/);
  });
});
