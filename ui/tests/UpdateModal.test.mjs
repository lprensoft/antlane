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
let resolveUpdateModalView;
let canShowCurrentChangelogButton;
let pickReleaseNotes;
let resolveSafeReleaseHtmlUrl;
let getEmptyReleaseNotesKey;
let translate;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-update-modal-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          resolveUpdateModalView,
          canShowCurrentChangelogButton,
          pickReleaseNotes,
          resolveSafeReleaseHtmlUrl,
          getEmptyReleaseNotesKey,
        } from "./src/updateModalHelpers.ts";
        export { translate } from "./src/i18n.ts";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    outfile: outFile,
    plugins: [
      {
        name: "stub-tauri-api",
        setup(build) {
          build.onResolve({ filter: /^\.\.?\/api$/ }, () => ({
            path: "stub-api",
            namespace: "stub-api",
          }));
          build.onLoad({ filter: /.*/, namespace: "stub-api" }, () => ({
            contents:
              "export const api = { setAppLocale: async () => {}, openExternalUrl: async () => {} };",
            loader: "js",
          }));
        },
      },
    ],
  });

  const mod = require(outFile);
  resolveUpdateModalView = mod.resolveUpdateModalView;
  canShowCurrentChangelogButton = mod.canShowCurrentChangelogButton;
  pickReleaseNotes = mod.pickReleaseNotes;
  resolveSafeReleaseHtmlUrl = mod.resolveSafeReleaseHtmlUrl;
  getEmptyReleaseNotesKey = mod.getEmptyReleaseNotesKey;
  translate = mod.translate;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function makeReleaseEntry(overrides = {}) {
  return {
    version: "1.10.0",
    tag: "v1.10.0",
    name: "Antlane v1.10.0",
    published_at: "2027-01-01T00:00:00Z",
    prerelease: false,
    html_url: "https://github.com/lprensoft/antlane/releases/tag/v1.10.0",
    notes_zh: "#### 新增\n\n- 中文更新",
    notes_en: "#### Added\n\n- English update",
    notes_raw: "### 中文说明\n\n- 中文更新\n\n---\n\n### English\n\n- English update",
    ...overrides,
  };
}

function makeUpdateInfo(overrides = {}) {
  return {
    current_version: "1.10.0",
    has_update: false,
    latest_version: null,
    latest_tag: null,
    latest_html_url: null,
    asset_name: null,
    asset_size: null,
    releases: [],
    current_release: null,
    used_proxy_name: null,
    ...overrides,
  };
}

describe("updateModalHelpers", () => {
  it("resolveUpdateModalView returns null when closed or info missing", () => {
    assert.equal(resolveUpdateModalView(false, makeUpdateInfo()), null);
    assert.equal(resolveUpdateModalView(true, null), null);
    assert.equal(
      resolveUpdateModalView(
        false,
        makeUpdateInfo({ current_release: makeReleaseEntry() }),
      ),
      null,
    );
  });

  it("resolveUpdateModalView prioritizes update mode when has_update is true", () => {
    const nextRel = makeReleaseEntry({ version: "1.11.0", tag: "v1.11.0" });
    const curRel = makeReleaseEntry({ version: "1.10.0", tag: "v1.10.0" });
    const view = resolveUpdateModalView(
      true,
      makeUpdateInfo({
        has_update: true,
        latest_version: "1.11.0",
        latest_tag: "v1.11.0",
        releases: [nextRel],
        current_release: curRel,
      }),
    );
    assert.ok(view);
    assert.equal(view.mode, "update");
    assert.equal(view.version, "1.11.0");
    assert.deepEqual(view.releases, [nextRel]);
  });

  it("resolveUpdateModalView returns current_changelog mode when up to date with current_release", () => {
    const curRel = makeReleaseEntry();
    const view = resolveUpdateModalView(
      true,
      makeUpdateInfo({
        has_update: false,
        current_release: curRel,
      }),
    );
    assert.ok(view);
    assert.equal(view.mode, "current_changelog");
    assert.equal(view.version, "1.10.0");
    assert.deepEqual(view.release, curRel);
    assert.deepEqual(view.releases, [curRel]);
  });

  it("resolveUpdateModalView returns null when up to date without current_release", () => {
    assert.equal(
      resolveUpdateModalView(
        true,
        makeUpdateInfo({ has_update: false, current_release: null }),
      ),
      null,
    );
    assert.equal(
      resolveUpdateModalView(
        true,
        makeUpdateInfo({ has_update: false, current_release: undefined }),
      ),
      null,
    );
  });

  it("canShowCurrentChangelogButton checks up-to-date state and current_release", () => {
    assert.equal(canShowCurrentChangelogButton(null), false);
    assert.equal(
      canShowCurrentChangelogButton(
        makeUpdateInfo({ has_update: true, current_release: makeReleaseEntry() }),
      ),
      false,
    );
    assert.equal(
      canShowCurrentChangelogButton(
        makeUpdateInfo({ has_update: false, current_release: null }),
      ),
      false,
    );
    assert.equal(
      canShowCurrentChangelogButton(
        makeUpdateInfo({
          has_update: false,
          current_release: makeReleaseEntry(),
        }),
      ),
      true,
    );
  });

  it("pickReleaseNotes selects localized notes and falls back to notes_raw", () => {
    const entry = makeReleaseEntry();
    assert.equal(pickReleaseNotes(entry, "zh-CN"), entry.notes_zh);
    assert.equal(pickReleaseNotes(entry, "zh-TW"), entry.notes_zh);
    assert.equal(pickReleaseNotes(entry, "en"), entry.notes_en);
    assert.equal(pickReleaseNotes(entry, "ru"), entry.notes_en);

    const rawOnly = makeReleaseEntry({ notes_zh: null, notes_en: null });
    assert.equal(pickReleaseNotes(rawOnly, "zh-CN"), rawOnly.notes_raw);
    assert.equal(pickReleaseNotes(rawOnly, "en"), rawOnly.notes_raw);
  });

  it("resolveSafeReleaseHtmlUrl allows only trusted https release URLs", () => {
    assert.equal(
      resolveSafeReleaseHtmlUrl(makeReleaseEntry()),
      "https://github.com/lprensoft/antlane/releases/tag/v1.10.0",
    );
    assert.equal(
      resolveSafeReleaseHtmlUrl(
        makeReleaseEntry({ html_url: "javascript:alert(1)" }),
      ),
      null,
    );
    assert.equal(
      resolveSafeReleaseHtmlUrl(
        makeReleaseEntry({
          html_url: "http://github.com/lprensoft/antlane/releases/tag/v1.10.0",
        }),
      ),
      null,
    );
    assert.equal(
      resolveSafeReleaseHtmlUrl(
        makeReleaseEntry({ html_url: "https://evil.example/releases/v1.10.0" }),
      ),
      null,
    );
    assert.equal(resolveSafeReleaseHtmlUrl(null), null);
  });

  it("getEmptyReleaseNotesKey distinguishes unavailable notes from omitted notes", () => {
    assert.equal(
      getEmptyReleaseNotesKey(makeReleaseEntry({ notes_unavailable: true })),
      "update.notesUnavailable",
    );
    assert.equal(
      getEmptyReleaseNotesKey(makeReleaseEntry({ notes_unavailable: false })),
      "update.noNotes",
    );
    assert.equal(
      getEmptyReleaseNotesKey(makeReleaseEntry({ notes_unavailable: undefined })),
      "update.noNotes",
    );
  });

  it("provides localized strings for all new changelog keys in all 4 locales", () => {
    const keys = [
      "settings.versionChangelogBtn",
      "update.currentModalTitle",
      "update.currentModalSubtitle",
      "update.currentVersionBadge",
      "update.viewOnGithubBtn",
      "update.notesUnavailable",
    ];
    for (const locale of ["zh-CN", "zh-TW", "en", "ru"]) {
      for (const key of keys) {
        const value = translate(locale, key, { version: "1.10.0" });
        assert.equal(typeof value, "string");
        assert.ok(value.trim().length > 0, `${locale}:${key} should be non-empty`);
        assert.notEqual(value, key, `${locale}:${key} should be translated`);
      }
      const subtitle = translate(locale, "update.currentModalSubtitle");
      assert.ok(
        !/已是最新|latest version|последняя версия/i.test(subtitle),
        `${locale}:currentModalSubtitle should not assert up-to-date status: ${subtitle}`,
      );
    }
  });
});
