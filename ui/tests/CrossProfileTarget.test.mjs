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
let types;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-xp-ui-test-"));
  const outFile = path.join(tmpDir, "types.cjs");
  await esbuild.build({
    entryPoints: [path.join(uiRoot, "src/types.ts")],
    bundle: true,
    platform: "node",
    format: "cjs",
    outfile: outFile,
  });
  types = require(outFile);
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("cross-profile static node target helpers", () => {
  const profileId = "12345678-1234-4234-8234-123456789abc";

  it("round-trips ASCII, CJK, emoji, commas, and surrounding spaces", () => {
    for (const raw of [
      "HK-01",
      "🇯🇵 东京 01",
      "Node, With, Commas & Spaces",
      " LeadingSpace ",
      "a",
      "ab",
      "abc",
    ]) {
      const encoded = types.crossProfileNodeMihomoName(profileId, raw);
      assert.ok(encoded, `expected encoded value for ${JSON.stringify(raw)}`);
      assert.equal(types.isCrossProfileMihomoName(encoded), true);
      assert.ok(encoded.startsWith(types.CROSS_PROFILE_NODE_KIND_PREFIX));
      assert.ok(!encoded.includes(","));
      assert.ok(!encoded.includes("="));
      assert.deepEqual(types.parseCrossProfileNodeMihomoName(`  ${encoded}  `), {
        profileId,
        nodeName: raw,
      });
    }
  });

  it("rejects malformed, non-canonical, and reserved inputs", () => {
    assert.equal(types.crossProfileNodeMihomoName("not-a-uuid", "HK-01"), null);
    assert.equal(types.crossProfileNodeMihomoName(profileId, ""), null);
    assert.equal(types.crossProfileNodeMihomoName(profileId, "   "), null);
    assert.equal(types.crossProfileNodeMihomoName(profileId, "bad\nname"), null);
    assert.equal(types.crossProfileNodeMihomoName(profileId, "antlane-custom-abc"), null);
    assert.equal(types.crossProfileNodeMihomoName(profileId, "antlane-xp-n-abc"), null);
    assert.equal(types.parseCrossProfileNodeMihomoName(""), null);
    assert.equal(types.parseCrossProfileNodeMihomoName("HK-01"), null);
    assert.equal(types.parseCrossProfileNodeMihomoName("antlane-xp-n-short-YQ"), null);
    // Padding & non-canonical trailing bits
    const hex = profileId.replace(/-/g, "");
    assert.equal(types.parseCrossProfileNodeMihomoName(`antlane-xp-n-${hex}-YQ==`), null);
    assert.equal(types.parseCrossProfileNodeMihomoName(`antlane-xp-n-${hex}-YR`), null);
    assert.equal(types.parseCrossProfileNodeMihomoName(`antlane-xp-n-${hex}-Y`), null);
    assert.equal(types.isCrossProfileMihomoName(`ANTLANE-XP-N-${hex}-YQ`), true);
    assert.equal(types.parseCrossProfileNodeMihomoName(`ANTLANE-XP-N-${hex}-YQ`), null);
  });

  it("formats cross-profile target displays using profile names when available", () => {
    const encoded = types.crossProfileNodeMihomoName(profileId, "🇯🇵 东京 01");
    assert.equal(
      types.formatCrossProfileTargetDisplay(encoded, [
        { id: profileId, name: "SubB" },
      ]),
      "SubB / 🇯🇵 东京 01",
    );
    assert.equal(types.formatCrossProfileTargetDisplay(encoded, []), "🇯🇵 东京 01");
    assert.equal(types.formatCrossProfileTargetDisplay("HK-01", []), null);
  });
});
