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
let ChangelogMarkdown;
let parseAllowedChangelogUrl;
let renderMarkdownBlocks;

function renderHtml(markdown, onOpenExternalUrl) {
  return renderToStaticMarkup(
    React.createElement(ChangelogMarkdown, {
      markdown,
      ...(onOpenExternalUrl ? { onOpenExternalUrl } : {}),
    }),
  );
}

function findElements(node, predicate, out = []) {
  if (Array.isArray(node)) {
    for (const child of node) {
      findElements(child, predicate, out);
    }
    return out;
  }
  if (node && typeof node === "object" && "type" in node && "props" in node) {
    if (predicate(node)) {
      out.push(node);
    }
    if (node.props && node.props.children !== undefined) {
      findElements(node.props.children, predicate, out);
    }
  }
  return out;
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-md-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export {
          ChangelogMarkdown,
          parseAllowedChangelogUrl,
          renderMarkdownBlocks,
        } from "./src/components/ChangelogMarkdown.tsx";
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
  ChangelogMarkdown = mod.ChangelogMarkdown;
  parseAllowedChangelogUrl = mod.parseAllowedChangelogUrl;
  renderMarkdownBlocks = mod.renderMarkdownBlocks;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("parseAllowedChangelogUrl", () => {
  it("accepts https URLs on github.com, linux.do, and their subdomains", () => {
    const accepted = [
      "https://github.com/wansyu",
      "https://github.com/lprensoft/antlane/pull/2",
      "https://docs.github.com/en/test",
      "https://github.com/user/repo/wiki/Page(2)",
      "https://linux.do",
      "https://linux.do/t/topic/123",
      "https://connect.linux.do/foo",
    ];
    for (const url of accepted) {
      const parsed = parseAllowedChangelogUrl(url);
      assert.ok(parsed && parsed.startsWith("https://"), `Expected ${url} to be accepted`);
    }
  });

  it("rejects non-https schemes, lookalike domains, userinfo, custom ports, and third-party hosts", () => {
    const rejected = [
      "",
      "   ",
      "http://github.com/wansyu",
      "http://linux.do",
      "https://evilgithub.com",
      "https://github.com.evil.com",
      "https://not-linux.do",
      "https://linux.do.evil.com",
      "https://github.com@evil.com/x",
      "https://user:pass@github.com/x",
      "https://github.com:8443/x",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "file:///C:/Windows/win.ini",
      "https://keepachangelog.com/en/1.1.0/",
      "https://github.com/" + "a".repeat(2050),
    ];
    for (const url of rejected) {
      assert.equal(parseAllowedChangelogUrl(url), null, `Expected ${url} to be rejected`);
    }
  });
});

describe("ChangelogMarkdown lists", () => {
  it("renders nested ordered lists with true nested <ol> and preserves parent numbering", () => {
    const md = [
      "1. 第一步",
      "   1. 子步骤",
      "2. 第二步",
    ].join("\n");

    const html = renderHtml(md);
    assert.equal(
      html,
      '<div class="update-md"><ol class="update-md-list is-ordered"><li>第一步<ol class="update-md-list is-ordered"><li>子步骤</li></ol></li><li>第二步</li></ol></div>',
    );
  });

  it("renders mixed nested lists (<ul> inside <ol> and <ol> inside <ul>)", () => {
    const md = [
      "1. 第一步",
      "   - 无序子项 A",
      "   - 无序子项 B",
      "2. 第二步",
      "",
      "- 外层无序",
      "  1. 有序子项",
    ].join("\n");

    const html = renderHtml(md);
    assert.ok(
      html.includes(
        '<ol class="update-md-list is-ordered"><li>第一步<ul class="update-md-list"><li>无序子项 A</li><li>无序子项 B</li></ul></li><li>第二步</li></ol>',
      ),
    );
    assert.ok(
      html.includes(
        '<ul class="update-md-list"><li>外层无序<ol class="update-md-list is-ordered"><li>有序子项</li></ol></li></ul>',
      ),
    );
  });

  it("supports loose lists with blank lines and preserves non-1 start attributes", () => {
    const looseMd = [
      "1. 第一步",
      "",
      "2. 第二步",
    ].join("\n");
    assert.equal(
      renderHtml(looseMd),
      '<div class="update-md"><ol class="update-md-list is-ordered"><li>第一步</li><li>第二步</li></ol></div>',
    );

    const interruptedMd = [
      "1. 第一步",
      "",
      "中间段落",
      "",
      "2. 第二步",
      "3. 第三步",
    ].join("\n");
    const interruptedHtml = renderHtml(interruptedMd);
    assert.ok(interruptedHtml.includes('<ol class="update-md-list is-ordered"><li>第一步</li></ol>'));
    assert.ok(
      interruptedHtml.includes('<ol class="update-md-list is-ordered" start="2"><li>第二步</li><li>第三步</li></ol>'),
    );
  });

  it("renders nested unordered lists as true nested <ul> elements", () => {
    const md = [
      "- 外层条目",
      "  - 内层条目 1",
      "  - 内层条目 2",
    ].join("\n");
    assert.equal(
      renderHtml(md),
      '<div class="update-md"><ul class="update-md-list"><li>外层条目<ul class="update-md-list"><li>内层条目 1</li><li>内层条目 2</li></ul></li></ul></div>',
    );
  });

  it("keeps ordered list continuity after blank lines in mixed lists", () => {
    const md = [
      "- 注意事项",
      "1. 第一步",
      "",
      "1. 第二步",
    ].join("\n");
    assert.equal(
      renderHtml(md),
      '<div class="update-md"><ul class="update-md-list"><li>注意事项</li></ul><ol class="update-md-list is-ordered"><li>第一步</li><li>第二步</li></ol></div>',
    );

    const nestedMixedMd = [
      "- 外层",
      "  1. 子项 1",
      "",
      "  2. 子项 2",
      "- 外层 2",
    ].join("\n");
    assert.equal(
      renderHtml(nestedMixedMd),
      '<div class="update-md"><ul class="update-md-list"><li>外层<ol class="update-md-list is-ordered"><li>子项 1</li><li>子项 2</li></ol></li><li>外层 2</li></ul></div>',
    );

    const nestedSwitchMd = [
      "1. 第一步",
      "   - 子项 A",
      "",
      "   1. 子项 B",
      "1. 第二步",
    ].join("\n");
    assert.equal(
      renderHtml(nestedSwitchMd),
      '<div class="update-md"><ol class="update-md-list is-ordered"><li>第一步<ul class="update-md-list"><li>子项 A</li></ul><ol class="update-md-list is-ordered"><li>子项 B</li></ol></li><li>第二步</li></ol></div>',
    );
  });

  it("handles 16,000 consecutive blank lines and 2,000 loose list items in linear time", () => {
    const manyBlankLines = "1. 第一步" + "\n".repeat(16000) + "2. 第二步";
    const looseItems = Array.from({ length: 2000 }, (_, i) => `${i + 1}. item ${i + 1}`).join("\n\n");

    const start = performance.now();
    const blankHtml = renderHtml(manyBlankLines);
    const looseHtml = renderHtml(looseItems);
    const elapsedMs = performance.now() - start;

    assert.equal(
      blankHtml,
      '<div class="update-md"><ol class="update-md-list is-ordered"><li>第一步</li><li>第二步</li></ol></div>',
    );
    assert.ok(looseHtml.startsWith('<div class="update-md"><ol class="update-md-list is-ordered"><li>item 1</li>'));
    assert.ok(elapsedMs < 200, `Expected linear-time list parsing (<200ms), got ${elapsedMs.toFixed(1)}ms`);
  });
});

describe("ChangelogMarkdown inline links, escapes, and blockquotes", () => {
  it("unescapes Markdown backslash escapes in link URLs and passes clean URL to click handler", () => {
    const md = "[wiki](https://github.com/user/repo/wiki/Page\\(2\\))";
    const expectedUrl = "https://github.com/user/repo/wiki/Page(2)";

    const html = renderHtml(md);
    assert.ok(html.includes(`href="${expectedUrl}"`), `Unexpected html: ${html}`);
    assert.ok(html.includes(`title="${expectedUrl}"`), `Unexpected html: ${html}`);

    const opened = [];
    const blocks = renderMarkdownBlocks(md, (url) => opened.push(url));
    const anchors = findElements(blocks, (el) => el.type === "a");
    assert.equal(anchors.length, 1);

    let prevented = false;
    anchors[0].props.onClick({
      preventDefault: () => {
        prevented = true;
      },
    });
    assert.equal(prevented, true);
    assert.deepEqual(opened, [expectedUrl]);

    let auxPrevented = false;
    anchors[0].props.onAuxClick({
      button: 1,
      preventDefault: () => {
        auxPrevented = true;
      },
    });
    assert.equal(auxPrevented, true);
    assert.deepEqual(opened, [expectedUrl, expectedUrl]);
  });

  it("handles escaped brackets in link labels, escaped scheme colons, and ASCII punctuation escapes in prose", () => {
    const md = "[foo \\[bar\\]](https://github.com/wansyu), [docs](https\\://github.com/user/repo), and \\*literal\\*";
    const html = renderHtml(md);
    assert.ok(
      html.includes(
        '<a class="update-md-link" href="https://github.com/wansyu" title="https://github.com/wansyu" rel="noopener noreferrer">foo [bar]</a>',
      ),
    );
    assert.ok(
      html.includes(
        '<a class="update-md-link" href="https://github.com/user/repo" title="https://github.com/user/repo" rel="noopener noreferrer">docs</a>',
      ),
    );
    assert.ok(html.includes("and *literal*"));
  });

  it("degrades disallowed link hosts/schemes to <span> and keeps non-URI brackets literal", () => {
    const md = [
      "> 第一段",
      ">",
      "> 第二段 [linux.do](https://linux.do/t/topic/123) [blocked](https://example.com/bad) [xss](javascript:alert(1))",
      "",
      "- **[`code-link`](https://github.com/lprensoft/antlane/pull/2)** ~~old~~ [foo](bar)",
    ].join("\n");

    const html = renderHtml(md);
    assert.ok(
      html.includes(
        '<blockquote class="update-md-blockquote"><p class="update-md-quote-p">第一段</p><p class="update-md-quote-p">第二段 <a class="update-md-link" href="https://linux.do/t/topic/123"',
      ),
    );
    assert.ok(!html.includes("https://example.com/bad"));
    assert.ok(html.includes("<span>blocked</span>"));
    assert.ok(!html.includes("javascript:alert"));
    assert.ok(html.includes("<span>xss</span>"));
    assert.ok(html.includes('<code class="update-md-code">code-link</code>'));
    assert.ok(html.includes("<del>old</del>"));
    assert.ok(html.includes("[foo](bar)"));
  });

  it("handles pathological unclosed brackets, nested invalid links, and delimiters in linear time", () => {
    const cases = [
      "[".repeat(16000),
      "[".repeat(16000) + "a](https://github.com/wansyu)",
      "[".repeat(5000) + "x" + "](bad )".repeat(5000),
      "[".repeat(5000) + "x" + "](https://github.com/a\\ b)".repeat(5000),
      "[".repeat(3000) + "x" + '](https://github.com/a "t\\\\" '.repeat(3000) + ")".repeat(3000),
      "[]((".repeat(8000),
      "**".repeat(8000),
      "**unclosed " + "a ".repeat(8000),
      "`unclosed " + "[a](".repeat(4000),
    ];

    const start = performance.now();
    for (const input of cases) {
      const html = renderHtml(input);
      assert.ok(html.startsWith('<div class="update-md">'));
    }
    const elapsedMs = performance.now() - start;
    assert.ok(elapsedMs < 250, `Expected linear-time rendering (<250ms), got ${elapsedMs.toFixed(1)}ms`);
  });

  it("renders CHANGELOG.md v0.8.0 bilingual sections cleanly", () => {
    const changelogText = fs.readFileSync(path.join(repoRoot, "CHANGELOG.md"), "utf8").replace(/\r\n/g, "\n");
    const v080Start = changelogText.indexOf("## [0.8.0]");
    const v071Start = changelogText.indexOf("## [0.7.1]");
    assert.ok(v080Start !== -1 && v071Start > v080Start);
    const v080Section = changelogText.slice(v080Start, v071Start);

    const zhStart = v080Section.indexOf("### 中文说明") + "### 中文说明".length;
    const sepIdx = v080Section.indexOf("\n---\n", zhStart);
    const zhNotes = v080Section.slice(zhStart, sepIdx).trim();

    const enStart = v080Section.indexOf("### English") + "### English".length;
    const enNotes = v080Section.slice(enStart).trim();

    let totalLinks = 0;
    let totalBlockquotes = 0;
    for (const [label, notes] of [["zh", zhNotes], ["en", enNotes]]) {
      const html = renderHtml(notes);
      assert.ok(html.includes('<blockquote class="update-md-blockquote">'), `${label}: missing blockquote`);
      assert.ok(!html.includes("&gt; 特别感谢") && !html.includes("&gt; Special thanks"), `${label}: raw > leaked`);
      assert.ok(!html.includes("](https://") && !html.includes("](http://"), `${label}: raw link syntax leaked`);
      totalBlockquotes += (html.match(/<blockquote class="update-md-blockquote">/g) || []).length;
      totalLinks += (html.match(/<a class="update-md-link"/g) || []).length;
    }

    assert.equal(totalBlockquotes, 2);
    assert.equal(totalLinks, 40);
  });
});
