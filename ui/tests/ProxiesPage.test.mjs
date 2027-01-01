import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pagePath = path.resolve(__dirname, "../src/pages/ProxiesPage.tsx");

test("ProxiesPage declares resolveDialerProxyLabel before dialerProxyOptions (no TDZ)", () => {
  const src = fs.readFileSync(pagePath, "utf8");
  const resolverIdx = src.indexOf("const resolveDialerProxyLabel = useCallback(");
  const optionsIdx = src.indexOf("const dialerProxyOptions = useMemo");
  assert.ok(resolverIdx > -1, "expected resolveDialerProxyLabel wrapped in useCallback");
  assert.ok(optionsIdx > -1, "expected dialerProxyOptions useMemo");
  assert.ok(
    resolverIdx < optionsIdx,
    `resolveDialerProxyLabel (idx ${resolverIdx}) must be declared before dialerProxyOptions (idx ${optionsIdx}) to avoid TDZ ReferenceError`,
  );

  // Confirm resolveDialerProxyLabel is included in dialerProxyOptions dependency array
  const optionsEnd = src.indexOf("const resetProxyForm", optionsIdx);
  assert.ok(optionsEnd > optionsIdx);
  const optionsBlock = src.slice(optionsIdx, optionsEnd);
  assert.ok(
    optionsBlock.includes("resolveDialerProxyLabel,"),
    "dialerProxyOptions dependency array should include resolveDialerProxyLabel",
  );
  assert.ok(
    !optionsBlock.includes("eslint-disable-next-line react-hooks/exhaustive-deps"),
    "eslint-disable workaround should be removed",
  );
  assert.ok(
    optionsBlock.includes('t("proxies.dialerProxyUnavailable"'),
    "unavailable saved dialer_proxy fallback option should still be added",
  );
});

test("ProxiesPage includes saved custom proxy groups in dialerProxyOptions even when core is stopped", () => {
  const src = fs.readFileSync(pagePath, "utf8");
  const optionsIdx = src.indexOf("const dialerProxyOptions = useMemo");
  const optionsEnd = src.indexOf("const groupMemberOptions = useMemo", optionsIdx);
  assert.ok(optionsIdx > -1 && optionsEnd > optionsIdx);
  const block = src.slice(optionsIdx, optionsEnd);
  assert.ok(
    block.includes("for (const g of customProxyGroups)"),
    "dialerProxyOptions must include saved customProxyGroups unconditionally (even when Mihomo is stopped)",
  );
  assert.ok(
    block.includes("!addedGroupNames.has(g.name)"),
    "dialerProxyOptions must deduplicate live Mihomo groups against saved customProxyGroups",
  );
});

test("ProxiesPage renders custom proxy groups in dedicated groups sub-tab with count badge, header action, and status badges", () => {
  const src = fs.readFileSync(pagePath, "utf8");
  assert.match(
    src,
    /export type ProxySubTab\s*=\s*"mihomo"\s*\|\s*"groups"\s*\|\s*"providers"\s*\|\s*"external";/,
    "ProxySubTab must include dedicated groups sub-tab",
  );
  assert.match(
    src,
    /value:\s*"groups",\s*label:\s*t\("proxies\.tabCustomGroups"\),\s*count:\s*customProxyGroups\.length/,
    "SubTabBar must expose groups tab with customProxyGroups.length badge",
  );

  const headerStart = src.indexOf('proxySubTab === "groups" ?');
  const headerEnd = src.indexOf(': proxySubTab === "external" ?', headerStart);
  assert.ok(headerStart > -1 && headerEnd > headerStart, "expected groups header action branch");
  const headerBlock = src.slice(headerStart, headerEnd);
  assert.ok(
    headerBlock.includes("!editingGroup ?"),
    "groups header action must be hidden while editing an existing group",
  );
  assert.ok(
    !headerBlock.includes("resetGroupForm("),
    "collapsing/reopening groups form from header must preserve unsaved draft",
  );

  const extStart = src.indexOf('{proxySubTab === "external" && (');
  const grpStart = src.indexOf('{proxySubTab === "groups" && (');
  assert.ok(extStart > -1 && grpStart > extStart, "expected external and groups sections");
  const extBlock = src.slice(extStart, grpStart);
  const grpBlock = src.slice(grpStart);
  assert.ok(
    !extBlock.includes('t("customGroups.title")'),
    "custom proxy groups must no longer be nested under external sub-tab",
  );
  assert.ok(grpBlock.includes('renderCoreStoppedBanner(t("customGroups.coreStoppedHint"))'));
  assert.ok(grpBlock.includes('t("customGroups.title")'));
  assert.ok(grpBlock.includes('t("customGroups.degradedBadge")'));
  assert.ok(grpBlock.includes('t("customGroups.brokenBadge")'));
  assert.ok(grpBlock.includes('t("customGroups.privilegedBadge")'));
  assert.ok(src.includes("customProxyGroups={customProxyGroups}"));
  assert.ok(src.includes("api.saveCustomProxyGroup("));
  assert.ok(src.includes("api.deleteCustomProxyGroup("));
});

test("i18n defines all customGroups keys symmetrically across all 4 locales", () => {
  const i18nSrc = fs.readFileSync(path.resolve(__dirname, "../src/i18n.ts"), "utf8");
  const keys = [
    "proxies.tabCustomGroups",
    "proxies.dialerProxyCustomGroupsGroup",
    "customGroups.title",
    "customGroups.coreStoppedHint",
    "customGroups.typeSelect",
    "customGroups.typeFallback",
    "customGroups.typeUrlTest",
    "customGroups.degradedBadge",
    "customGroups.brokenBadge",
    "customGroups.privilegedBadge",
    "mihomoProxies.customGroupBadge",
  ];
  for (const key of keys) {
    const matches = i18nSrc.match(new RegExp(`"${key.replace(/\./g, "\\.")}":`, "g")) ?? [];
    assert.equal(matches.length, 4, `expected ${key} in all 4 locales, found ${matches.length}`);
  }
});

test("styles.css custom-group rules strictly follow rounded-rectangle geometry (no 999px pills)", () => {
  const css = fs.readFileSync(path.resolve(__dirname, "../src/styles.css"), "utf8");
  const start = css.indexOf(".custom-group-subtitle");
  assert.ok(start > -1, "expected .custom-group-* CSS rules");
  const section = css.slice(start);
  assert.ok(
    !section.includes("999px") && !section.includes("9999px"),
    "custom-group CSS must not use pill/capsule border-radius",
  );
});

test("ProxiesPage custom group form inputs use .input and match control heights", () => {
  const src = fs.readFileSync(pagePath, "utf8");
  const formStart = src.indexOf('className="custom-group-form"');
  const formEnd = src.indexOf("</form>", formStart);
  assert.ok(formStart > -1 && formEnd > formStart, "expected custom-group-form block");
  const formBlock = src.slice(formStart, formEnd);

  assert.match(formBlock, /id="custom-group-name"\s+className="input"/);
  assert.match(formBlock, /id="custom-group-interval"\s+className="input mono"/);
  assert.match(formBlock, /id="custom-group-tolerance"\s+className="input mono"/);
  assert.ok(!formBlock.includes('className="field-hint"'), "should use defined .inline-hint class");

  const segMatch = formBlock.match(/<SegmentedControl<CustomProxyGroupType>[\s\S]*?\/>/);
  assert.ok(segMatch, "expected groupType SegmentedControl");
  assert.ok(
    !segMatch[0].includes('size="sm"'),
    "groupType SegmentedControl must use default md height to match #custom-group-name input",
  );

  const pickerStart = formBlock.indexOf('className="custom-group-member-picker"');
  const pickerEnd = formBlock.indexOf("</div>", pickerStart);
  assert.ok(pickerStart > -1 && pickerEnd > pickerStart);
  const pickerBlock = formBlock.slice(pickerStart, pickerEnd);
  assert.ok(pickerBlock.includes("fullWidth"), "member picker CustomSelect should be fullWidth");
  assert.ok(
    !pickerBlock.includes('size="sm"'),
    "member picker add Button must use default md height to match CustomSelect",
  );
});
