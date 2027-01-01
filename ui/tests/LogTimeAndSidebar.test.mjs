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
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-log-time-sidebar-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export {
          createLogCalendarSnapshot,
          formatLogRowTimestamp,
          hasNonTodayTimestamps,
          isSameLocalCalendarDay,
          isSameLogCalendarSnapshot,
        } from "./src/logTimeHelpers.ts";
        export {
          SIDEBAR_COLLAPSED_STORAGE_KEY,
          SIDEBAR_DEFAULT_WIDTH,
          SIDEBAR_MAX_WIDTH,
          SIDEBAR_MIN_WIDTH,
          SIDEBAR_MIN_WORKSPACE_WIDTH,
          SIDEBAR_WIDTH_STORAGE_KEY,
          applySidebarWidth,
          clampSidebarWidth,
          clampSidebarWidthToRange,
          readStoredSidebarCollapsed,
          readStoredSidebarWidth,
          resolveMaxSidebarWidth,
          resolveSidebarResizeEnd,
          resolveSidebarResizeKeyboardAction,
          resolveSidebarResizeKeyboardWidth,
          shouldHandleSidebarToggleShortcut,
          writeStoredSidebarCollapsed,
          writeStoredSidebarWidth,
        } from "./src/sidebarState.ts";
        export {
          DEFAULT_WORKSPACE_WIDTH_MODE,
          WORKSPACE_WIDTH_STORAGE_KEY,
          applyWorkspaceWidth,
          isWorkspaceWidthMode,
          readStoredWorkspaceWidth,
          writeStoredWorkspaceWidth,
        } from "./src/workspaceWidth.ts";
        export {
          Sidebar,
          shouldRepositionTooltipOnSidebarTransition,
        } from "./src/components/Sidebar.tsx";
        export { TitleBar } from "./src/components/TitleBar.tsx";
        export { translate } from "./src/i18n.ts";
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

describe("logTimeHelpers", () => {
  it("formats same-day timestamps as HH:MM:SS and non-today timestamps as MM-DD HH:MM:SS", () => {
    const ref = new Date(2026, 11, 30, 10, 0, 0); // 2026-12-30 10:00:00 local
    const sameDay = new Date(2026, 11, 30, 9, 5, 7).getTime();
    const yesterday = new Date(2026, 11, 29, 17, 26, 8).getTime();
    const prevMonth = new Date(2026, 10, 3, 4, 2, 1).getTime();
    const prevYear = new Date(2025, 0, 1, 0, 0, 0).getTime();

    const sameRes = mod.formatLogRowTimestamp(sameDay, "zh-CN", ref);
    assert.equal(sameRes.text, "09:05:07");
    assert.equal(sameRes.isNonToday, false);
    assert.match(sameRes.fullTitle, /2026/);

    const yestRes = mod.formatLogRowTimestamp(yesterday, "zh-CN", ref);
    assert.equal(yestRes.text, "12-29 17:26:08");
    assert.equal(yestRes.isNonToday, true);
    assert.ok(!yestRes.text.includes("2026"));
    assert.match(yestRes.fullTitle, /2026/);

    const pmRes = mod.formatLogRowTimestamp(prevMonth, "en", ref);
    assert.equal(pmRes.text, "11-03 04:02:01");
    assert.equal(pmRes.isNonToday, true);
    assert.match(pmRes.fullTitle, /2026/);

    const pyRes = mod.formatLogRowTimestamp(prevYear, "en", ref);
    assert.equal(pyRes.text, "01-01 00:00:00");
    assert.equal(pyRes.isNonToday, true);
    assert.ok(!pyRes.text.includes("2025"));
    assert.match(pyRes.fullTitle, /2025/);
  });

  it("handles null, undefined, and NaN timestamps gracefully", () => {
    for (const bad of [null, undefined, Number.NaN, Infinity]) {
      assert.deepEqual(mod.formatLogRowTimestamp(bad, "en"), {
        text: "",
        isNonToday: false,
        fullTitle: "",
      });
    }
  });

  it("detects whether any row falls outside reference local calendar day", () => {
    const ref = new Date(2026, 11, 30, 12, 0, 0);
    const todayA = new Date(2026, 11, 30, 0, 0, 1).getTime();
    const todayB = new Date(2026, 11, 30, 23, 59, 59).getTime();
    const yesterday = new Date(2026, 11, 29, 23, 59, 59).getTime();

    assert.equal(mod.hasNonTodayTimestamps([], ref), false);
    assert.equal(mod.hasNonTodayTimestamps([null, todayA, todayB], ref), false);
    assert.equal(
      mod.hasNonTodayTimestamps([todayA, yesterday, todayB], ref),
      true,
    );
  });

  it("keeps fullTitle wall-clock time aligned with inline text when TZ changes at runtime", () => {
    const originalTz = process.env.TZ;
    const ts = Date.UTC(2026, 11, 29, 20, 15, 0);
    try {
      process.env.TZ = "UTC";
      const utcRes = mod.formatLogRowTimestamp(ts, "en", new Date(ts));
      assert.equal(utcRes.text, "20:15:00");
      assert.ok(utcRes.fullTitle.includes("20:15:00"), utcRes.fullTitle);

      process.env.TZ = "Asia/Shanghai";
      const shRes = mod.formatLogRowTimestamp(ts, "en", new Date(ts));
      assert.equal(shRes.text, "04:15:00");
      assert.ok(shRes.fullTitle.includes("04:15:00"), shRes.fullTitle);
    } finally {
      if (originalTz === undefined) {
        delete process.env.TZ;
      } else {
        process.env.TZ = originalTz;
      }
    }
  });

  it("detects runtime timezone change via immutable LogCalendarSnapshot values", () => {
    const originalTz = process.env.TZ;
    const ts = Date.UTC(2026, 11, 29, 20, 15, 0);
    try {
      process.env.TZ = "UTC";
      const snapUtc = mod.createLogCalendarSnapshot(new Date(ts));
      const snapUtcAgain = mod.createLogCalendarSnapshot(new Date(ts + 60_000));
      assert.equal(mod.isSameLogCalendarSnapshot(snapUtc, snapUtcAgain), true);

      process.env.TZ = "Asia/Shanghai";
      const snapShanghai = mod.createLogCalendarSnapshot(new Date(ts));
      assert.equal(mod.isSameLogCalendarSnapshot(snapUtc, snapShanghai), false);

      // Winter timestamp where America/Denver and America/Phoenix share UTC-7 offset
      const winterTs = Date.UTC(2026, 0, 15, 18, 0, 0);
      process.env.TZ = "America/Denver";
      const snapDenver = mod.createLogCalendarSnapshot(new Date(winterTs));
      process.env.TZ = "America/Phoenix";
      const snapPhoenix = mod.createLogCalendarSnapshot(new Date(winterTs));
      assert.equal(snapDenver.tzOffsetMin, snapPhoenix.tzOffsetMin);
      assert.notEqual(snapDenver.timeZone, snapPhoenix.timeZone);
      assert.equal(mod.isSameLogCalendarSnapshot(snapDenver, snapPhoenix), false);
    } finally {
      if (originalTz === undefined) {
        delete process.env.TZ;
      } else {
        process.env.TZ = originalTz;
      }
    }
  });
});

describe("sidebarState helpers", () => {
  it("reads and writes collapsed preference via provided storage", () => {
    const data = new Map();
    const storage = {
      getItem: (k) => (data.has(k) ? data.get(k) : null),
      setItem: (k, v) => data.set(k, v),
    };
    assert.equal(mod.readStoredSidebarCollapsed(storage), false);
    mod.writeStoredSidebarCollapsed(true, storage);
    assert.equal(data.get(mod.SIDEBAR_COLLAPSED_STORAGE_KEY), "true");
    assert.equal(mod.readStoredSidebarCollapsed(storage), true);
    mod.writeStoredSidebarCollapsed(false, storage);
    assert.equal(mod.readStoredSidebarCollapsed(storage), false);
  });

  it("defaults, clamps, rounds, and persists sidebar width via provided storage", () => {
    const data = new Map();
    const storage = {
      getItem: (k) => (data.has(k) ? data.get(k) : null),
      setItem: (k, v) => data.set(k, v),
    };
    assert.equal(mod.readStoredSidebarWidth(storage), mod.SIDEBAR_DEFAULT_WIDTH);
    assert.equal(mod.SIDEBAR_MIN_WIDTH, 232);
    assert.equal(mod.SIDEBAR_MAX_WIDTH, 360);

    for (const raw of ["", "   ", "abc", "NaN", "Infinity"]) {
      data.set(mod.SIDEBAR_WIDTH_STORAGE_KEY, raw);
      assert.equal(mod.readStoredSidebarWidth(storage), 232);
    }

    data.set(mod.SIDEBAR_WIDTH_STORAGE_KEY, "150");
    assert.equal(mod.readStoredSidebarWidth(storage), 232);
    data.set(mod.SIDEBAR_WIDTH_STORAGE_KEY, "500");
    assert.equal(mod.readStoredSidebarWidth(storage), 360);
    data.set(mod.SIDEBAR_WIDTH_STORAGE_KEY, "295.6");
    assert.equal(mod.readStoredSidebarWidth(storage), 296);

    mod.writeStoredSidebarWidth(280, storage);
    assert.equal(data.get(mod.SIDEBAR_WIDTH_STORAGE_KEY), "280");
    assert.equal(mod.readStoredSidebarWidth(storage), 280);

    mod.writeStoredSidebarWidth(360, storage);
    assert.equal(data.get(mod.SIDEBAR_WIDTH_STORAGE_KEY), "360");
    assert.equal(mod.readStoredSidebarWidth(storage), 360);

    mod.writeStoredSidebarWidth(100, storage);
    assert.equal(data.get(mod.SIDEBAR_WIDTH_STORAGE_KEY), "232");
    mod.writeStoredSidebarWidth(999, storage);
    assert.equal(data.get(mod.SIDEBAR_WIDTH_STORAGE_KEY), "360");
  });

  it("clamps max sidebar width dynamically for narrow viewports without dropping below 232", () => {
    assert.equal(mod.SIDEBAR_MIN_WORKSPACE_WIDTH, 668);
    assert.equal(mod.resolveMaxSidebarWidth(1120), 360);
    assert.equal(mod.resolveMaxSidebarWidth(1028), 360);
    assert.equal(mod.resolveMaxSidebarWidth(961), 293);
    assert.equal(mod.resolveMaxSidebarWidth(960), 292);
    assert.equal(mod.resolveMaxSidebarWidth(900), 232);
    assert.equal(mod.resolveMaxSidebarWidth(700), 232);
    assert.equal(mod.resolveMaxSidebarWidth(null), 360);

    assert.equal(mod.clampSidebarWidth(320, 1120), 320);
    assert.equal(mod.clampSidebarWidth(320, 960), 292);
    assert.equal(mod.clampSidebarWidth(320, 900), 232);
    assert.equal(mod.clampSidebarWidth(Number.NaN, 1120), 232);
  });

  it("keeps index.html pre-paint width clamp synchronized with sidebarState constants", () => {
    const html = fs.readFileSync(path.join(uiRoot, "index.html"), "utf8");
    assert.match(html, /window\.innerWidth\s*-\s*668/);
    assert.match(html, /Math\.max\(\s*232,\s*Math\.min\(\s*360/);
    assert.doesNotMatch(html, /window\.innerWidth\s*-\s*520/);
  });

  it("preserves enough table width for Routing Rules and Traffic Stats at narrow windows", () => {
    const trafficMinRowWidth = 180 + 110 + 110 + 88 + 24 + 32; // columns + gaps + horizontal padding = 544
    const routingFixedOverhead = 64 + 136 + 172 + 34 + 40 + 28 + 7; // fixed cols + gaps + padding + scrollbar = 481

    for (const [windowWidth, innerPadding] of [
      [900, 40], // @media (max-width: 960px): padding 20px * 2
      [961, 64], // standard padding 32px * 2
      [1120, 64],
    ]) {
      const maxSidebar = mod.resolveMaxSidebarWidth(windowWidth);
      const workspaceWidth = windowWidth - maxSidebar;
      const tableInnerWidth = workspaceWidth - innerPadding - 10;
      assert.ok(
        workspaceWidth >= mod.SIDEBAR_MIN_WORKSPACE_WIDTH,
        `window=${windowWidth}: workspace=${workspaceWidth} < ${mod.SIDEBAR_MIN_WORKSPACE_WIDTH}`,
      );
      assert.ok(
        tableInnerWidth >= trafficMinRowWidth,
        `window=${windowWidth}: tableInner=${tableInnerWidth} < trafficMin=${trafficMinRowWidth}`,
      );
      assert.ok(
        tableInnerWidth - routingFixedOverhead >= 100,
        `window=${windowWidth}: routingPayload=${tableInnerWidth - routingFixedOverhead} < 100`,
      );
    }
  });

  it("commits on normal pointer release and rolls back on cancel, collapse, or unmount", () => {
    const movedSession = {
      pointerId: 7,
      startX: 260,
      startWidth: 260,
      latestWidth: 320,
      moved: true,
    };
    assert.deepEqual(mod.resolveSidebarResizeEnd(movedSession, "commit"), {
      action: "commit",
      width: 320,
    });
    assert.deepEqual(mod.resolveSidebarResizeEnd(movedSession, "cancel"), {
      action: "cancel",
      width: 260,
    });
    assert.deepEqual(mod.resolveSidebarResizeEnd(movedSession, "collapse"), {
      action: "cancel",
      width: 260,
    });
    assert.deepEqual(mod.resolveSidebarResizeEnd(movedSession, "unmount"), {
      action: "cancel",
      width: 260,
    });

    const unmovedSession = { ...movedSession, latestWidth: 260, moved: false };
    for (const reason of ["commit", "cancel", "collapse", "unmount"]) {
      assert.deepEqual(mod.resolveSidebarResizeEnd(unmovedSession, reason), {
        action: "noop",
      });
    }
  });

  it("applies --sidebar-width CSS variable on the target root element", () => {
    const props = new Map();
    const fakeRoot = { style: { setProperty: (k, v) => props.set(k, v) } };
    mod.applySidebarWidth(304, fakeRoot);
    assert.equal(props.get("--sidebar-width"), "304px");
    mod.applySidebarWidth(999, fakeRoot);
    assert.equal(props.get("--sidebar-width"), "360px");
    mod.applySidebarWidth(100, fakeRoot);
    assert.equal(props.get("--sidebar-width"), "232px");
  });

  it("resolves keyboard resize steps and ignores unrelated keys", () => {
    assert.equal(mod.resolveSidebarResizeKeyboardWidth("ArrowRight", 250, 232, 360, false), 266);
    assert.equal(mod.resolveSidebarResizeKeyboardWidth("ArrowRight", 250, 232, 360, true), 282);
    assert.equal(mod.resolveSidebarResizeKeyboardWidth("ArrowLeft", 250, 232, 360, false), 234);
    assert.equal(mod.resolveSidebarResizeKeyboardWidth("ArrowLeft", 250, 232, 360, true), 232);
    assert.equal(mod.resolveSidebarResizeKeyboardWidth("ArrowRight", 355, 232, 360, false), 360);
    assert.equal(mod.resolveSidebarResizeKeyboardWidth("Home", 300, 232, 360, false), 232);
    assert.equal(mod.resolveSidebarResizeKeyboardWidth("End", 250, 232, 360, false), 360);
    assert.equal(mod.resolveSidebarResizeKeyboardWidth("Enter", 250, 232, 360, false), null);
  });

  it("avoids overwriting stored width on keyboard no-op in narrow viewports and guards concurrent pointers", () => {
    assert.deepEqual(
      mod.resolveSidebarResizeKeyboardAction("ArrowRight", 292, 232, 292, false),
      { action: "noop" },
    );
    assert.deepEqual(
      mod.resolveSidebarResizeKeyboardAction("End", 292, 232, 292, false),
      { action: "noop" },
    );
    assert.deepEqual(
      mod.resolveSidebarResizeKeyboardAction("Home", 292, 232, 292, false),
      { action: "reset" },
    );
    assert.deepEqual(
      mod.resolveSidebarResizeKeyboardAction("ArrowLeft", 292, 232, 292, false),
      { action: "commit", width: 276 },
    );
    assert.equal(
      mod.resolveSidebarResizeKeyboardAction("Enter", 292, 232, 292, false),
      null,
    );

    const sidebarSource = fs.readFileSync(
      path.join(uiRoot, "src", "components", "Sidebar.tsx"),
      "utf8",
    );
    assert.match(
      sidebarSource,
      /const handleResizePointerDown[\s\S]*?dragRef\.current/,
    );
    assert.match(
      sidebarSource,
      /const handleResizePointerDown[\s\S]*?e\.isPrimary\s*===\s*false/,
    );
  });

  it("matches Ctrl+B / Cmd+B only outside editable elements", () => {
    assert.equal(
      mod.shouldHandleSidebarToggleShortcut({
        key: "b",
        ctrlKey: true,
        metaKey: false,
        altKey: false,
        shiftKey: false,
        target: { tagName: "DIV" },
      }),
      true,
    );
    assert.equal(
      mod.shouldHandleSidebarToggleShortcut({
        key: "B",
        ctrlKey: false,
        metaKey: true,
        altKey: false,
        shiftKey: false,
        target: { tagName: "BODY" },
      }),
      true,
    );
    assert.equal(
      mod.shouldHandleSidebarToggleShortcut({
        key: "b",
        ctrlKey: true,
        metaKey: false,
        altKey: false,
        shiftKey: true,
        target: { tagName: "DIV" },
      }),
      false,
    );
    assert.equal(
      mod.shouldHandleSidebarToggleShortcut({
        key: "b",
        ctrlKey: true,
        metaKey: false,
        altKey: false,
        shiftKey: false,
        repeat: true,
        target: { tagName: "DIV" },
      }),
      false,
    );
    for (const target of [
      { tagName: "INPUT" },
      { tagName: "TEXTAREA" },
      { tagName: "SELECT" },
      { tagName: "DIV", isContentEditable: true },
    ]) {
      assert.equal(
        mod.shouldHandleSidebarToggleShortcut({
          key: "b",
          ctrlKey: true,
          metaKey: false,
          altKey: false,
          shiftKey: false,
          target,
        }),
        false,
      );
    }
  });
});

describe("Collapsible Sidebar & TitleBar rendering", () => {
  const t = (key, params) => mod.translate("zh-CN", key, params);

  it("renders Sidebar in collapsed icon-rail mode with tooltips and interactive footer buttons", () => {
    const html = renderToStaticMarkup(
      React.createElement(mod.Sidebar, {
        page: "dashboard",
        onSelectPage: () => {},
        collapsed: true,
        protectState: "ok",
        isElevated: false,
        proxiesCount: 8,
        rulesCount: 5,
        routingRulesCount: 120,
        customRulesCount: 2,
        profilesCount: 1,
        presetsCount: 3,
        mihomoProxiesSnap: null,
        hasUpdate: true,
        relaunchingAdmin: false,
        relaunchingStandard: false,
        onRelaunchAsAdmin: () => {},
        onRelaunchAsStandardUser: () => {},
        t,
      }),
    );

    assert.match(html, /class="sidebar is-collapsed"/);
    assert.match(html, /title="应用规则 \(5\)"/);
    assert.match(html, /class="sidebar-protect-status is-ok/);
    assert.match(html, /class="sidebar-priv-trigger/);
    assert.match(html, /aria-label="普通用户模式 - /);

    const rightPlacementCount = (html.match(/data-tooltip-placement="right"/g) ?? []).length;
    assert.equal(rightPlacementCount, 13);
  });

  it("omits right tooltip placement when Sidebar is expanded", () => {
    const html = renderToStaticMarkup(
      React.createElement(mod.Sidebar, {
        page: "dashboard",
        onSelectPage: () => {},
        collapsed: false,
        protectState: "ok",
        isElevated: false,
        proxiesCount: 8,
        rulesCount: 5,
        routingRulesCount: 120,
        customRulesCount: 2,
        profilesCount: 1,
        presetsCount: 3,
        mihomoProxiesSnap: null,
        hasUpdate: false,
        relaunchingAdmin: false,
        relaunchingStandard: false,
        onRelaunchAsAdmin: () => {},
        onRelaunchAsStandardUser: () => {},
        t,
      }),
    );

    assert.doesNotMatch(html, /data-tooltip-placement="right"/);
  });

  it("renders sidebar resize handle with separator ARIA attributes when expanded and hides it when collapsed", () => {
    const expandedHtml = renderToStaticMarkup(
      React.createElement(mod.Sidebar, {
        page: "dashboard",
        onSelectPage: () => {},
        collapsed: false,
        width: 296,
        minWidth: 232,
        maxWidth: 360,
        onResizeWidth: () => {},
        onCommitWidth: () => {},
        onResetWidth: () => {},
        protectState: "ok",
        isElevated: false,
        proxiesCount: 8,
        rulesCount: 5,
        routingRulesCount: 120,
        customRulesCount: 2,
        profilesCount: 1,
        presetsCount: 3,
        mihomoProxiesSnap: null,
        hasUpdate: false,
        relaunchingAdmin: false,
        relaunchingStandard: false,
        onRelaunchAsAdmin: () => {},
        onRelaunchAsStandardUser: () => {},
        t,
      }),
    );

    const handleMatch = expandedHtml.match(/<div class="sidebar-resize-handle"[^>]*>/);
    assert.ok(handleMatch, "Expected .sidebar-resize-handle in expanded mode");
    const handleTag = handleMatch[0];
    assert.match(handleTag, /role="separator"/);
    assert.match(handleTag, /aria-orientation="vertical"/);
    assert.match(handleTag, /aria-valuemin="232"/);
    assert.match(handleTag, /aria-valuemax="360"/);
    assert.match(handleTag, /aria-valuenow="296"/);
    assert.doesNotMatch(handleTag, /title=/);
    assert.doesNotMatch(handleTag, /data-tooltip-placement=/);
    assert.doesNotMatch(expandedHtml, /data-tooltip-placement="right"/);

    const collapsedHtml = renderToStaticMarkup(
      React.createElement(mod.Sidebar, {
        page: "dashboard",
        onSelectPage: () => {},
        collapsed: true,
        width: 296,
        minWidth: 232,
        maxWidth: 360,
        onResizeWidth: () => {},
        onCommitWidth: () => {},
        onResetWidth: () => {},
        protectState: "ok",
        isElevated: false,
        proxiesCount: 8,
        rulesCount: 5,
        routingRulesCount: 120,
        customRulesCount: 2,
        profilesCount: 1,
        presetsCount: 3,
        mihomoProxiesSnap: null,
        hasUpdate: true,
        relaunchingAdmin: false,
        relaunchingStandard: false,
        onRelaunchAsAdmin: () => {},
        onRelaunchAsStandardUser: () => {},
        t,
      }),
    );

    assert.doesNotMatch(collapsedHtml, /sidebar-resize-handle/);
    const rightPlacementCount = (collapsedHtml.match(/data-tooltip-placement="right"/g) ?? []).length;
    assert.equal(rightPlacementCount, 13);
  });

  it("repositions tooltips only on the sidebar element's width transitionend", () => {
    const aside = {};
    const child = {};
    assert.equal(
      mod.shouldRepositionTooltipOnSidebarTransition({
        target: aside,
        currentTarget: aside,
        propertyName: "width",
      }),
      true,
    );
    assert.equal(
      mod.shouldRepositionTooltipOnSidebarTransition({
        target: child,
        currentTarget: aside,
        propertyName: "width",
      }),
      false,
    );
    assert.equal(
      mod.shouldRepositionTooltipOnSidebarTransition({
        target: aside,
        currentTarget: aside,
        propertyName: "padding-left",
      }),
      false,
    );
    assert.equal(
      mod.shouldRepositionTooltipOnSidebarTransition({
        target: aside,
        currentTarget: aside,
        propertyName: "background-color",
      }),
      false,
    );
  });

  it("renders TitleBar toggle button with aria-expanded reflecting collapsed state", () => {
    const expandedHtml = renderToStaticMarkup(
      React.createElement(mod.TitleBar, {
        appVersion: "1.7.1",
        isMaximized: false,
        sidebarCollapsed: false,
        onToggleSidebar: () => {},
        onStartDragging: () => {},
        onMinimize: () => {},
        onToggleMaximize: () => {},
        onClose: () => {},
        t,
      }),
    );
    assert.match(expandedHtml, /class="titlebar-sidebar-toggle"/);
    assert.match(expandedHtml, /aria-expanded="true"/);

    const collapsedHtml = renderToStaticMarkup(
      React.createElement(mod.TitleBar, {
        appVersion: "1.7.1",
        isMaximized: false,
        sidebarCollapsed: true,
        onToggleSidebar: () => {},
        onStartDragging: () => {},
        onMinimize: () => {},
        onToggleMaximize: () => {},
        onClose: () => {},
        t,
      }),
    );
    assert.match(collapsedHtml, /aria-expanded="false"/);
  });
});

describe("workspaceWidth helpers and i18n", () => {
  it("defaults to medium on missing or invalid storage values and round-trips valid modes", () => {
    const data = new Map();
    const storage = {
      getItem: (k) => (data.has(k) ? data.get(k) : null),
      setItem: (k, v) => data.set(k, v),
    };

    assert.equal(mod.readStoredWorkspaceWidth(storage), "medium");
    data.set(mod.WORKSPACE_WIDTH_STORAGE_KEY, "invalid-value");
    assert.equal(mod.readStoredWorkspaceWidth(storage), "medium");

    for (const mode of ["narrow", "medium", "wide"]) {
      mod.writeStoredWorkspaceWidth(mode, storage);
      assert.equal(data.get(mod.WORKSPACE_WIDTH_STORAGE_KEY), mode);
      assert.equal(mod.readStoredWorkspaceWidth(storage), mode);
    }

    const fakeRoot = { dataset: {} };
    mod.applyWorkspaceWidth("wide", fakeRoot);
    assert.equal(fakeRoot.dataset.workspaceWidth, "wide");
  });

  it("provides workspace width translations across all four locales", () => {
    for (const locale of ["zh-CN", "zh-TW", "en", "ru"]) {
      for (const key of [
        "settings.workspaceWidthTitle",
        "settings.workspaceWidthNarrow",
        "settings.workspaceWidthMedium",
        "settings.workspaceWidthWide",
        "sidebar.resizeAria",
      ]) {
        const value = mod.translate(locale, key);
        assert.equal(typeof value, "string");
        assert.ok(value.trim().length > 0 && value !== key, `${locale}: ${key}`);
      }
    }
  });
});

describe("styles.css regression checks for dated logs, collapsed sidebar, and UAC geometry", () => {
  it("defines uniform 98px dated columns, 58px collapsed rail, and rounded-rect toggle button", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src", "styles.css"), "utf8");
    assert.match(
      css,
      /\.conn-log-list\.has-dated-rows\s+\.conn-log-row\s*\{[^}]*98px/,
    );
    assert.match(
      css,
      /\.syslog-viewport\.has-dated-rows\s+\.syslog-time\s*\{[^}]*min-width:\s*98px;/,
    );
    assert.match(css, /\.syslog-row\s*\{[^}]*min-height:\s*36px;/);
    assert.match(css, /\.syslog-row\s*\{[^}]*line-height:\s*18px;/);
    assert.match(
      css,
      /:root\[data-workspace-width="narrow"\]\s*\{[^}]*--workspace-max-width:\s*1000px;/,
    );
    assert.match(
      css,
      /:root\[data-workspace-width="medium"\]\s*\{[^}]*--workspace-max-width:\s*1200px;/,
    );
    assert.match(
      css,
      /:root\[data-workspace-width="wide"\]\s*\{[^}]*--workspace-max-width:\s*100%;/,
    );
    assert.match(css, /\.sidebar\s*\{[^}]*width:\s*var\(--sidebar-width,\s*232px\);/);
    assert.match(css, /\.sidebar\.is-resizing\s*\{[^}]*transition:\s*none;/);
    assert.match(css, /\.sidebar-resize-handle\s*\{[^}]*cursor:\s*col-resize;/);
    assert.match(
      css,
      /\.sidebar:not\(\.is-resizing\):has\(\.sidebar-resize-handle:hover:not\(:focus-visible\)\)\s*\+\s*\.workspace\s*\{[^}]*border-left-color:\s*var\(--sidebar-resize-border\)[^}]*inset 1px 0 0 var\(--sidebar-resize-inset\)/,
    );
    assert.match(
      css,
      /\.sidebar\.is-resizing\s*\+\s*\.workspace\s*\{[^}]*border-left-color:\s*var\(--sidebar-resize-border-active\)[^}]*inset 1px 0 0 var\(--sidebar-resize-inset-active\)/,
    );
    assert.doesNotMatch(css, /\.sidebar-resize-handle::after/);
    assert.match(css, /\.sidebar\.is-collapsed\s*\{[^}]*width:\s*58px;/);
    const toggleMatch = css.match(/\.titlebar-sidebar-toggle\s*\{([^}]*)\}/);
    assert.ok(toggleMatch, "Expected .titlebar-sidebar-toggle CSS rule");
    assert.match(toggleMatch[1], /border-radius:\s*6px;/);
    assert.doesNotMatch(toggleMatch[1], /999px/);
  });

  it("uses a container query for dashboard metrics so wide sidebars never overlap the sparkline", () => {
    const css = fs.readFileSync(path.join(uiRoot, "src", "styles.css"), "utf8");
    const dashboardSrc = fs.readFileSync(
      path.join(uiRoot, "src", "pages", "DashboardPage.tsx"),
      "utf8",
    );

    assert.match(
      dashboardSrc,
      /<div className="dash-metrics-wrap">\s*<section className="dash-metrics">/,
    );
    assert.match(
      css,
      /\.dash-metrics-wrap\s*\{[^}]*container-type:\s*inline-size;[^}]*container-name:\s*dash-metrics;/,
    );
    assert.match(css, /\.dash-metric\s*\{[^}]*overflow-x:\s*clip;/);

    // Parse tracks, padding, sparkline flex, and container breakpoint for dimensional assertions.
    const metricsBlock = css.match(/\.dash-metrics\s*\{([^}]*)\}/);
    assert.ok(metricsBlock, "Expected .dash-metrics CSS rule");
    const tracksMatch = metricsBlock[1].match(/grid-template-columns:\s*([^;]+);/);
    assert.ok(tracksMatch, "Expected grid-template-columns on .dash-metrics");
    const tracks = [...tracksMatch[1].matchAll(/minmax\((\d+)px,\s*([\d.]+)fr\)/g)].map(
      (m) => ({ min: Number(m[1]), fr: Number(m[2]) }),
    );
    assert.equal(tracks.length, 5, "Expected 5 minmax(<px>, <fr>) tracks on .dash-metrics");

    const metricBlock = css.match(/\.dash-metric\s*\{([^}]*)\}/);
    assert.ok(metricBlock, "Expected .dash-metric CSS rule");
    const padMatch = metricBlock[1].match(/padding:\s*\d+px\s+(\d+)px;/);
    assert.ok(padMatch, "Expected horizontal padding on .dash-metric");
    const padX = Number(padMatch[1]);

    const sparkBlock = css.match(/\.dash-spark\s*\{([^}]*)\}/);
    assert.ok(sparkBlock, "Expected .dash-spark CSS rule");
    assert.match(sparkBlock[1], /min-width:\s*0;/);
    assert.match(sparkBlock[1], /flex:\s*1\s+1\s+/);
    const sparkMaxMatch = sparkBlock[1].match(/max-width:\s*(\d+)px;/);
    assert.ok(
      sparkMaxMatch && Number(sparkMaxMatch[1]) >= 360,
      "Expected .dash-spark max-width >= 360px so it stretches on medium/wide workspaces",
    );

    const containerMatch = css.match(
      /@container dash-metrics \(max-width:\s*(\d+)px\)\s*\{[\s\S]*?\.dash-metrics\s*\{[^}]*grid-template-columns:\s*repeat\(4,\s*minmax\(0,\s*1fr\)\);/,
    );
    assert.ok(containerMatch, "Expected @container dash-metrics 4-column collapse rule");
    const bp = Number(containerMatch[1]);
    assert.equal(bp, 799, "Expected collapse breakpoint at 799px");

    const minSum = tracks.reduce((sum, t) => sum + t.min, 0);
    assert.ok(
      minSum <= bp + 1,
      `Expected track minimums (${minSum}px) to fit at single-row floor (${bp + 1}px)`,
    );

    // Simulate CSS Grid flexible track distribution at a given container width.
    const resolveInnerWidths = (containerWidth) => {
      const fixed = new Array(tracks.length).fill(false);
      const sizes = tracks.map((t) => t.min);
      let remaining = containerWidth;
      for (;;) {
        const freeFr = tracks.reduce((s, t, i) => (fixed[i] ? s : s + t.fr), 0);
        if (freeFr <= 0) break;
        const unit = remaining / freeFr;
        let frozeAny = false;
        for (let i = 0; i < tracks.length; i++) {
          if (!fixed[i] && tracks[i].fr * unit < tracks[i].min) {
            fixed[i] = true;
            sizes[i] = tracks[i].min;
            remaining -= tracks[i].min;
            frozeAny = true;
          }
        }
        if (!frozeAny) {
          for (let i = 0; i < tracks.length; i++) {
            if (!fixed[i]) sizes[i] = tracks[i].fr * unit;
          }
          break;
        }
      }
      return sizes.map((w, i) => {
        const borderLeft = i === 0 ? 0 : 1;
        const pad = i === 0 || i === tracks.length - 1 ? 2 + padX : 2 * padX;
        return w - pad - borderLeft;
      });
    };

    for (const width of [bp + 1, 816]) {
      const inner = resolveInnerWidths(width);
      assert.ok(inner[0] >= 101, `Col 1 inner width at ${width}px (${inner[0]}) < 101px`);
      assert.ok(inner[1] >= 72, `Col 2 inner width at ${width}px (${inner[1]}) < 72px`);
      assert.ok(inner[2] >= 270, `Col 3 inner width at ${width}px (${inner[2]}) < 270px`);
      assert.ok(inner[3] >= 91, `Col 4 inner width at ${width}px (${inner[3]}) < 91px`);
      assert.ok(inner[4] >= 120, `Col 5 inner width at ${width}px (${inner[4]}) < 120px`);
    }

    // In 2-row mode (<= 799px), verify top 4 equal columns keep comfortable room.
    for (const width of [741, 620]) {
      const colW = width / 4;
      const topInner = [
        colW - (2 + padX),
        colW - (2 * padX + 1),
        colW - (2 * padX + 1),
        colW - (2 + padX + 1),
      ];
      for (const [idx, iw] of topInner.entries()) {
        assert.ok(iw >= 120, `2-row col ${idx + 1} inner width at ${width}px (${iw}) < 120px`);
      }
    }
  });
});
