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
let createScrollRestoreController;
let createActiveViewSyncController;
let resolveRecentEventsFetchLimit;
let INITIAL_RECENT_EVENTS_LIMIT;
let INCREMENTAL_RECENT_EVENTS_LIMIT;
let buildRelaunchViewState;

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-scroll-restore-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          INITIAL_RECENT_EVENTS_LIMIT,
          INCREMENTAL_RECENT_EVENTS_LIMIT,
          resolveRecentEventsFetchLimit,
          createScrollRestoreController,
          createActiveViewSyncController,
        } from "./src/scrollRestore.ts";
        export { buildRelaunchViewState } from "./src/relaunchViewState.ts";
      `,
      resolveDir: uiRoot,
      loader: "ts",
    },
    bundle: true,
    format: "cjs",
    platform: "node",
    outfile: outFile,
  });

  const mod = require(outFile);
  createScrollRestoreController = mod.createScrollRestoreController;
  createActiveViewSyncController = mod.createActiveViewSyncController;
  resolveRecentEventsFetchLimit = mod.resolveRecentEventsFetchLimit;
  INITIAL_RECENT_EVENTS_LIMIT = mod.INITIAL_RECENT_EVENTS_LIMIT;
  INCREMENTAL_RECENT_EVENTS_LIMIT = mod.INCREMENTAL_RECENT_EVENTS_LIMIT;
  buildRelaunchViewState = mod.buildRelaunchViewState;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

function createFakeClock() {
  let now = 0;
  let nextId = 1;
  const tasks = new Map();

  const setTimeoutFn = (cb, delay = 0) => {
    const id = nextId++;
    tasks.set(id, { id, runAt: now + Math.max(0, delay), cb });
    return id;
  };

  const clearTimeoutFn = (id) => {
    tasks.delete(id);
  };

  const requestAnimationFrameFn = (cb) =>
    setTimeoutFn(() => cb(now), 16);

  const cancelAnimationFrameFn = (id) => {
    clearTimeoutFn(id);
  };

  const advanceBy = (ms) => {
    const target = now + ms;
    while (true) {
      let earliest = null;
      for (const t of tasks.values()) {
        if (t.runAt <= target && (!earliest || t.runAt < earliest.runAt)) {
          earliest = t;
        }
      }
      if (!earliest) break;
      tasks.delete(earliest.id);
      now = earliest.runAt;
      earliest.cb();
    }
    now = target;
  };

  return {
    now: () => now,
    setTimeoutFn,
    clearTimeoutFn,
    requestAnimationFrameFn,
    cancelAnimationFrameFn,
    advanceBy,
  };
}

function createFakeEmitter() {
  const listeners = new Map();
  return {
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    emit(type, payload = {}) {
      for (const fn of Array.from(listeners.get(type) ?? [])) {
        fn(payload);
      }
    },
    listenerCount(type) {
      return listeners.get(type)?.size ?? 0;
    },
  };
}

function createMockScrollContainer({
  clientHeight = 500,
  scrollHeight = 500,
  firstElementChild = null,
} = {}) {
  const emitter = createFakeEmitter();
  let _scrollTop = 0;
  let _scrollHeight = scrollHeight;
  let _clientHeight = clientHeight;

  return {
    firstElementChild,
    get clientHeight() {
      return _clientHeight;
    },
    set clientHeight(val) {
      _clientHeight = val;
    },
    get scrollHeight() {
      return _scrollHeight;
    },
    set scrollHeight(val) {
      _scrollHeight = val;
    },
    get scrollTop() {
      return _scrollTop;
    },
    set scrollTop(val) {
      const maxScroll = Math.max(0, _scrollHeight - _clientHeight);
      _scrollTop = Math.max(0, Math.min(Math.round(val), maxScroll));
    },
    addEventListener: emitter.addEventListener,
    removeEventListener: emitter.removeEventListener,
    emit: emitter.emit,
    listenerCount: emitter.listenerCount,
  };
}

function createObserverHarness() {
  const resizeCallbacks = new Set();
  const mutationCallbacks = new Set();

  return {
    createResizeObserver(cb) {
      resizeCallbacks.add(cb);
      return {
        observe() {},
        disconnect() {
          resizeCallbacks.delete(cb);
        },
      };
    },
    createMutationObserver(cb) {
      mutationCallbacks.add(cb);
      return {
        observe() {},
        disconnect() {
          mutationCallbacks.delete(cb);
        },
      };
    },
    triggerResize() {
      for (const cb of Array.from(resizeCallbacks)) cb();
    },
    triggerMutation() {
      for (const cb of Array.from(mutationCallbacks)) cb();
    },
    activeResizeCount: () => resizeCallbacks.size,
    activeMutationCount: () => mutationCallbacks.size,
  };
}

describe("createScrollRestoreController", () => {
  it("immediately restores outer workspace scroll when content is tall enough", () => {
    const clock = createFakeClock();
    const observers = createObserverHarness();
    const workspace = createMockScrollContainer({
      clientHeight: 600,
      scrollHeight: 2400,
    });
    const doneReasons = [];

    const controller = createScrollRestoreController({
      targetScrollTop: 720,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    controller.attach(workspace);

    assert.equal(workspace.scrollTop, 720);
    assert.equal(controller.isActive(), false);
    assert.deepEqual(doneReasons, ["reached"]);
    assert.equal(observers.activeResizeCount(), 0);
    assert.equal(observers.activeMutationCount(), 0);
  });

  it("captures and restores inner scroll container while outer workspace remains at 0", () => {
    const clock = createFakeClock();
    const observers = createObserverHarness();
    const outerWorkspace = createMockScrollContainer({
      clientHeight: 600,
      scrollHeight: 600,
    });
    const innerViewport = createMockScrollContainer({
      clientHeight: 500,
      scrollHeight: 3000,
    });
    innerViewport.scrollTop = 980;

    // Captured view state reflects inner scroll container, not outer (0)
    const captured = buildRelaunchViewState({
      page: "logs",
      logsSubTab: "mihomo",
      scrollTop: innerViewport.scrollTop,
    });
    assert.deepEqual(captured, {
      page: "logs",
      logs_sub_tab: "mihomo",
      scroll_top: 980,
    });

    // Simulate relaunched page starting at scrollTop = 0
    const restoredInner = createMockScrollContainer({
      clientHeight: 500,
      scrollHeight: 3000,
    });
    const doneReasons = [];
    const controller = createScrollRestoreController({
      targetScrollTop: captured.scroll_top,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    controller.attach(restoredInner, [], [outerWorkspace]);
    assert.equal(restoredInner.scrollTop, 980);
    assert.equal(outerWorkspace.scrollTop, 0);
    assert.deepEqual(doneReasons, ["reached"]);
  });

  it("handles dynamic inner container mount after slow async load (> 1500ms)", () => {
    const clock = createFakeClock();
    const observers = createObserverHarness();
    const outerWorkspace = createMockScrollContainer({
      clientHeight: 600,
      scrollHeight: 600,
    });
    const doneReasons = [];

    const controller = createScrollRestoreController({
      targetScrollTop: 840,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    // ConnectionsPage renders <EmptyState /> first, so container is null
    controller.attach(null, [], [outerWorkspace]);
    controller.setDataReady(false);

    // 2200ms later (> old 1500ms limit), events arrive and .conn-log-list mounts
    clock.advanceBy(2200);
    assert.equal(controller.isActive(), true);

    const connLogList = createMockScrollContainer({
      clientHeight: 500,
      scrollHeight: 2800,
    });
    controller.attach(connLogList, [], [outerWorkspace]);
    controller.setDataReady(true);

    assert.equal(connLogList.scrollTop, 840);
    assert.equal(controller.isActive(), false);
    assert.deepEqual(doneReasons, ["reached"]);
  });

  it("restores via MutationObserver when scrollHeight grows past 1500ms (virtual spacer / row insert)", () => {
    const clock = createFakeClock();
    const observers = createObserverHarness();
    const routingViewport = createMockScrollContainer({
      clientHeight: 450,
      scrollHeight: 450, // empty while activeRules loading
    });
    const doneReasons = [];

    const controller = createScrollRestoreController({
      targetScrollTop: 1400,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    controller.attach(routingViewport);
    controller.setDataReady(false);
    assert.equal(routingViewport.scrollTop, 0);

    // Advance past 1500ms -> still active waiting for slow rules load
    clock.advanceBy(2500);
    assert.equal(controller.isActive(), true);

    // Virtual spacer style updates and child rows mount -> MutationObserver fires
    routingViewport.scrollHeight = 4000;
    observers.triggerMutation();
    controller.setDataReady(true);

    assert.equal(routingViewport.scrollTop, 1400);
    assert.equal(controller.isActive(), false);
    assert.deepEqual(doneReasons, ["reached"]);
  });

  it("clamps cleanly and settles when post-elevation page is shorter than target", () => {
    const clock = createFakeClock();
    const observers = createObserverHarness();
    const workspace = createMockScrollContainer({
      clientHeight: 600,
      scrollHeight: 1800, // max scroll = 1200 < target 1500
    });
    const doneReasons = [];

    const controller = createScrollRestoreController({
      targetScrollTop: 1500,
      settleAfterReadyMs: 500,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    controller.attach(workspace);
    controller.setDataReady(true);

    assert.equal(workspace.scrollTop, 1200);
    assert.equal(controller.isActive(), true);

    clock.advanceBy(499);
    assert.equal(controller.isActive(), true);

    clock.advanceBy(1);
    assert.equal(controller.isActive(), false);
    assert.deepEqual(doneReasons, ["settled"]);
  });

  it("enforces safety timeout when data never settles", () => {
    const clock = createFakeClock();
    const observers = createObserverHarness();
    const workspace = createMockScrollContainer({
      clientHeight: 600,
      scrollHeight: 600,
    });
    const doneReasons = [];

    const controller = createScrollRestoreController({
      targetScrollTop: 900,
      maxWaitMs: 10_000,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    controller.attach(workspace);
    clock.advanceBy(9999);
    assert.equal(controller.isActive(), true);

    clock.advanceBy(1);
    assert.equal(controller.isActive(), false);
    assert.deepEqual(doneReasons, ["timeout"]);
  });

  it("disarms immediately on user input and does not yank scroll when height grows later", () => {
    const clock = createFakeClock();
    const observers = createObserverHarness();
    const innerViewport = createMockScrollContainer({
      clientHeight: 500,
      scrollHeight: 800, // max scroll 300 < target 1000
    });
    const doneReasons = [];

    const controller = createScrollRestoreController({
      targetScrollTop: 1000,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    controller.attach(innerViewport);
    assert.equal(innerViewport.scrollTop, 300);

    // User scrolls manually back to 50 and triggers wheel
    innerViewport.scrollTop = 50;
    innerViewport.emit("wheel");

    assert.equal(controller.isActive(), false);
    assert.deepEqual(doneReasons, ["user_input"]);

    // Subsequent async height growth does NOT yank scrollTop back to 1000
    innerViewport.scrollHeight = 3000;
    observers.triggerMutation();
    observers.triggerResize();
    assert.equal(innerViewport.scrollTop, 50);
  });

  it("keeps waiting when initial fetch fails and restores once retry succeeds at 1000ms", () => {
    const clock = createFakeClock();
    const observers = createObserverHarness();
    const outerWorkspace = createMockScrollContainer({
      clientHeight: 600,
      scrollHeight: 600,
    });
    const doneReasons = [];

    const controller = createScrollRestoreController({
      targetScrollTop: 840,
      settleAfterReadyMs: 500,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    // t=0: first poll fails -> dataReady stays false, container still null
    controller.attach(null, [], [outerWorkspace]);
    controller.setDataReady(false);

    // Advance past 500ms settle window (600ms) -> controller must stay active
    clock.advanceBy(600);
    assert.equal(controller.isActive(), true);
    assert.deepEqual(doneReasons, []);

    // t=1000ms: retry succeeds with events and mounts .conn-log-list
    clock.advanceBy(400);
    const connLogList = createMockScrollContainer({
      clientHeight: 500,
      scrollHeight: 2800,
    });
    controller.attach(connLogList, [], [outerWorkspace]);
    controller.setDataReady(true);

    assert.equal(connLogList.scrollTop, 840);
    assert.equal(controller.isActive(), false);
    assert.deepEqual(doneReasons, ["reached"]);
  });

  it("settles cleanly when initial poll succeeds with an empty list", () => {
    const clock = createFakeClock();
    const observers = createObserverHarness();
    const doneReasons = [];

    const controller = createScrollRestoreController({
      targetScrollTop: 840,
      settleAfterReadyMs: 500,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    controller.attach(null);
    controller.setDataReady(true);
    clock.advanceBy(499);
    assert.equal(controller.isActive(), true);

    clock.advanceBy(1);
    assert.equal(controller.isActive(), false);
    assert.deepEqual(doneReasons, ["settled"]);
  });

  it("requests 400 events on initial poll and restores deep scroll across 400 records", () => {
    assert.equal(INITIAL_RECENT_EVENTS_LIMIT, 400);
    assert.equal(INCREMENTAL_RECENT_EVENTS_LIMIT, 200);
    assert.equal(resolveRecentEventsFetchLimit(0), 400);
    assert.equal(resolveRecentEventsFetchLimit(123), 200);

    const clock = createFakeClock();
    const observers = createObserverHarness();
    const doneReasons = [];
    const connLogList = createMockScrollContainer({
      clientHeight: 500,
      scrollHeight: 400 * 32, // 12800px for 400 retained records
    });

    const controller = createScrollRestoreController({
      targetScrollTop: 9000,
      onDone: (r) => doneReasons.push(r),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
      requestAnimationFrameFn: clock.requestAnimationFrameFn,
      cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
      createResizeObserver: observers.createResizeObserver,
      createMutationObserver: observers.createMutationObserver,
    });

    controller.attach(connLogList);
    controller.setDataReady(true);

    assert.equal(connLogList.scrollTop, 9000);
    assert.equal(controller.isActive(), false);
    assert.deepEqual(doneReasons, ["reached"]);
  });
});

describe("createActiveViewSyncController", () => {
  it("flushes immediately on window blur and scrollend, and deduplicates identical states", () => {
    const clock = createFakeClock();
    const innerViewport = createMockScrollContainer({
      clientHeight: 500,
      scrollHeight: 3000,
    });
    const fakeWindow = createFakeEmitter();
    const fakeDocument = {
      ...createFakeEmitter(),
      visibilityState: "visible",
    };

    const sent = [];
    const syncController = createActiveViewSyncController({
      debounceMs: 100,
      capture: () =>
        buildRelaunchViewState({
          page: "connections",
          scrollTop: innerViewport.scrollTop,
        }),
      send: (state) => sent.push(state),
      setTimeoutFn: clock.setTimeoutFn,
      clearTimeoutFn: clock.clearTimeoutFn,
    });

    syncController.syncNow();
    const detach = syncController.attach(innerViewport, fakeWindow, fakeDocument);
    assert.equal(sent.length, 1);
    assert.deepEqual(sent[0], { page: "connections" });

    // Scroll inner container and blur window within 10ms (before 100ms debounce)
    innerViewport.scrollTop = 640;
    innerViewport.emit("scroll");
    clock.advanceBy(10);
    assert.equal(sent.length, 1);

    fakeWindow.emit("blur");
    assert.equal(sent.length, 2);
    assert.deepEqual(sent[1], { page: "connections", scroll_top: 640 });

    // Advancing past 100ms does NOT duplicate send
    clock.advanceBy(200);
    assert.equal(sent.length, 2);

    // Scroll again and trigger scrollend -> immediate flush
    innerViewport.scrollTop = 1120;
    innerViewport.emit("scroll");
    innerViewport.emit("scrollend");
    assert.equal(sent.length, 3);
    assert.deepEqual(sent[2], { page: "connections", scroll_top: 1120 });

    // Duplicate syncNow with same state is suppressed
    syncController.syncNow();
    assert.equal(sent.length, 3);

    // Document becoming hidden flushes new scrollTop
    innerViewport.scrollTop = 1350;
    fakeDocument.visibilityState = "hidden";
    fakeDocument.emit("visibilitychange");
    assert.equal(sent.length, 4);
    assert.deepEqual(sent[3], { page: "connections", scroll_top: 1350 });

    detach();
    syncController.dispose();
  });
});
