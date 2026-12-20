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
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-tooltip-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export * as React from "react";
        export { renderToStaticMarkup } from "react-dom/server";
        export {
          GlobalTooltip,
          createGlobalTooltipController,
          DEFAULT_TOOLTIP_DELAY_MS,
          WARM_TOOLTIP_DELAY_MS,
          WARM_TOOLTIP_WINDOW_MS,
          DEFAULT_TOOLTIP_GAP,
          DEFAULT_TOOLTIP_MARGIN,
          INTERSECTION_VISIBLE_THRESHOLD,
          normalizeTooltipText,
          parseTooltipPlacement,
          resolveTooltipDelay,
          addDescribedByToken,
          removeDescribedByToken,
          computeTooltipPosition,
        } from "./src/components/ui/GlobalTooltip.tsx";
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

function createFakeClock() {
  let now = 1000;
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

  const requestAnimationFrameFn = (cb) => setTimeoutFn(() => cb(now), 16);
  const cancelAnimationFrameFn = (id) => clearTimeoutFn(id);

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

function createEventTarget() {
  const listeners = new Map();

  const keyFor = (type, capture) => `${type}:${capture ? "1" : "0"}`;

  return {
    addEventListener(type, listener, options) {
      const capture =
        typeof options === "boolean" ? options : Boolean(options?.capture);
      const key = keyFor(type, capture);
      if (!listeners.has(key)) listeners.set(key, []);
      listeners.get(key).push(listener);
    },
    removeEventListener(type, listener, options) {
      const capture =
        typeof options === "boolean" ? options : Boolean(options?.capture);
      const key = keyFor(type, capture);
      const list = listeners.get(key);
      if (!list) return;
      const idx = list.indexOf(listener);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatch(type, event = {}) {
      for (const capture of [true, false]) {
        const list = listeners.get(keyFor(type, capture));
        if (!list) continue;
        for (const fn of [...list]) {
          fn(event);
        }
      }
    },
  };
}

function createFakeDom() {
  const observers = new Set();
  const intersectionObservers = new Set();
  let lastIntersectionOptions = null;

  class FakeMutationObserver {
    constructor(callback) {
      this._callback = callback;
      this._target = null;
      this._filter = null;
      this._records = [];
    }

    observe(target, options = {}) {
      this._target = target;
      this._filter = options.attributeFilter
        ? new Set(options.attributeFilter)
        : null;
      observers.add(this);
    }

    disconnect() {
      this._target = null;
      this._filter = null;
      this._records = [];
      observers.delete(this);
    }

    takeRecords() {
      const out = this._records;
      this._records = [];
      return out;
    }

    _enqueue(target, attributeName) {
      if (this._target !== target) return;
      if (this._filter && !this._filter.has(attributeName)) return;
      this._records.push({ attributeName });
    }

    _flush() {
      if (this._records.length === 0) return;
      const batch = this.takeRecords();
      this._callback(batch);
    }
  }

  class FakeIntersectionObserver {
    constructor(callback, options) {
      this._callback = callback;
      this._target = null;
      lastIntersectionOptions = options ?? null;
    }

    observe(target) {
      this._target = target;
      intersectionObservers.add(this);
    }

    disconnect() {
      this._target = null;
      intersectionObservers.delete(this);
    }

    _notify(el, isIntersecting, intersectionRatio) {
      if (this._target !== el) return;
      this._callback([{ target: el, isIntersecting, intersectionRatio }]);
    }
  }

  const notifyAttributeMutation = (el, attributeName) => {
    for (const obs of observers) {
      obs._enqueue(el, attributeName);
    }
  };

  const flushMutations = () => {
    for (const obs of [...observers]) {
      obs._flush();
    }
  };

  const setIntersection = (el, isIntersecting, intersectionRatio = isIntersecting ? 1 : 0) => {
    for (const obs of [...intersectionObservers]) {
      obs._notify(el, isIntersecting, intersectionRatio);
    }
  };

  const createElement = (attrs = {}, opts = {}) => {
    const map = new Map(Object.entries(attrs));
    const el = {
      nodeType: 1,
      isConnected: opts.isConnected ?? true,
      parentElement: opts.parentElement ?? null,
      focusVisible: opts.focusVisible ?? false,
      children: [],
      hasAttribute(name) {
        return map.has(name);
      },
      getAttribute(name) {
        return map.has(name) ? map.get(name) : null;
      },
      setAttribute(name, value) {
        map.set(name, String(value));
        notifyAttributeMutation(el, name);
      },
      removeAttribute(name) {
        if (!map.has(name)) return;
        map.delete(name);
        notifyAttributeMutation(el, name);
      },
      contains(node) {
        let cur = node;
        while (cur) {
          if (cur === el) return true;
          cur = cur.parentElement ?? null;
        }
        return false;
      },
      matches(selector) {
        if (selector === ":focus-visible") {
          return Boolean(el.focusVisible);
        }
        return false;
      },
    };
    return el;
  };

  const doc = createEventTarget();
  const win = createEventTarget();

  return {
    doc,
    win,
    createElement,
    FakeMutationObserver,
    FakeIntersectionObserver,
    flushMutations,
    setIntersection,
    getLastIntersectionOptions: () => lastIntersectionOptions,
  };
}

function createHarness(tooltipId = "tip-1", options = {}) {
  const clock = createFakeClock();
  const dom = createFakeDom();
  let active = null;
  let repositionCount = 0;
  const activeHistory = [];

  const controller = mod.createGlobalTooltipController({
    doc: dom.doc,
    win: dom.win,
    tooltipId,
    onActiveChange: (next) => {
      active = next;
      activeHistory.push(next);
    },
    onReposition: () => {
      repositionCount += 1;
    },
    now: clock.now,
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
    requestAnimationFrameFn: clock.requestAnimationFrameFn,
    cancelAnimationFrameFn: clock.cancelAnimationFrameFn,
    MutationObserverCtor: dom.FakeMutationObserver,
    IntersectionObserverCtor: dom.FakeIntersectionObserver,
    elementFromPoint: options.elementFromPoint ?? (() => null),
  });

  return {
    clock,
    dom,
    controller,
    getActive: () => active,
    getRepositionCount: () => repositionCount,
    activeHistory,
  };
}

describe("normalizeTooltipText", () => {
  it("trims non-empty strings and rejects empty or nullish values", () => {
    assert.equal(mod.normalizeTooltipText("  最大化  "), "最大化");
    assert.equal(mod.normalizeTooltipText("   "), null);
    assert.equal(mod.normalizeTooltipText(""), null);
    assert.equal(mod.normalizeTooltipText(null), null);
    assert.equal(mod.normalizeTooltipText(undefined), null);
  });
});

describe("parseTooltipPlacement", () => {
  it("accepts valid placements and defaults to bottom", () => {
    assert.equal(mod.parseTooltipPlacement("bottom"), "bottom");
    assert.equal(mod.parseTooltipPlacement("top"), "top");
    assert.equal(mod.parseTooltipPlacement("left"), "left");
    assert.equal(mod.parseTooltipPlacement("right"), "right");
    assert.equal(mod.parseTooltipPlacement("invalid"), "bottom");
    assert.equal(mod.parseTooltipPlacement(null), "bottom");
    assert.equal(mod.parseTooltipPlacement(undefined), "bottom");
  });
});

describe("resolveTooltipDelay", () => {
  it("returns default delay when cold or outside warm window", () => {
    assert.equal(
      mod.resolveTooltipDelay(1000, null),
      mod.DEFAULT_TOOLTIP_DELAY_MS,
    );
    assert.equal(
      mod.resolveTooltipDelay(1000 + mod.WARM_TOOLTIP_WINDOW_MS + 1, 1000),
      mod.DEFAULT_TOOLTIP_DELAY_MS,
    );
    assert.equal(
      mod.resolveTooltipDelay(900, 1000),
      mod.DEFAULT_TOOLTIP_DELAY_MS,
    );
  });

  it("returns warm delay within warm window", () => {
    assert.equal(
      mod.resolveTooltipDelay(1000, 1000),
      mod.WARM_TOOLTIP_DELAY_MS,
    );
    assert.equal(
      mod.resolveTooltipDelay(1000 + mod.WARM_TOOLTIP_WINDOW_MS, 1000),
      mod.WARM_TOOLTIP_DELAY_MS,
    );
  });

  it("respects valid custom delay overrides including zero", () => {
    assert.equal(mod.resolveTooltipDelay(1000, null, "0"), 0);
    assert.equal(mod.resolveTooltipDelay(1000, 950, 0), 0);
    assert.equal(mod.resolveTooltipDelay(1000, 950, "250"), 250);
    assert.equal(
      mod.resolveTooltipDelay(1000, null, "-10"),
      mod.DEFAULT_TOOLTIP_DELAY_MS,
    );
    assert.equal(
      mod.resolveTooltipDelay(1000, null, "abc"),
      mod.DEFAULT_TOOLTIP_DELAY_MS,
    );
  });
});

describe("aria-describedby token helpers", () => {
  it("adds tokens cleanly without duplicates", () => {
    assert.equal(mod.addDescribedByToken(null, "tip-1"), "tip-1");
    assert.equal(mod.addDescribedByToken("   ", "tip-1"), "tip-1");
    assert.equal(
      mod.addDescribedByToken("existing-hint", "tip-1"),
      "existing-hint tip-1",
    );
    assert.equal(
      mod.addDescribedByToken("existing-hint tip-1", "tip-1"),
      "existing-hint tip-1",
    );
  });

  it("removes only the specified token and returns null when empty", () => {
    assert.equal(mod.removeDescribedByToken(null, "tip-1"), null);
    assert.equal(mod.removeDescribedByToken("tip-1", "tip-1"), null);
    assert.equal(
      mod.removeDescribedByToken("existing-hint tip-1 extra", "tip-1"),
      "existing-hint extra",
    );
    assert.equal(
      mod.removeDescribedByToken("existing-hint", "tip-1"),
      "existing-hint",
    );
  });
});

describe("computeTooltipPosition", () => {
  const viewport = { width: 1000, height: 700 };
  const tip = { width: 80, height: 28 };

  it("places tooltip centered below anchor by default", () => {
    const pos = mod.computeTooltipPosition(
      { top: 100, left: 460, bottom: 130, right: 540, width: 80, height: 30 },
      tip,
      viewport,
    );
    assert.equal(pos.placement, "bottom");
    assert.equal(pos.top, 130 + mod.DEFAULT_TOOLTIP_GAP);
    assert.equal(pos.left, 460);
  });

  it("clamps right-edge TitleBar buttons inside viewport margin", () => {
    const pos = mod.computeTooltipPosition(
      { top: 0, left: 954, bottom: 38, right: 1000, width: 46, height: 38 },
      { width: 64, height: 28 },
      viewport,
      "bottom",
    );
    assert.equal(pos.placement, "bottom");
    assert.equal(pos.top, 38 + mod.DEFAULT_TOOLTIP_GAP);
    assert.equal(pos.left, viewport.width - 64 - mod.DEFAULT_TOOLTIP_MARGIN);
    assert.ok(pos.left + 64 <= viewport.width - mod.DEFAULT_TOOLTIP_MARGIN);
  });

  it("clamps left-edge anchors inside viewport margin", () => {
    const pos = mod.computeTooltipPosition(
      { top: 100, left: 0, bottom: 128, right: 24, width: 24, height: 28 },
      { width: 120, height: 28 },
      viewport,
      "bottom",
    );
    assert.equal(pos.placement, "bottom");
    assert.equal(pos.left, mod.DEFAULT_TOOLTIP_MARGIN);
  });

  it("auto-flips from bottom to top near bottom viewport edge", () => {
    const pos = mod.computeTooltipPosition(
      { top: 660, left: 400, bottom: 690, right: 480, width: 80, height: 30 },
      tip,
      viewport,
      "bottom",
    );
    assert.equal(pos.placement, "top");
    assert.equal(pos.top, 660 - mod.DEFAULT_TOOLTIP_GAP - tip.height);
  });

  it("auto-flips from top to bottom near top viewport edge", () => {
    const pos = mod.computeTooltipPosition(
      { top: 4, left: 400, bottom: 34, right: 480, width: 80, height: 30 },
      tip,
      viewport,
      "top",
    );
    assert.equal(pos.placement, "bottom");
    assert.equal(pos.top, 34 + mod.DEFAULT_TOOLTIP_GAP);
  });

  it("supports left and right placements with horizontal auto-flip", () => {
    const rightPos = mod.computeTooltipPosition(
      { top: 300, left: 200, bottom: 330, right: 240, width: 40, height: 30 },
      tip,
      viewport,
      "right",
    );
    assert.equal(rightPos.placement, "right");
    assert.equal(rightPos.left, 240 + mod.DEFAULT_TOOLTIP_GAP);
    assert.equal(rightPos.top, 301);

    const flippedLeft = mod.computeTooltipPosition(
      { top: 300, left: 950, bottom: 330, right: 990, width: 40, height: 30 },
      tip,
      viewport,
      "right",
    );
    assert.equal(flippedLeft.placement, "left");
    assert.equal(flippedLeft.left, 950 - mod.DEFAULT_TOOLTIP_GAP - tip.width);

    const flippedRight = mod.computeTooltipPosition(
      { top: 300, left: 10, bottom: 330, right: 50, width: 40, height: 30 },
      tip,
      viewport,
      "left",
    );
    assert.equal(flippedRight.placement, "right");
    assert.equal(flippedRight.left, 50 + mod.DEFAULT_TOOLTIP_GAP);
  });
});

describe("GlobalTooltip DOM interactions", () => {
  it("suppresses title with empty string and does not restore externally removed title", () => {
    const h = createHarness();
    const el = h.dom.createElement({ title: "Profile A · Node 1" });

    h.dom.doc.dispatch("pointerover", { target: el, pointerType: "mouse" });
    assert.equal(el.hasAttribute("title"), true);
    assert.equal(el.getAttribute("title"), "");

    h.clock.advanceBy(mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "Profile A · Node 1");

    // External React update: title={undefined} removes attribute
    el.removeAttribute("title");
    h.dom.flushMutations();
    assert.equal(h.getActive(), null);

    h.dom.doc.dispatch("pointerout", {
      target: el,
      relatedTarget: null,
      pointerType: "mouse",
    });
    assert.equal(el.hasAttribute("title"), false);

    h.controller.destroy();
  });

  it("does not restore old title after external clear to empty string", () => {
    const h = createHarness();
    const el = h.dom.createElement({ title: "Profile A · Node 1" });

    h.dom.doc.dispatch("pointerover", { target: el, pointerType: "mouse" });
    h.clock.advanceBy(mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "Profile A · Node 1");

    // External clear to empty string
    el.setAttribute("title", "");
    h.dom.flushMutations();
    assert.equal(h.getActive(), null);

    h.dom.doc.dispatch("pointerout", {
      target: el,
      relatedTarget: null,
      pointerType: "mouse",
    });
    assert.equal(el.getAttribute("title"), "");

    h.controller.destroy();
  });

  it("updates live tooltip text on external title change and restores the new value", () => {
    const h = createHarness();
    const el = h.dom.createElement({ title: "Profile A · Node 1" });

    h.dom.doc.dispatch("pointerover", { target: el, pointerType: "mouse" });
    h.clock.advanceBy(mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "Profile A · Node 1");

    el.setAttribute("title", "Profile B · Node 2");
    h.dom.flushMutations();
    assert.equal(h.getActive()?.text, "Profile B · Node 2");
    assert.equal(el.getAttribute("title"), "");

    h.dom.doc.dispatch("pointerout", {
      target: el,
      relatedTarget: null,
      pointerType: "mouse",
    });
    assert.equal(h.getActive(), null);
    assert.equal(el.getAttribute("title"), "Profile B · Node 2");

    h.controller.destroy();
  });

  it("hides button A immediately and warm-switches to button B after 80ms", () => {
    const h = createHarness();
    const btnA = h.dom.createElement({ title: "最小化" });
    const btnB = h.dom.createElement({ title: "最大化" });

    h.dom.doc.dispatch("pointerover", { target: btnA, pointerType: "mouse" });
    h.clock.advanceBy(mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "最小化");
    assert.equal(btnA.getAttribute("title"), "");

    // Direct transition from A to B
    h.dom.doc.dispatch("pointerout", {
      target: btnA,
      relatedTarget: btnB,
      pointerType: "mouse",
    });
    h.dom.doc.dispatch("pointerover", { target: btnB, pointerType: "mouse" });

    // Immediately hidden; A's title restored, B's title suppressed
    assert.equal(h.getActive(), null);
    assert.equal(btnA.getAttribute("title"), "最小化");
    assert.equal(btnB.getAttribute("title"), "");

    // Still hidden just before warm delay
    h.clock.advanceBy(mod.WARM_TOOLTIP_DELAY_MS - 1);
    assert.equal(h.getActive(), null);

    // Appears at exactly 80ms (well before 150ms / 380ms)
    h.clock.advanceBy(1);
    assert.equal(h.getActive()?.text, "最大化");

    h.controller.destroy();
  });

  it("uses full cold delay when sweeping across A to B before A became visible", () => {
    const h = createHarness();
    const btnA = h.dom.createElement({ title: "最小化" });
    const btnB = h.dom.createElement({ title: "最大化" });

    h.dom.doc.dispatch("pointerover", { target: btnA, pointerType: "mouse" });
    h.clock.advanceBy(50);
    assert.equal(h.getActive(), null);

    h.dom.doc.dispatch("pointerout", {
      target: btnA,
      relatedTarget: btnB,
      pointerType: "mouse",
    });
    h.dom.doc.dispatch("pointerover", { target: btnB, pointerType: "mouse" });

    h.clock.advanceBy(mod.WARM_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive(), null);

    h.clock.advanceBy(mod.DEFAULT_TOOLTIP_DELAY_MS - mod.WARM_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "最大化");

    h.controller.destroy();
  });

  it("links aria-describedby on keyboard focus while preserving existing descriptions", () => {
    const h = createHarness("tip-1");
    const btnWithDesc = h.dom.createElement(
      {
        "aria-label": "详情",
        "aria-describedby": "existing-hint",
        title: "连接失败: ETIMEDOUT",
      },
      { focusVisible: true },
    );

    h.dom.doc.dispatch("focusin", { target: btnWithDesc });
    assert.equal(h.getActive()?.text, "连接失败: ETIMEDOUT");
    assert.equal(btnWithDesc.getAttribute("title"), "");
    assert.equal(
      btnWithDesc.getAttribute("aria-describedby"),
      "existing-hint tip-1",
    );

    h.dom.doc.dispatch("focusout", {
      target: btnWithDesc,
      relatedTarget: null,
    });
    assert.equal(h.getActive(), null);
    assert.equal(btnWithDesc.getAttribute("title"), "连接失败: ETIMEDOUT");
    assert.equal(btnWithDesc.getAttribute("aria-describedby"), "existing-hint");

    // Button without pre-existing aria-describedby
    const btnPlain = h.dom.createElement(
      { title: "关闭" },
      { focusVisible: true },
    );
    h.dom.doc.dispatch("focusin", { target: btnPlain });
    assert.equal(btnPlain.getAttribute("aria-describedby"), "tip-1");

    h.dom.doc.dispatch("focusout", { target: btnPlain, relatedTarget: null });
    assert.equal(btnPlain.hasAttribute("aria-describedby"), false);
    assert.equal(btnPlain.getAttribute("title"), "关闭");

    // Direct focus switch A -> B cleans up A immediately
    h.dom.doc.dispatch("focusin", { target: btnWithDesc });
    assert.equal(
      btnWithDesc.getAttribute("aria-describedby"),
      "existing-hint tip-1",
    );
    h.dom.doc.dispatch("focusin", { target: btnPlain });
    assert.equal(btnWithDesc.getAttribute("aria-describedby"), "existing-hint");
    assert.equal(btnWithDesc.getAttribute("title"), "连接失败: ETIMEDOUT");
    assert.equal(btnPlain.getAttribute("aria-describedby"), "tip-1");
    assert.equal(h.getActive()?.text, "关闭");

    h.controller.destroy();
  });

  it("restores title and removes aria-describedby synchronously on pointerdown", () => {
    const h = createHarness("tip-1");
    const btn = h.dom.createElement({ title: "最大化" });

    h.dom.doc.dispatch("pointerover", { target: btn, pointerType: "mouse" });
    h.clock.advanceBy(mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "最大化");
    assert.equal(btn.getAttribute("title"), "");
    assert.equal(btn.getAttribute("aria-describedby"), "tip-1");

    h.dom.doc.dispatch("pointerdown", { target: btn });
    assert.equal(h.getActive(), null);
    assert.equal(btn.getAttribute("title"), "最大化");
    assert.equal(btn.hasAttribute("aria-describedby"), false);

    h.controller.destroy();
  });

  it("keeps focus tooltip alive and coalesces reposition on scroll while hiding pointer tooltip on scroll", () => {
    const h = createHarness("tip-1");
    const focusedBtn = h.dom.createElement(
      {
        "aria-describedby": "existing-hint",
        title: "错误详情",
      },
      { focusVisible: true },
    );

    h.dom.doc.dispatch("focusin", { target: focusedBtn });
    assert.equal(h.getActive()?.text, "错误详情");
    assert.equal(focusedBtn.getAttribute("title"), "");
    assert.equal(
      focusedBtn.getAttribute("aria-describedby"),
      "existing-hint tip-1",
    );

    // Simulate multiple scroll events from browser auto-scroll
    h.dom.win.dispatch("scroll");
    h.dom.win.dispatch("scroll");
    h.dom.win.dispatch("scroll");

    assert.equal(h.getActive()?.text, "错误详情");
    assert.equal(focusedBtn.getAttribute("title"), "");
    assert.equal(
      focusedBtn.getAttribute("aria-describedby"),
      "existing-hint tip-1",
    );
    assert.equal(h.getRepositionCount(), 0);

    h.clock.advanceBy(16);
    assert.equal(h.getRepositionCount(), 1);
    assert.equal(h.getActive()?.text, "错误详情");

    h.dom.doc.dispatch("focusout", {
      target: focusedBtn,
      relatedTarget: null,
    });
    assert.equal(h.getActive(), null);
    assert.equal(focusedBtn.getAttribute("title"), "错误详情");
    assert.equal(focusedBtn.getAttribute("aria-describedby"), "existing-hint");

    // Pointer-hovered tooltip still hides immediately on scroll
    const hoveredBtn = h.dom.createElement({ title: "最大化" });
    h.dom.doc.dispatch("pointerover", {
      target: hoveredBtn,
      pointerType: "mouse",
    });
    h.clock.advanceBy(mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "最大化");
    assert.equal(hoveredBtn.getAttribute("aria-describedby"), "tip-1");

    h.dom.win.dispatch("scroll");
    assert.equal(h.getActive(), null);
    assert.equal(hoveredBtn.getAttribute("title"), "最大化");
    assert.equal(hoveredBtn.hasAttribute("aria-describedby"), false);

    h.clock.advanceBy(16);
    assert.equal(h.getRepositionCount(), 1);

    h.controller.destroy();
  });

  it("cancels queued pointermove rAF on Escape and suppresses target until pointer leaves", () => {
    let hitEl = null;
    const h = createHarness("tip-1", {
      elementFromPoint: () => hitEl,
    });
    const btnA = h.dom.createElement({ title: "最小化" });
    hitEl = btnA;

    h.dom.doc.dispatch("pointerover", { target: btnA, pointerType: "mouse" });
    h.clock.advanceBy(mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "最小化");
    assert.equal(btnA.getAttribute("title"), "");

    // Queue pointermove rAF, then press Escape before the rAF runs
    h.dom.doc.dispatch("pointermove", {
      clientX: 10,
      clientY: 10,
      pointerType: "mouse",
    });
    h.dom.win.dispatch("keydown", { key: "Escape" });

    assert.equal(h.getActive(), null);
    assert.equal(btnA.getAttribute("title"), "最小化");

    // Queued rAF must not re-open tooltip
    h.clock.advanceBy(16 + 400);
    assert.equal(h.getActive(), null);

    // Further pointermove inside btnA stays suppressed
    h.dom.doc.dispatch("pointermove", {
      clientX: 12,
      clientY: 12,
      pointerType: "mouse",
    });
    h.clock.advanceBy(16 + 400);
    assert.equal(h.getActive(), null);

    // Leaving btnA clears suppression
    hitEl = null;
    h.dom.doc.dispatch("pointermove", {
      clientX: 200,
      clientY: 200,
      pointerType: "mouse",
    });
    h.clock.advanceBy(16);
    assert.equal(h.getActive(), null);

    // Re-entering btnA shows tooltip normally again
    hitEl = btnA;
    h.dom.doc.dispatch("pointermove", {
      clientX: 10,
      clientY: 10,
      pointerType: "mouse",
    });
    h.clock.advanceBy(16 + mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "最小化");

    h.controller.destroy();
  });

  it("occludes focused tooltip visually when scrolled out of container while keeping aria-describedby", () => {
    const h = createHarness("tip-1");
    const btn = h.dom.createElement(
      {
        "aria-describedby": "existing-hint",
        title: "错误详情",
      },
      { focusVisible: true },
    );

    h.dom.doc.dispatch("focusin", { target: btn });
    assert.deepEqual(h.dom.getLastIntersectionOptions(), {
      root: null,
      threshold: mod.INTERSECTION_VISIBLE_THRESHOLD,
    });
    assert.equal(h.getActive()?.text, "错误详情");
    assert.equal(h.getActive()?.occluded, false);
    assert.equal(btn.getAttribute("aria-describedby"), "existing-hint tip-1");
    assert.equal(btn.getAttribute("title"), "");

    // Clipped out of scroll container
    h.dom.setIntersection(btn, false, 0);
    assert.equal(h.getActive()?.occluded, true);
    assert.equal(h.getActive()?.text, "错误详情");
    assert.equal(btn.getAttribute("aria-describedby"), "existing-hint tip-1");
    assert.equal(btn.getAttribute("title"), "");

    // Scrolling while occluded does not schedule reposition
    h.dom.win.dispatch("scroll");
    h.clock.advanceBy(16);
    assert.equal(h.getRepositionCount(), 0);

    // Just touching container edge (ratio 0) stays occluded
    h.dom.setIntersection(btn, true, 0);
    assert.equal(h.getActive()?.occluded, true);

    // Crossing the positive visibility threshold restores visibility
    h.dom.setIntersection(btn, true, mod.INTERSECTION_VISIBLE_THRESHOLD);
    assert.equal(h.getActive()?.occluded, false);

    h.dom.doc.dispatch("focusout", { target: btn, relatedTarget: null });
    assert.equal(h.getActive(), null);
    assert.equal(btn.getAttribute("aria-describedby"), "existing-hint");
    assert.equal(btn.getAttribute("title"), "错误详情");

    h.controller.destroy();
  });

  it("upgrades activeSource from pointer to focus on same element and observes intersection", () => {
    const h = createHarness("tip-1");
    const btn = h.dom.createElement(
      {
        "aria-describedby": "existing-hint",
        title: "详情",
      },
      { focusVisible: true },
    );

    // First hover with mouse to display tooltip
    h.dom.doc.dispatch("pointerover", { target: btn, pointerType: "mouse" });
    h.clock.advanceBy(mod.DEFAULT_TOOLTIP_DELAY_MS);
    assert.equal(h.getActive()?.text, "详情");
    assert.equal(btn.getAttribute("aria-describedby"), "existing-hint tip-1");

    // Focus the same element via keyboard
    h.dom.doc.dispatch("focusin", { target: btn });

    // Scrolling must keep the tooltip alive and reposition instead of hiding
    h.dom.win.dispatch("scroll");
    h.clock.advanceBy(16);
    assert.equal(h.getActive()?.text, "详情");
    assert.equal(btn.getAttribute("aria-describedby"), "existing-hint tip-1");
    assert.equal(btn.getAttribute("title"), "");
    assert.equal(h.getRepositionCount(), 1);

    // IntersectionObserver was attached during the upgrade
    h.dom.setIntersection(btn, false, 0);
    assert.equal(h.getActive()?.occluded, true);

    h.controller.destroy();
  });
});

describe("GlobalTooltip SSR safety", () => {
  it("renders empty markup in Node without throwing", () => {
    const html = renderToStaticMarkup(React.createElement(mod.GlobalTooltip));
    assert.equal(html, "");
  });
});
