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
let STATUS_POLL_VISIBLE_DASHBOARD_MS;
let STATUS_POLL_VISIBLE_OTHER_MS;
let STATUS_POLL_HIDDEN_MS;
let EVENTS_POLL_INTERVAL_MS;
let resolveStatusPollIntervalMs;
let shouldPollRecentEvents;
let createSingleFlightRunner;
let createPostCompletionPoller;

function createFakeClock() {
  let now = 0;
  let nextId = 1;
  const tasks = new Map();

  const setTimer = (fn, delayMs) => {
    const id = nextId++;
    tasks.set(id, { at: now + Math.max(0, delayMs), fn });
    return id;
  };

  const clearTimer = (id) => {
    tasks.delete(id);
  };

  const flushMicrotasks = async (rounds = 8) => {
    for (let i = 0; i < rounds; i += 1) {
      await Promise.resolve();
    }
  };

  const advanceBy = async (ms) => {
    const target = now + ms;
    while (true) {
      let earliestId = null;
      let earliestAt = Infinity;
      for (const [id, task] of tasks.entries()) {
        if (task.at <= target && task.at < earliestAt) {
          earliestAt = task.at;
          earliestId = id;
        }
      }
      if (earliestId === null) {
        now = target;
        await flushMicrotasks();
        break;
      }
      now = earliestAt;
      const task = tasks.get(earliestId);
      tasks.delete(earliestId);
      task.fn();
      await flushMicrotasks();
    }
  };

  return {
    get now() {
      return now;
    },
    get pendingCount() {
      return tasks.size;
    },
    setTimer,
    clearTimer,
    flushMicrotasks,
    advanceBy,
  };
}

before(async () => {
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "antlane-polling-helpers-test-"));
  const outFile = path.join(tmpDir, "bundle.cjs");
  await esbuild.build({
    stdin: {
      contents: `
        export {
          STATUS_POLL_VISIBLE_DASHBOARD_MS,
          STATUS_POLL_VISIBLE_OTHER_MS,
          STATUS_POLL_HIDDEN_MS,
          EVENTS_POLL_INTERVAL_MS,
          resolveStatusPollIntervalMs,
          shouldPollRecentEvents,
          createSingleFlightRunner,
          createPostCompletionPoller,
        } from "./src/pollingHelpers.ts";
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
  STATUS_POLL_VISIBLE_DASHBOARD_MS = mod.STATUS_POLL_VISIBLE_DASHBOARD_MS;
  STATUS_POLL_VISIBLE_OTHER_MS = mod.STATUS_POLL_VISIBLE_OTHER_MS;
  STATUS_POLL_HIDDEN_MS = mod.STATUS_POLL_HIDDEN_MS;
  EVENTS_POLL_INTERVAL_MS = mod.EVENTS_POLL_INTERVAL_MS;
  resolveStatusPollIntervalMs = mod.resolveStatusPollIntervalMs;
  shouldPollRecentEvents = mod.shouldPollRecentEvents;
  createSingleFlightRunner = mod.createSingleFlightRunner;
  createPostCompletionPoller = mod.createPostCompletionPoller;
});

after(() => {
  if (tmpDir) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

describe("pollingHelpers", () => {
  it("resolves visible dashboard, visible other, and hidden status poll intervals", () => {
    assert.equal(
      resolveStatusPollIntervalMs("dashboard", false),
      STATUS_POLL_VISIBLE_DASHBOARD_MS,
    );
    assert.equal(
      resolveStatusPollIntervalMs("rules", false),
      STATUS_POLL_VISIBLE_OTHER_MS,
    );
    assert.equal(
      resolveStatusPollIntervalMs("dashboard", true),
      STATUS_POLL_HIDDEN_MS,
    );
    assert.equal(
      resolveStatusPollIntervalMs("connections", true),
      STATUS_POLL_HIDDEN_MS,
    );
    assert.equal(EVENTS_POLL_INTERVAL_MS, 1000);
  });

  it("gates recent events polling to visible connections page while recording", () => {
    assert.equal(
      shouldPollRecentEvents({
        page: "connections",
        userUnavailable: false,
        recordingLogs: true,
        hidden: false,
      }),
      true,
    );
    assert.equal(
      shouldPollRecentEvents({
        page: "dashboard",
        userUnavailable: false,
        recordingLogs: true,
        hidden: false,
      }),
      false,
    );
    assert.equal(
      shouldPollRecentEvents({
        page: "connections",
        userUnavailable: false,
        recordingLogs: true,
        hidden: true,
      }),
      false,
    );
    assert.equal(
      shouldPollRecentEvents({
        page: "connections",
        userUnavailable: false,
        recordingLogs: false,
        hidden: false,
      }),
      false,
    );
    assert.equal(
      shouldPollRecentEvents({
        page: "connections",
        userUnavailable: true,
        recordingLogs: true,
        hidden: false,
      }),
      false,
    );
  });

  it("never overlaps slow 1200ms requests over 10s and applies every completed update", async () => {
    const clock = createFakeClock();
    let inFlight = 0;
    let maxInFlight = 0;
    let completed = 0;
    let appliedUpdates = 0;
    let latestSeq = 0;

    const runner = createSingleFlightRunner(async () => {
      const seq = ++latestSeq;
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((resolve) => {
        clock.setTimer(resolve, 1200);
      });
      inFlight -= 1;
      completed += 1;
      if (seq === latestSeq) {
        appliedUpdates += 1;
      }
    });

    const poller = createPostCompletionPoller({
      run: () => runner.run(false),
      getDelayMs: () => resolveStatusPollIntervalMs("dashboard", false),
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
    });

    poller.start(true);
    await clock.advanceBy(10000);
    poller.stop();

    assert.equal(maxInFlight, 1);
    assert.equal(completed, 5);
    assert.equal(appliedUpdates, completed);
    assert.equal(clock.pendingCount, 0);
  });

  it("skips non-forced overlap and coalesces concurrent forced refreshes into one follow-up", async () => {
    const calls = [];
    const resolvers = [];
    const runner = createSingleFlightRunner((force) => {
      calls.push(force);
      return new Promise((resolve) => {
        resolvers.push(resolve);
      });
    });

    const p1 = runner.run(false);
    const pNonForced = runner.run(false);
    assert.equal(pNonForced, p1);
    assert.equal(runner.isInFlight(), true);
    assert.deepEqual(calls, [false]);

    // Multiple concurrent forced calls coalesce into one follow-up run
    const pForce1 = runner.run(true);
    const pForce2 = runner.run(true);
    assert.equal(pForce2, pForce1);
    assert.deepEqual(calls, [false]);

    resolvers.shift()();
    await p1;
    // Allow follow-up promise chain to start
    await Promise.resolve();
    await Promise.resolve();
    assert.deepEqual(calls, [false, true]);
    assert.equal(runner.isInFlight(), true);

    resolvers.shift()();
    await Promise.all([pForce1, pForce2]);
    assert.equal(runner.isInFlight(), false);
  });

  it("throttles while hidden and triggers immediate refresh on return to visible", async () => {
    const clock = createFakeClock();
    let hidden = true;
    const runTimes = [];

    const poller = createPostCompletionPoller({
      run: async () => {
        runTimes.push(clock.now);
      },
      getDelayMs: () => resolveStatusPollIntervalMs("dashboard", hidden),
      setTimer: clock.setTimer,
      clearTimer: clock.clearTimer,
    });

    poller.start(false);
    await clock.advanceBy(5000);
    assert.deepEqual(runTimes, []);

    await clock.advanceBy(5000);
    assert.deepEqual(runTimes, [10000]);

    // Tab becomes visible at t=12000 -> immediate refresh and 1000ms cadence
    await clock.advanceBy(2000);
    hidden = false;
    poller.triggerNow();
    await clock.flushMicrotasks();
    assert.deepEqual(runTimes, [10000, 12000]);

    await clock.advanceBy(1000);
    assert.deepEqual(runTimes, [10000, 12000, 13000]);

    poller.stop();
    await clock.advanceBy(5000);
    assert.deepEqual(runTimes, [10000, 12000, 13000]);
  });
});
