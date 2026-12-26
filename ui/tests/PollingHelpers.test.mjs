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
let RESUME_RECENT_EVENTS_LIMIT;
let INCREMENTAL_RECENT_EVENTS_LIMIT;
let resolveStatusPollIntervalMs;
let shouldPollRecentEvents;
let resolveRecentEventsFetchParams;
let createResumeSnapshotTracker;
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
          RESUME_RECENT_EVENTS_LIMIT,
          INCREMENTAL_RECENT_EVENTS_LIMIT,
          resolveStatusPollIntervalMs,
          shouldPollRecentEvents,
          resolveRecentEventsFetchParams,
          createResumeSnapshotTracker,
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
  RESUME_RECENT_EVENTS_LIMIT = mod.RESUME_RECENT_EVENTS_LIMIT;
  INCREMENTAL_RECENT_EVENTS_LIMIT = mod.INCREMENTAL_RECENT_EVENTS_LIMIT;
  resolveStatusPollIntervalMs = mod.resolveStatusPollIntervalMs;
  shouldPollRecentEvents = mod.shouldPollRecentEvents;
  resolveRecentEventsFetchParams = mod.resolveRecentEventsFetchParams;
  createResumeSnapshotTracker = mod.createResumeSnapshotTracker;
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

  it("serializes queued forced refresh with zero concurrency gap when run() is called right after await first", async () => {
    const calls = [];
    const resolvers = [];
    let inFlight = 0;
    let maxInFlight = 0;

    const runner = createSingleFlightRunner((force) => {
      calls.push(force);
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      return new Promise((resolve) => {
        resolvers.push(() => {
          inFlight -= 1;
          resolve();
        });
      });
    });

    const first = runner.run(false);
    const forced = runner.run(true);

    resolvers.shift()();
    await first;

    // Immediately after `await first`, the forced batch must already own activeBatch
    const next = runner.run(false);
    assert.equal(next, forced);
    assert.deepEqual(calls, [false, true]);
    assert.equal(maxInFlight, 1);
    assert.equal(runner.isInFlight(), true);

    resolvers.shift()();
    await Promise.all([forced, next]);
    assert.equal(maxInFlight, 1);
    assert.equal(runner.isInFlight(), false);
  });

  it("propagates rejection from first batch while still executing queued forced refresh serially", async () => {
    const calls = [];
    let inFlight = 0;
    let maxInFlight = 0;
    let rejectFirst;
    let resolveForced;

    const runner = createSingleFlightRunner((force) => {
      calls.push(force);
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      if (!force) {
        return new Promise((_, reject) => {
          rejectFirst = () => {
            inFlight -= 1;
            reject(new Error("boom"));
          };
        });
      }
      return new Promise((resolve) => {
        resolveForced = () => {
          inFlight -= 1;
          resolve();
        };
      });
    });

    const first = runner.run(false);
    const forced = runner.run(true);
    rejectFirst();
    await assert.rejects(() => first, /boom/);

    // Immediately after rejection, forced run is already active
    assert.equal(runner.isInFlight(), true);
    assert.deepEqual(calls, [false, true]);
    assert.equal(maxInFlight, 1);

    resolveForced();
    await forced;
    assert.equal(runner.isInFlight(), false);
    assert.equal(maxInFlight, 1);
  });

  it("ensures post-mutation forced refresh sees updated backend state after an in-flight stale poll", async () => {
    let backendConfig = "old";
    let uiConfig = "init";
    let requestCount = 0;
    let releaseFirstPoll;

    const runner = createSingleFlightRunner(async () => {
      requestCount += 1;
      const snapshot = backendConfig;
      if (requestCount === 1) {
        await new Promise((resolve) => {
          releaseFirstPoll = resolve;
        });
      }
      uiConfig = snapshot;
    });

    const stalePoll = runner.run(false);
    backendConfig = "new";
    const mutationRefresh = runner.run(true);

    releaseFirstPoll();
    await Promise.all([stalePoll, mutationRefresh]);

    assert.equal(requestCount, 2);
    assert.equal(uiConfig, "new");
  });

  it("fetches a 400-event resume snapshot on reconnect/tab return without dropping middle IDs or resurrecting cleared events", () => {
    const mergeEvents = (prev, items) => {
      if (prev.length === 0) return items.slice(-400);
      const lastPrevId = prev[prev.length - 1].id;
      if (items[0].id <= lastPrevId) {
        const byId = new Map();
        for (const ev of prev) byId.set(ev.id, ev);
        for (const ev of items) byId.set(ev.id, ev);
        return Array.from(byId.values())
          .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id - b.id)
          .slice(-400);
      }
      return [...prev, ...items].slice(-400);
    };

    const makeEvents = (from, to) => {
      const out = [];
      for (let id = from; id <= to; id += 1) {
        out.push({ id, timestamp_ms: id });
      }
      return out;
    };

    // Backend has 1..700; UI had 1..400, switched away while 401..700 arrived.
    const backendRing = makeEvents(1, 700);
    const uiBeforeLeave = makeEvents(1, 400);
    const lastEventId = 400;

    const resumeParams = resolveRecentEventsFetchParams({
      lastEventId,
      minPendingId: null,
      needsResumeSnapshot: true,
    });
    assert.deepEqual(resumeParams, {
      sinceId: 400,
      limit: RESUME_RECENT_EVENTS_LIMIT,
    });

    const resumeItems = backendRing
      .filter((e) => e.id > resumeParams.sinceId)
      .slice(-resumeParams.limit);
    const merged = mergeEvents(uiBeforeLeave, resumeItems);
    assert.equal(merged.length, 400);
    assert.deepEqual(
      merged.map((e) => e.id),
      makeEvents(301, 700).map((e) => e.id),
    );

    // Steady-state polling drops back to 200-item incremental limit
    const steadyParams = resolveRecentEventsFetchParams({
      lastEventId: 700,
      minPendingId: null,
      needsResumeSnapshot: false,
    });
    assert.deepEqual(steadyParams, {
      sinceId: 700,
      limit: INCREMENTAL_RECENT_EVENTS_LIMIT,
    });

    // Locally cleared UI (events = [], lastEventId = 400) does not resurrect 1..400 on resume
    const afterClearRing = makeEvents(1, 405);
    const afterClearResume = resolveRecentEventsFetchParams({
      lastEventId: 400,
      minPendingId: null,
      needsResumeSnapshot: true,
    });
    const afterClearItems = afterClearRing
      .filter((e) => e.id > afterClearResume.sinceId)
      .slice(-afterClearResume.limit);
    const mergedAfterClear = mergeEvents([], afterClearItems);
    assert.deepEqual(
      mergedAfterClear.map((e) => e.id),
      [401, 402, 403, 404, 405],
    );
  });

  it("keeps resume snapshot intact across window hide/show races while an incremental fetch is in flight", async () => {
    const makeEvents = (from, to) => {
      const out = [];
      for (let id = from; id <= to; id += 1) {
        out.push({ id, timestamp_ms: id });
      }
      return out;
    };

    const mergeEvents = (prev, items) => {
      if (prev.length === 0) return items.slice(-400);
      const lastPrevId = prev[prev.length - 1].id;
      if (items[0].id <= lastPrevId) {
        const byId = new Map();
        for (const ev of prev) byId.set(ev.id, ev);
        for (const ev of items) byId.set(ev.id, ev);
        return Array.from(byId.values())
          .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id - b.id)
          .slice(-400);
      }
      return [...prev, ...items].slice(-400);
    };

    const runScenario = async (mode) => {
      const clock = createFakeClock();
      let hidden = false;
      let events = makeEvents(1, 400);
      let backendMaxId = 400;
      let lastEventId = 400;
      const recordedRequests = [];
      const pendingResolvers = [];

      const tracker = createResumeSnapshotTracker();
      // Mark initial resume completed at id 400 so steady-state polls use 200
      const initial = tracker.beginFetch();
      tracker.completeFetch(initial.version);

      const poll = async () => {
        if (hidden) return;
        const { version, needsResumeSnapshot } = tracker.beginFetch();
        const { sinceId, limit } = resolveRecentEventsFetchParams({
          lastEventId,
          minPendingId: null,
          needsResumeSnapshot,
        });
        recordedRequests.push({ sinceId, limit });
        const items = await new Promise((resolve) => {
          const snapshotMax = backendMaxId;
          pendingResolvers.push((readLate = false) => {
            const effectiveMax = readLate ? backendMaxId : snapshotMax;
            resolve(makeEvents(sinceId + 1, effectiveMax).slice(-limit));
          });
        });
        if (!tracker.isCurrent(version)) return;
        tracker.completeFetch(version);
        if (items.length > 0) {
          events = mergeEvents(events, items);
          lastEventId = Math.max(lastEventId, items[items.length - 1].id);
        }
      };

      const poller = createPostCompletionPoller({
        run: poll,
        getDelayMs: () => (hidden ? null : EVENTS_POLL_INTERVAL_MS),
        setTimer: clock.setTimer,
        clearTimer: clock.clearTimer,
      });

      const onVisibilityChange = () => {
        if (hidden) {
          tracker.markNeedsResume();
          poller.reschedule();
        } else {
          poller.triggerNow();
        }
      };

      poller.start(false);

      if (mode === "idle-hide") {
        hidden = true;
        onVisibilityChange();
        backendMaxId = 700;
        hidden = false;
        onVisibilityChange();
        await clock.flushMicrotasks();
        assert.deepEqual(recordedRequests, [{ sinceId: 400, limit: 400 }]);
        pendingResolvers.shift()();
        await clock.flushMicrotasks();
      } else if (mode === "stale-resolves-before-show") {
        // Start steady-state incremental fetch (limit 200)
        poller.triggerNow();
        await clock.flushMicrotasks();
        assert.deepEqual(recordedRequests, [{ sinceId: 400, limit: 200 }]);

        // Hide while incremental request is in flight
        hidden = true;
        onVisibilityChange();

        // Stale request resolves while hidden
        pendingResolvers.shift()();
        await clock.flushMicrotasks();

        // 300 new events arrive, then window becomes visible
        backendMaxId = 700;
        hidden = false;
        onVisibilityChange();
        await clock.flushMicrotasks();
        assert.deepEqual(recordedRequests, [
          { sinceId: 400, limit: 200 },
          { sinceId: 400, limit: 400 },
        ]);
        pendingResolvers.shift()();
        await clock.flushMicrotasks();
      } else if (mode === "stale-resolves-after-show") {
        poller.triggerNow();
        await clock.flushMicrotasks();
        assert.deepEqual(recordedRequests, [{ sinceId: 400, limit: 200 }]);

        // Hide while incremental request is in flight
        hidden = true;
        onVisibilityChange();

        // 300 new events arrive and window becomes visible BEFORE stale request resolves
        backendMaxId = 700;
        hidden = false;
        onVisibilityChange();
        await clock.flushMicrotasks();
        // Queued trigger runs immediately once stale request resolves
        pendingResolvers.shift()();
        await clock.flushMicrotasks();
        assert.deepEqual(recordedRequests, [
          { sinceId: 400, limit: 200 },
          { sinceId: 400, limit: 400 },
        ]);
        pendingResolvers.shift()();
        await clock.flushMicrotasks();
      } else {
        // stale-reads-backend-after-burst: stale 200-item fetch reads backend AFTER
        // 300 new events arrived, returning 501..700. Must be discarded without advancing cursor.
        poller.triggerNow();
        await clock.flushMicrotasks();
        assert.deepEqual(recordedRequests, [{ sinceId: 400, limit: 200 }]);

        // Hide while incremental request has not yet read backend
        hidden = true;
        onVisibilityChange();

        // Burst of 300 events arrives, then window returns visible
        backendMaxId = 700;
        hidden = false;
        onVisibilityChange();
        await clock.flushMicrotasks();

        // Stale request reads CURRENT backend (returns 501..700) and resolves
        pendingResolvers.shift()(true);
        await clock.flushMicrotasks();

        // Cursor must still be 400 and resume request must ask for sinceId=400, limit=400
        assert.equal(lastEventId, 400);
        assert.deepEqual(recordedRequests, [
          { sinceId: 400, limit: 200 },
          { sinceId: 400, limit: 400 },
        ]);
        pendingResolvers.shift()();
        await clock.flushMicrotasks();
      }

      // Contiguous 301..700 with zero missing IDs
      assert.equal(events.length, 400);
      assert.deepEqual(
        events.map((e) => e.id),
        makeEvents(301, 700).map((e) => e.id),
      );

      // Next steady-state poll returns to incremental 200-item limit
      await clock.advanceBy(EVENTS_POLL_INTERVAL_MS);
      assert.deepEqual(recordedRequests[recordedRequests.length - 1], {
        sinceId: 700,
        limit: 200,
      });
      pendingResolvers.shift()();
      await clock.flushMicrotasks();

      poller.stop();
    };

    await runScenario("idle-hide");
    await runScenario("stale-resolves-before-show");
    await runScenario("stale-resolves-after-show");
    await runScenario("stale-reads-backend-after-burst");
  });
});
