export const STATUS_POLL_VISIBLE_DASHBOARD_MS = 1000;
export const STATUS_POLL_VISIBLE_OTHER_MS = 2000;
export const STATUS_POLL_HIDDEN_MS = 10000;
export const EVENTS_POLL_INTERVAL_MS = 1000;
export const RESUME_RECENT_EVENTS_LIMIT = 400;
export const INCREMENTAL_RECENT_EVENTS_LIMIT = 200;

export function resolveStatusPollIntervalMs(
  page: string,
  hidden: boolean,
): number {
  if (hidden) {
    return STATUS_POLL_HIDDEN_MS;
  }
  return page === "dashboard"
    ? STATUS_POLL_VISIBLE_DASHBOARD_MS
    : STATUS_POLL_VISIBLE_OTHER_MS;
}

export function shouldPollRecentEvents(opts: {
  page: string;
  userUnavailable: boolean;
  recordingLogs: boolean;
  hidden: boolean;
}): boolean {
  return (
    opts.page === "connections" &&
    !opts.userUnavailable &&
    opts.recordingLogs &&
    !opts.hidden
  );
}

export function resolveRecentEventsFetchParams(opts: {
  lastEventId: number;
  minPendingId: number | null;
  needsResumeSnapshot: boolean;
}): { sinceId: number; limit: number } {
  const sinceId =
    opts.minPendingId !== null
      ? Math.max(0, opts.minPendingId - 1)
      : opts.lastEventId;
  const limit =
    opts.needsResumeSnapshot ||
    opts.minPendingId !== null ||
    opts.lastEventId <= 0
      ? RESUME_RECENT_EVENTS_LIMIT
      : INCREMENTAL_RECENT_EVENTS_LIMIT;
  return { sinceId, limit };
}

export interface ResumeSnapshotTracker {
  markNeedsResume: () => void;
  beginFetch: () => { version: number; needsResumeSnapshot: boolean };
  isCurrent: (version: number) => boolean;
  completeFetch: (version: number) => void;
}

export function createResumeSnapshotTracker(): ResumeSnapshotTracker {
  let resumeVersion = 1;
  let appliedVersion = 0;
  return {
    markNeedsResume: () => {
      resumeVersion += 1;
    },
    beginFetch: () => ({
      version: resumeVersion,
      needsResumeSnapshot: resumeVersion !== appliedVersion,
    }),
    isCurrent: (version: number) => version === resumeVersion,
    completeFetch: (version: number) => {
      if (version > appliedVersion) {
        appliedVersion = version;
      }
    },
  };
}

export interface SingleFlightRunner {
  run: (force?: boolean) => Promise<void>;
  isInFlight: () => boolean;
}

interface Deferred {
  promise: Promise<void>;
  resolve: () => void;
  reject: (err: unknown) => void;
}

function createDeferred(): Deferred {
  let resolve!: () => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

export function createSingleFlightRunner(
  runFetch: (force: boolean) => Promise<void>,
): SingleFlightRunner {
  let activeBatch: Deferred | null = null;
  let queuedForceBatch: Deferred | null = null;

  const drain = (initialForce: boolean, initialBatch: Deferred): void => {
    void (async () => {
      let currentForce = initialForce;
      let currentBatch = initialBatch;
      while (true) {
        let succeeded = false;
        let error: unknown;
        try {
          await runFetch(currentForce);
          succeeded = true;
        } catch (err) {
          error = err;
        }

        const nextBatch = queuedForceBatch;
        if (nextBatch !== null) {
          // Promote the queued forced batch synchronously before settling the
          // finished batch so callers resuming after `await first` never see a
          // gap where a concurrent request could sneak in.
          activeBatch = nextBatch;
          queuedForceBatch = null;
          if (succeeded) {
            currentBatch.resolve();
          } else {
            currentBatch.reject(error);
          }
          currentForce = true;
          currentBatch = nextBatch;
          continue;
        }

        activeBatch = null;
        if (succeeded) {
          currentBatch.resolve();
        } else {
          currentBatch.reject(error);
        }
        return;
      }
    })();
  };

  const run = (force = false): Promise<void> => {
    if (activeBatch === null) {
      const batch = createDeferred();
      activeBatch = batch;
      drain(force, batch);
      return batch.promise;
    }
    if (!force) {
      return activeBatch.promise;
    }
    if (queuedForceBatch === null) {
      queuedForceBatch = createDeferred();
    }
    return queuedForceBatch.promise;
  };

  return {
    run,
    isInFlight: () => activeBatch !== null,
  };
}

export type TimerHandle = ReturnType<typeof setTimeout>;

export interface PostCompletionPollerOptions {
  run: () => Promise<void>;
  getDelayMs: () => number | null;
  setTimer?: (fn: () => void, delayMs: number) => TimerHandle;
  clearTimer?: (handle: TimerHandle) => void;
}

export interface PostCompletionPoller {
  start: (runImmediately?: boolean) => void;
  triggerNow: () => void;
  reschedule: () => void;
  stop: () => void;
  isRunning: () => boolean;
}

export function createPostCompletionPoller(
  opts: PostCompletionPollerOptions,
): PostCompletionPoller {
  const setTimer = opts.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
  const clearTimer = opts.clearTimer ?? ((handle) => clearTimeout(handle));

  let active = false;
  let running = false;
  let pendingTrigger = false;
  let timer: TimerHandle | null = null;

  const clearPendingTimer = () => {
    if (timer !== null) {
      clearTimer(timer);
      timer = null;
    }
  };

  const scheduleNext = () => {
    clearPendingTimer();
    if (!active || running) {
      return;
    }
    const delayMs = opts.getDelayMs();
    if (delayMs === null) {
      return;
    }
    timer = setTimer(() => {
      timer = null;
      void execute();
    }, delayMs);
  };

  const execute = async (): Promise<void> => {
    if (!active) {
      return;
    }
    if (running) {
      pendingTrigger = true;
      return;
    }
    clearPendingTimer();
    running = true;
    try {
      await opts.run();
    } catch {
      // Keep polling alive even if a caller's run() rejects unexpectedly.
    } finally {
      running = false;
      if (active) {
        if (pendingTrigger) {
          pendingTrigger = false;
          const delayMs = opts.getDelayMs();
          if (delayMs !== null) {
            void execute();
          }
        } else {
          scheduleNext();
        }
      } else {
        pendingTrigger = false;
      }
    }
  };

  return {
    start: (runImmediately = false) => {
      if (active) {
        return;
      }
      active = true;
      pendingTrigger = false;
      if (runImmediately) {
        void execute();
      } else {
        scheduleNext();
      }
    },
    triggerNow: () => {
      if (!active) {
        return;
      }
      if (running) {
        pendingTrigger = true;
        return;
      }
      void execute();
    },
    reschedule: () => {
      if (!active) {
        return;
      }
      if (!running) {
        scheduleNext();
      }
    },
    stop: () => {
      active = false;
      pendingTrigger = false;
      clearPendingTimer();
    },
    isRunning: () => running,
  };
}
