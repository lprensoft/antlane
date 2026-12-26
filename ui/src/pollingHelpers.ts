export const STATUS_POLL_VISIBLE_DASHBOARD_MS = 1000;
export const STATUS_POLL_VISIBLE_OTHER_MS = 2000;
export const STATUS_POLL_HIDDEN_MS = 10000;
export const EVENTS_POLL_INTERVAL_MS = 1000;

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

export interface SingleFlightRunner {
  run: (force?: boolean) => Promise<void>;
  isInFlight: () => boolean;
}

export function createSingleFlightRunner(
  runFetch: (force: boolean) => Promise<void>,
): SingleFlightRunner {
  let inFlight: Promise<void> | null = null;
  let queuedForce: Promise<void> | null = null;

  const start = (force: boolean): Promise<void> => {
    let p!: Promise<void>;
    p = (async () => {
      try {
        await runFetch(force);
      } finally {
        if (inFlight === p) {
          inFlight = null;
        }
      }
    })();
    inFlight = p;
    return p;
  };

  const run = (force = false): Promise<void> => {
    if (!inFlight) {
      return start(force);
    }
    if (!force) {
      return inFlight;
    }
    if (queuedForce) {
      return queuedForce;
    }
    const followUp = inFlight
      .catch(() => {})
      .then(() => {
        queuedForce = null;
        return start(true);
      });
    queuedForce = followUp;
    return followUp;
  };

  return {
    run,
    isInFlight: () => inFlight !== null,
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
