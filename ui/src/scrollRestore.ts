import type { RelaunchViewState } from "./relaunchViewState";

export const INITIAL_RECENT_EVENTS_LIMIT = 400;
export const INCREMENTAL_RECENT_EVENTS_LIMIT = 200;

export function resolveRecentEventsFetchLimit(lastEventId: number): number {
  return lastEventId > 0
    ? INCREMENTAL_RECENT_EVENTS_LIMIT
    : INITIAL_RECENT_EVENTS_LIMIT;
}

export type ScrollRestoreDoneReason =
  | "reached"
  | "settled"
  | "user_input"
  | "timeout"
  | "disposed";

export interface ScrollContainerLike {
  scrollTop: number;
  readonly scrollHeight: number;
  readonly clientHeight: number;
  firstElementChild?: Element | null;
  addEventListener(
    type: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | AddEventListenerOptions,
  ): void;
  removeEventListener(
    type: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | EventListenerOptions,
  ): void;
}

export interface ResizeObserverLike {
  observe(target: Element): void;
  disconnect(): void;
}

export interface MutationObserverLike {
  observe(target: Node, options?: MutationObserverInit): void;
  disconnect(): void;
}

export interface ScrollRestoreControllerOptions {
  targetScrollTop: number;
  settleAfterReadyMs?: number;
  maxWaitMs?: number;
  tolerancePx?: number;
  onDone: (reason: ScrollRestoreDoneReason) => void;
  setTimeoutFn?: typeof globalThis.setTimeout;
  clearTimeoutFn?: typeof globalThis.clearTimeout;
  requestAnimationFrameFn?: typeof globalThis.requestAnimationFrame;
  cancelAnimationFrameFn?: typeof globalThis.cancelAnimationFrame;
  createResizeObserver?: (callback: () => void) => ResizeObserverLike | null;
  createMutationObserver?: (callback: () => void) => MutationObserverLike | null;
}

export interface ScrollRestoreController {
  attach(
    container: ScrollContainerLike | null,
    extraObserveTargets?: Array<Element | null | undefined>,
    userInputTargets?: Array<EventTarget | null | undefined>,
  ): void;
  setDataReady(ready: boolean): void;
  attempt(): void;
  isActive(): boolean;
  dispose(): void;
}

const USER_INPUT_EVENTS = [
  "wheel",
  "pointerdown",
  "touchstart",
  "keydown",
] as const;

function sameItems<T>(a: readonly T[], b: readonly T[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function createScrollRestoreController(
  options: ScrollRestoreControllerOptions,
): ScrollRestoreController {
  const settleAfterReadyMs = options.settleAfterReadyMs ?? 500;
  const maxWaitMs = options.maxWaitMs ?? 10_000;
  const tolerancePx = options.tolerancePx ?? 2;

  const setTimeoutFn = options.setTimeoutFn ?? globalThis.setTimeout.bind(globalThis);
  const clearTimeoutFn =
    options.clearTimeoutFn ?? globalThis.clearTimeout.bind(globalThis);
  const requestAnimationFrameFn =
    options.requestAnimationFrameFn ??
    (typeof globalThis.requestAnimationFrame === "function"
      ? globalThis.requestAnimationFrame.bind(globalThis)
      : (cb: FrameRequestCallback) =>
          setTimeoutFn(() => cb(Date.now()), 16) as unknown as number);
  const cancelAnimationFrameFn =
    options.cancelAnimationFrameFn ??
    (typeof globalThis.cancelAnimationFrame === "function"
      ? globalThis.cancelAnimationFrame.bind(globalThis)
      : (id: number) => clearTimeoutFn(id as unknown as ReturnType<typeof setTimeout>));

  const createResizeObserver =
    options.createResizeObserver ??
    ((cb: () => void) =>
      typeof ResizeObserver !== "undefined" ? new ResizeObserver(cb) : null);

  const createMutationObserver =
    options.createMutationObserver ??
    ((cb: () => void) =>
      typeof MutationObserver !== "undefined"
        ? new MutationObserver(cb)
        : null);

  let active = true;
  let dataReady = false;
  let currentContainer: ScrollContainerLike | null = null;
  let currentExtraTargets: Element[] = [];
  let currentUserInputTargets: EventTarget[] = [];
  let resizeObserver: ResizeObserverLike | null = null;
  let mutationObserver: MutationObserverLike | null = null;
  let rafId: number | null = null;
  let settleTimer: ReturnType<typeof setTimeout> | null = null;
  let maxWaitTimer: ReturnType<typeof setTimeout> | null = null;
  let lastObservedScrollHeight: number | null = null;

  const clearSettleTimer = () => {
    if (settleTimer !== null) {
      clearTimeoutFn(settleTimer);
      settleTimer = null;
    }
  };

  const scheduleSettleTimer = () => {
    clearSettleTimer();
    if (!active || !dataReady) return;
    settleTimer = setTimeoutFn(() => {
      settleTimer = null;
      finish("settled");
    }, settleAfterReadyMs);
  };

  const onUserInput = () => {
    finish("user_input");
  };

  const detachObserversAndListeners = () => {
    if (rafId !== null) {
      cancelAnimationFrameFn(rafId);
      rafId = null;
    }
    resizeObserver?.disconnect();
    resizeObserver = null;
    mutationObserver?.disconnect();
    mutationObserver = null;
    for (const target of currentUserInputTargets) {
      for (const evt of USER_INPUT_EVENTS) {
        target.removeEventListener(evt, onUserInput);
      }
    }
    currentUserInputTargets = [];
    currentExtraTargets = [];
    currentContainer = null;
  };

  const finish = (reason: ScrollRestoreDoneReason) => {
    if (!active) return;
    active = false;
    clearSettleTimer();
    if (maxWaitTimer !== null) {
      clearTimeoutFn(maxWaitTimer);
      maxWaitTimer = null;
    }
    detachObserversAndListeners();
    options.onDone(reason);
  };

  const attempt = () => {
    if (!active) return;
    if (options.targetScrollTop <= 0) {
      finish("reached");
      return;
    }
    if (!currentContainer) {
      if (dataReady && settleTimer === null) {
        scheduleSettleTimer();
      }
      return;
    }

    const prevHeight = lastObservedScrollHeight;
    const curHeight = currentContainer.scrollHeight;
    lastObservedScrollHeight = curHeight;

    currentContainer.scrollTop = options.targetScrollTop;

    if (
      Math.abs(currentContainer.scrollTop - options.targetScrollTop) <=
      tolerancePx
    ) {
      finish("reached");
      return;
    }

    if (dataReady) {
      if (settleTimer === null || prevHeight !== curHeight) {
        scheduleSettleTimer();
      }
    }
  };

  maxWaitTimer = setTimeoutFn(() => {
    maxWaitTimer = null;
    finish("timeout");
  }, maxWaitMs);

  return {
    attach(
      container: ScrollContainerLike | null,
      extraObserveTargets: Array<Element | null | undefined> = [],
      userInputTargets: Array<EventTarget | null | undefined> = [],
    ) {
      if (!active) return;

      const cleanExtra = extraObserveTargets.filter(
        (el): el is Element => Boolean(el),
      );
      const inputSet = new Set<EventTarget>();
      if (container) {
        inputSet.add(container as unknown as EventTarget);
      }
      for (const target of userInputTargets) {
        if (target) {
          inputSet.add(target);
        }
      }
      const cleanInputTargets = Array.from(inputSet);

      const unchanged =
        container === currentContainer &&
        sameItems(cleanExtra, currentExtraTargets) &&
        sameItems(cleanInputTargets, currentUserInputTargets);

      if (!unchanged) {
        detachObserversAndListeners();
        currentContainer = container;
        currentExtraTargets = cleanExtra;
        currentUserInputTargets = cleanInputTargets;
        lastObservedScrollHeight = container ? container.scrollHeight : null;

        for (const target of cleanInputTargets) {
          for (const evt of USER_INPUT_EVENTS) {
            target.addEventListener(evt, onUserInput, { passive: true });
          }
        }

        const roTargets = new Set<Element>(cleanExtra);
        if (container && typeof Element !== "undefined" && container instanceof Element) {
          roTargets.add(container);
          if (container.firstElementChild) {
            roTargets.add(container.firstElementChild);
          }
        } else if (container && "firstElementChild" in container) {
          // Support lightweight mock containers in unit tests
          roTargets.add(container as unknown as Element);
          if (container.firstElementChild) {
            roTargets.add(container.firstElementChild);
          }
        }

        if (roTargets.size > 0) {
          resizeObserver = createResizeObserver(attempt);
          if (resizeObserver) {
            for (const target of roTargets) {
              resizeObserver.observe(target);
            }
          }
        }

        if (container) {
          mutationObserver = createMutationObserver(attempt);
          if (mutationObserver) {
            mutationObserver.observe(container as unknown as Node, {
              childList: true,
              subtree: true,
              attributes: true,
              attributeFilter: ["style", "class"],
            });
          }
        }
      }

      attempt();
      if (active && currentContainer) {
        if (rafId !== null) {
          cancelAnimationFrameFn(rafId);
        }
        rafId = requestAnimationFrameFn(() => {
          rafId = null;
          attempt();
        });
      }
    },

    setDataReady(ready: boolean) {
      if (!active) return;
      if (dataReady === ready) return;
      dataReady = ready;
      if (!ready) {
        clearSettleTimer();
        return;
      }
      attempt();
      if (active && settleTimer === null) {
        scheduleSettleTimer();
      }
    },

    attempt,

    isActive() {
      return active;
    },

    dispose() {
      finish("disposed");
    },
  };
}

export interface VisibilityDocumentLike {
  visibilityState?: string;
  addEventListener(
    type: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | AddEventListenerOptions,
  ): void;
  removeEventListener(
    type: string,
    listener: EventListenerOrEventListenerObject,
    options?: boolean | EventListenerOptions,
  ): void;
}

export interface ActiveViewSyncControllerOptions {
  debounceMs?: number;
  capture: () => RelaunchViewState;
  send: (state: RelaunchViewState) => void;
  setTimeoutFn?: typeof globalThis.setTimeout;
  clearTimeoutFn?: typeof globalThis.clearTimeout;
}

export interface ActiveViewSyncController {
  syncNow(): void;
  scheduleSync(): void;
  attach(
    scrollContainer: EventTarget | null,
    win?: EventTarget | null,
    doc?: VisibilityDocumentLike | null,
  ): () => void;
  dispose(): void;
}

export function createActiveViewSyncController(
  options: ActiveViewSyncControllerOptions,
): ActiveViewSyncController {
  const debounceMs = options.debounceMs ?? 100;
  const setTimeoutFn = options.setTimeoutFn ?? globalThis.setTimeout.bind(globalThis);
  const clearTimeoutFn =
    options.clearTimeoutFn ?? globalThis.clearTimeout.bind(globalThis);

  let timerId: ReturnType<typeof setTimeout> | null = null;
  let lastSentKey: string | null = null;
  let disposed = false;

  const clearTimer = () => {
    if (timerId !== null) {
      clearTimeoutFn(timerId);
      timerId = null;
    }
  };

  const syncNow = () => {
    if (disposed) return;
    clearTimer();
    const state = options.capture();
    const key = JSON.stringify(state);
    if (key === lastSentKey) {
      return;
    }
    lastSentKey = key;
    options.send(state);
  };

  const scheduleSync = () => {
    if (disposed) return;
    clearTimer();
    timerId = setTimeoutFn(() => {
      timerId = null;
      syncNow();
    }, debounceMs);
  };

  return {
    syncNow,
    scheduleSync,

    attach(
      scrollContainer: EventTarget | null,
      win?: EventTarget | null,
      doc?: VisibilityDocumentLike | null,
    ) {
      const onScroll = () => scheduleSync();
      const onScrollEnd = () => syncNow();
      const onBlur = () => syncNow();
      const onVisibilityChange = () => {
        if (!doc?.visibilityState || doc.visibilityState === "hidden") {
          syncNow();
        }
      };

      if (scrollContainer) {
        scrollContainer.addEventListener("scroll", onScroll, { passive: true });
        scrollContainer.addEventListener("scrollend", onScrollEnd, {
          passive: true,
        });
      }
      if (win) {
        win.addEventListener("blur", onBlur);
      }
      if (doc) {
        doc.addEventListener("visibilitychange", onVisibilityChange);
      }

      return () => {
        clearTimer();
        if (scrollContainer) {
          scrollContainer.removeEventListener("scroll", onScroll);
          scrollContainer.removeEventListener("scrollend", onScrollEnd);
        }
        if (win) {
          win.removeEventListener("blur", onBlur);
        }
        if (doc) {
          doc.removeEventListener("visibilitychange", onVisibilityChange);
        }
      };
    },

    dispose() {
      disposed = true;
      clearTimer();
    },
  };
}
