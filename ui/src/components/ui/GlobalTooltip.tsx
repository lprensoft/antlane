import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";

export type TooltipPlacement = "bottom" | "top" | "left" | "right";

export interface RectLike {
  top: number;
  left: number;
  bottom: number;
  right: number;
  width: number;
  height: number;
}

export interface SizeLike {
  width: number;
  height: number;
}

export interface TooltipPosition {
  top: number;
  left: number;
  placement: TooltipPlacement;
}

export interface ActiveTooltipState {
  el: Element;
  text: string;
  placement: TooltipPlacement;
  seq: number;
  occluded: boolean;
}

export const DEFAULT_TOOLTIP_DELAY_MS = 380;
export const WARM_TOOLTIP_DELAY_MS = 80;
export const WARM_TOOLTIP_WINDOW_MS = 260;
export const DEFAULT_TOOLTIP_GAP = 6;
export const DEFAULT_TOOLTIP_MARGIN = 8;
export const INTERSECTION_VISIBLE_THRESHOLD = 0.000001;

const VALID_PLACEMENTS: ReadonlySet<TooltipPlacement> = new Set([
  "bottom",
  "top",
  "left",
  "right",
]);

export function normalizeTooltipText(
  raw: string | null | undefined,
): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function parseTooltipPlacement(
  raw: string | null | undefined,
): TooltipPlacement {
  if (raw && VALID_PLACEMENTS.has(raw as TooltipPlacement)) {
    return raw as TooltipPlacement;
  }
  return "bottom";
}

export function resolveTooltipDelay(
  now: number,
  lastHiddenAt: number | null,
  customDelayRaw?: string | number | null,
): number {
  if (
    customDelayRaw !== undefined &&
    customDelayRaw !== null &&
    customDelayRaw !== ""
  ) {
    const parsed =
      typeof customDelayRaw === "number"
        ? customDelayRaw
        : Number(customDelayRaw);
    if (Number.isFinite(parsed) && parsed >= 0) {
      return parsed;
    }
  }
  if (
    lastHiddenAt !== null &&
    now - lastHiddenAt >= 0 &&
    now - lastHiddenAt <= WARM_TOOLTIP_WINDOW_MS
  ) {
    return WARM_TOOLTIP_DELAY_MS;
  }
  return DEFAULT_TOOLTIP_DELAY_MS;
}

export function addDescribedByToken(
  existing: string | null,
  token: string,
): string {
  const tokens = (existing ?? "")
    .split(/\s+/)
    .filter((part) => part.length > 0);
  if (!tokens.includes(token)) {
    tokens.push(token);
  }
  return tokens.join(" ");
}

export function removeDescribedByToken(
  existing: string | null,
  token: string,
): string | null {
  const tokens = (existing ?? "")
    .split(/\s+/)
    .filter((part) => part.length > 0 && part !== token);
  return tokens.length > 0 ? tokens.join(" ") : null;
}

function clamp(value: number, min: number, max: number): number {
  if (max < min) return min;
  return Math.min(Math.max(value, min), max);
}

export function computeTooltipPosition(
  anchor: RectLike,
  tooltip: SizeLike,
  viewport: SizeLike,
  preferred: TooltipPlacement = "bottom",
  options?: { gap?: number; margin?: number },
): TooltipPosition {
  const gap = options?.gap ?? DEFAULT_TOOLTIP_GAP;
  const margin = options?.margin ?? DEFAULT_TOOLTIP_MARGIN;

  let placement: TooltipPlacement = preferred;
  let rawTop: number;
  let rawLeft: number;

  if (preferred === "bottom" || preferred === "top") {
    const spaceBelow = viewport.height - anchor.bottom - gap - margin;
    const spaceAbove = anchor.top - gap - margin;

    if (preferred === "bottom") {
      placement =
        tooltip.height <= spaceBelow || spaceBelow >= spaceAbove
          ? "bottom"
          : "top";
    } else {
      placement =
        tooltip.height <= spaceAbove || spaceAbove >= spaceBelow
          ? "top"
          : "bottom";
    }

    rawTop =
      placement === "bottom"
        ? anchor.bottom + gap
        : anchor.top - gap - tooltip.height;
    rawLeft = anchor.left + anchor.width / 2 - tooltip.width / 2;
  } else {
    const spaceRight = viewport.width - anchor.right - gap - margin;
    const spaceLeft = anchor.left - gap - margin;

    if (preferred === "right") {
      placement =
        tooltip.width <= spaceRight || spaceRight >= spaceLeft
          ? "right"
          : "left";
    } else {
      placement =
        tooltip.width <= spaceLeft || spaceLeft >= spaceRight
          ? "left"
          : "right";
    }

    rawLeft =
      placement === "right"
        ? anchor.right + gap
        : anchor.left - gap - tooltip.width;
    rawTop = anchor.top + anchor.height / 2 - tooltip.height / 2;
  }

  return {
    top: Math.round(
      clamp(rawTop, margin, viewport.height - tooltip.height - margin),
    ),
    left: Math.round(
      clamp(rawLeft, margin, viewport.width - tooltip.width - margin),
    ),
    placement,
  };
}

interface StashedTitle {
  el: Element;
  title: string;
}

interface ObserverLike {
  observe(target: Node, options?: MutationObserverInit): void;
  disconnect(): void;
  takeRecords(): Array<{ attributeName?: string | null }>;
}

type ObserverCtorLike = new (
  callback: (records: Array<{ attributeName?: string | null }>) => void,
) => ObserverLike;

interface IntersectionEntryLike {
  target?: Element;
  isIntersecting: boolean;
  intersectionRatio?: number;
}

interface IntersectionObserverLike {
  observe(target: Element): void;
  disconnect(): void;
}

type IntersectionObserverCtorLike = new (
  callback: (entries: IntersectionEntryLike[]) => void,
  options?: IntersectionObserverInit,
) => IntersectionObserverLike;

export interface GlobalTooltipControllerDeps {
  doc: Document;
  win: Window;
  tooltipId: string;
  onActiveChange: (active: ActiveTooltipState | null) => void;
  onReposition?: () => void;
  now?: () => number;
  setTimeoutFn?: (cb: () => void, delay?: number) => number;
  clearTimeoutFn?: (id: number) => void;
  requestAnimationFrameFn?: (cb: FrameRequestCallback) => number;
  cancelAnimationFrameFn?: (id: number) => void;
  MutationObserverCtor?: ObserverCtorLike;
  IntersectionObserverCtor?: IntersectionObserverCtorLike;
  elementFromPoint?: (x: number, y: number) => Element | null;
}

export interface GlobalTooltipController {
  destroy: () => void;
  hide: () => void;
}

function isNodeLike(value: unknown): value is Node {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { nodeType?: unknown }).nodeType === "number"
  );
}

function isElementLike(value: unknown): value is Element {
  return (
    isNodeLike(value) &&
    value.nodeType === 1 &&
    typeof (value as { getAttribute?: unknown }).getAttribute === "function"
  );
}

function matchesFocusVisible(el: Element): boolean {
  try {
    return el.matches(":focus-visible");
  } catch {
    return false;
  }
}

export function createGlobalTooltipController(
  deps: GlobalTooltipControllerDeps,
): GlobalTooltipController {
  const { doc, win, tooltipId, onActiveChange } = deps;
  const now = deps.now ?? Date.now;
  const setTimeoutFn =
    deps.setTimeoutFn ?? ((cb: () => void, delay?: number) => win.setTimeout(cb, delay));
  const clearTimeoutFn =
    deps.clearTimeoutFn ?? ((id: number) => win.clearTimeout(id));
  const requestAnimationFrameFn =
    deps.requestAnimationFrameFn ??
    ((cb: FrameRequestCallback) => win.requestAnimationFrame(cb));
  const cancelAnimationFrameFn =
    deps.cancelAnimationFrameFn ??
    ((id: number) => win.cancelAnimationFrame(id));
  const MutationObserverCtor: ObserverCtorLike | undefined =
    deps.MutationObserverCtor ??
    (typeof MutationObserver !== "undefined"
      ? (MutationObserver as unknown as ObserverCtorLike)
      : undefined);
  const IntersectionObserverCtor: IntersectionObserverCtorLike | undefined =
    deps.IntersectionObserverCtor ??
    (typeof IntersectionObserver !== "undefined"
      ? (IntersectionObserver as unknown as IntersectionObserverCtorLike)
      : undefined);
  const elementFromPoint =
    deps.elementFromPoint ??
    (typeof doc.elementFromPoint === "function"
      ? doc.elementFromPoint.bind(doc)
      : () => null);

  let active: ActiveTooltipState | null = null;
  let activeSource: "pointer" | "focus" | null = null;
  let hoveredEl: Element | null = null;
  let describedEl: Element | null = null;
  let suppressedEl: Element | null = null;
  let stashed: StashedTitle | null = null;
  let observer: ObserverLike | null = null;
  let intersectionObserver: IntersectionObserverLike | null = null;
  let showTimer: number | null = null;
  let moveRaf: number | null = null;
  let repositionRaf: number | null = null;
  let lastPointer: { x: number; y: number } | null = null;
  let lastHiddenAt: number | null = null;
  let seq = 0;

  const clearShowTimer = () => {
    if (showTimer !== null) {
      clearTimeoutFn(showTimer);
      showTimer = null;
    }
  };

  const cancelMoveRaf = () => {
    if (moveRaf !== null) {
      cancelAnimationFrameFn(moveRaf);
      moveRaf = null;
    }
  };

  const cancelRepositionRaf = () => {
    if (repositionRaf !== null) {
      cancelAnimationFrameFn(repositionRaf);
      repositionRaf = null;
    }
  };

  const scheduleReposition = () => {
    if (!deps.onReposition || repositionRaf !== null) return;
    repositionRaf = requestAnimationFrameFn(() => {
      repositionRaf = null;
      if (active && !active.occluded && active.el.isConnected) {
        deps.onReposition?.();
      }
    });
  };

  const disconnectObserver = () => {
    if (observer) {
      observer.disconnect();
      observer = null;
    }
  };

  const disconnectIntersectionObserver = () => {
    if (intersectionObserver) {
      intersectionObserver.disconnect();
      intersectionObserver = null;
    }
  };

  const attachIntersectionObserver = (el: Element) => {
    disconnectIntersectionObserver();
    if (!IntersectionObserverCtor) return;
    const nextObserver = new IntersectionObserverCtor(
      (entries) => {
        let latest: IntersectionEntryLike | null = null;
        for (const entry of entries) {
          if (!entry.target || entry.target === el) {
            latest = entry;
          }
        }
        if (!latest) return;
        const isVisible =
          latest.isIntersecting &&
          (latest.intersectionRatio === undefined ||
            latest.intersectionRatio >= INTERSECTION_VISIBLE_THRESHOLD);
        const nextOccluded = !isVisible;
        if (active && active.el === el && active.occluded !== nextOccluded) {
          active = { ...active, occluded: nextOccluded };
          onActiveChange(active);
        }
      },
      { root: null, threshold: INTERSECTION_VISIBLE_THRESHOLD },
    );
    nextObserver.observe(el);
    intersectionObserver = nextObserver;
  };

  const detachDescribedBy = () => {
    const el = describedEl;
    if (!el) return;
    describedEl = null;
    if (!el.isConnected) return;
    const cleaned = removeDescribedByToken(
      el.getAttribute("aria-describedby"),
      tooltipId,
    );
    if (cleaned === null) {
      el.removeAttribute("aria-describedby");
    } else {
      el.setAttribute("aria-describedby", cleaned);
    }
  };

  const attachDescribedBy = (el: Element) => {
    if (describedEl === el) return;
    detachDescribedBy();
    if (!el.isConnected) return;
    const next = addDescribedByToken(
      el.getAttribute("aria-describedby"),
      tooltipId,
    );
    el.setAttribute("aria-describedby", next);
    describedEl = el;
  };

  const restoreStashedTitle = () => {
    disconnectObserver();
    const currentStash = stashed;
    if (!currentStash) return;
    stashed = null;
    // Restore only if our empty suppression sentinel is still intact.
    // External removal (`null`) or replacement (non-empty) must win.
    if (
      currentStash.el.isConnected &&
      currentStash.el.getAttribute("title") === ""
    ) {
      currentStash.el.setAttribute("title", currentStash.title);
    }
  };

  const readTooltipText = (el: Element): string | null => {
    const explicit = normalizeTooltipText(el.getAttribute("data-tooltip"));
    if (explicit !== null) return explicit;
    if (stashed?.el === el) {
      return normalizeTooltipText(stashed.title);
    }
    return normalizeTooltipText(el.getAttribute("title"));
  };

  const findTooltipTarget = (node: EventTarget | null): Element | null => {
    let current: Element | null = isElementLike(node)
      ? node
      : isNodeLike(node)
        ? node.parentElement
        : null;
    while (current) {
      if (current.getAttribute("data-tooltip-ignore") === "true") {
        current = current.parentElement;
        continue;
      }
      if (
        normalizeTooltipText(current.getAttribute("data-tooltip")) !== null ||
        normalizeTooltipText(current.getAttribute("title")) !== null ||
        stashed?.el === current
      ) {
        return current;
      }
      current = current.parentElement;
    }
    return null;
  };

  const hideImmediate = (
    restoreTitle: boolean,
    options?: { resetWarm?: boolean; clearHovered?: boolean },
  ) => {
    clearShowTimer();
    cancelMoveRaf();
    cancelRepositionRaf();
    disconnectIntersectionObserver();
    activeSource = null;
    detachDescribedBy();
    const hadVisible = active !== null;
    if (hadVisible) {
      lastHiddenAt = options?.resetWarm ? null : now();
      active = null;
      onActiveChange(null);
    } else if (options?.resetWarm) {
      lastHiddenAt = null;
    }
    if (options?.clearHovered !== false) {
      hoveredEl = null;
    }
    if (restoreTitle) {
      restoreStashedTitle();
    } else if (options?.clearHovered !== false) {
      disconnectObserver();
      stashed = null;
    }
  };

  const attachObserver = (el: Element) => {
    disconnectObserver();
    if (!MutationObserverCtor) return;
    const nextObserver = new MutationObserverCtor((records) => {
      const titleMutated = records.some((r) => r.attributeName === "title");
      const dataTooltipMutated = records.some(
        (r) => r.attributeName === "data-tooltip",
      );

      if (titleMutated) {
        if (!el.hasAttribute("title")) {
          // External removal (e.g., React set title={undefined})
          if (stashed?.el === el) {
            stashed = null;
          }
        } else {
          const freshTitle = normalizeTooltipText(el.getAttribute("title"));
          if (freshTitle === null) {
            // External clear (e.g., title="" or whitespace)
            if (stashed?.el === el) {
              stashed = null;
            }
          } else {
            // External update to a new title string
            stashed = { el, title: freshTitle };
            el.setAttribute("title", "");
            nextObserver.takeRecords();
          }
        }
      }

      if (titleMutated || dataTooltipMutated) {
        const latestText = readTooltipText(el);
        if (latestText === null) {
          hideImmediate(false);
        } else if (active?.el === el && active.text !== latestText) {
          const nextActive: ActiveTooltipState = {
            el,
            text: latestText,
            placement: parseTooltipPlacement(
              el.getAttribute("data-tooltip-placement"),
            ),
            seq: ++seq,
            occluded: active.occluded,
          };
          active = nextActive;
          onActiveChange(nextActive);
        }
      }
    });
    nextObserver.observe(el, {
      attributes: true,
      attributeFilter: ["title", "data-tooltip"],
    });
    observer = nextObserver;
  };

  const stashNativeTitle = (el: Element) => {
    if (stashed?.el !== el) {
      restoreStashedTitle();
    }
    const rawTitle = normalizeTooltipText(el.getAttribute("title"));
    if (rawTitle !== null) {
      stashed = { el, title: rawTitle };
      // Suppress via empty string before observing so external removal or
      // clearing can be detected distinctly from our suppression sentinel.
      el.setAttribute("title", "");
    }
    attachObserver(el);
  };

  const showForTarget = (
    el: Element,
    source: "pointer" | "focus",
    customDelay?: number,
  ) => {
    if (hoveredEl === el && active?.el === el) {
      if (source === "focus" && activeSource !== "focus") {
        activeSource = "focus";
        attachIntersectionObserver(el);
      }
      return;
    }

    if (
      (hoveredEl !== null && hoveredEl !== el) ||
      (active !== null && active.el !== el)
    ) {
      hideImmediate(true);
    }

    const text = readTooltipText(el);
    if (text === null) {
      return;
    }

    clearShowTimer();
    stashNativeTitle(el);
    hoveredEl = el;
    activeSource = source;

    const delay =
      customDelay !== undefined
        ? customDelay
        : resolveTooltipDelay(
            now(),
            lastHiddenAt,
            el.getAttribute("data-tooltip-delay"),
          );

    const triggerShow = () => {
      showTimer = null;
      if (!el.isConnected || hoveredEl !== el) return;
      const latestText = readTooltipText(el);
      if (latestText === null) {
        hideImmediate(false);
        return;
      }
      const placement = parseTooltipPlacement(
        el.getAttribute("data-tooltip-placement"),
      );
      attachDescribedBy(el);
      const nextActive: ActiveTooltipState = {
        el,
        text: latestText,
        placement,
        seq: ++seq,
        occluded: false,
      };
      active = nextActive;
      if (activeSource === "focus") {
        attachIntersectionObserver(el);
      }
      onActiveChange(nextActive);
    };

    if (delay <= 0) {
      triggerShow();
    } else {
      showTimer = setTimeoutFn(triggerShow, delay);
    }
  };

  const syncPointerTarget = (resolved: Element | null) => {
    if (suppressedEl && suppressedEl !== resolved) {
      suppressedEl = null;
    }
    if (resolved === hoveredEl) return;
    if (!resolved) {
      hideImmediate(true);
      return;
    }
    if (suppressedEl === resolved) return;
    showForTarget(resolved, "pointer");
  };

  const onPointerOver = (event: PointerEvent) => {
    if (event.pointerType === "touch") return;
    const target = findTooltipTarget(event.target);
    syncPointerTarget(target);
  };

  const onPointerOut = (event: PointerEvent) => {
    if (event.pointerType === "touch") return;
    const current = hoveredEl;
    if (!current) return;
    const related = event.relatedTarget;
    if (isNodeLike(related) && current.contains(related)) {
      return;
    }
    const nextTarget = findTooltipTarget(related);
    if (nextTarget === current) return;
    syncPointerTarget(nextTarget);
  };

  const onPointerMove = (event: PointerEvent) => {
    if (event.pointerType === "touch") return;
    lastPointer = { x: event.clientX, y: event.clientY };
    if (moveRaf !== null) return;
    moveRaf = requestAnimationFrameFn(() => {
      moveRaf = null;
      const pt = lastPointer;
      if (!pt) return;
      const hit = elementFromPoint(pt.x, pt.y);
      const resolved = findTooltipTarget(hit);
      syncPointerTarget(resolved);
    });
  };

  const onPointerDown = () => {
    const current = hoveredEl ?? active?.el ?? null;
    if (current) {
      suppressedEl = current;
    }
    hideImmediate(true);
  };

  const onFocusIn = (event: FocusEvent) => {
    const targetEl = isElementLike(event.target) ? event.target : null;
    if (!targetEl || !matchesFocusVisible(targetEl)) return;
    const resolved = findTooltipTarget(targetEl);
    if (!resolved || suppressedEl === resolved) return;
    cancelMoveRaf();
    showForTarget(resolved, "focus", 0);
  };

  const onFocusOut = (event: FocusEvent) => {
    const current = hoveredEl ?? active?.el ?? null;
    if (!current) return;
    const related = event.relatedTarget;
    if (isNodeLike(related) && current.contains(related)) return;
    hideImmediate(true);
  };

  const onScroll = () => {
    if (activeSource === "focus" && active !== null) {
      if (!active.el.isConnected) {
        hideImmediate(true, { resetWarm: true });
      } else {
        scheduleReposition();
      }
      return;
    }
    hideImmediate(true, { resetWarm: true });
  };

  const onResize = () => {
    if (activeSource === "focus" && active !== null && active.el.isConnected) {
      scheduleReposition();
      return;
    }
    hideImmediate(true);
  };

  const onWindowBlur = () => {
    hideImmediate(true);
  };

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Escape") {
      const current = hoveredEl ?? active?.el ?? null;
      if (current) {
        suppressedEl = current;
      }
      hideImmediate(true);
    } else {
      suppressedEl = null;
    }
  };

  doc.addEventListener("pointerover", onPointerOver as EventListener, true);
  doc.addEventListener("pointerout", onPointerOut as EventListener, true);
  doc.addEventListener("pointermove", onPointerMove as EventListener, {
    passive: true,
  });
  doc.addEventListener("pointerdown", onPointerDown, true);
  doc.addEventListener("focusin", onFocusIn as EventListener, true);
  doc.addEventListener("focusout", onFocusOut as EventListener, true);
  win.addEventListener("scroll", onScroll, { capture: true, passive: true });
  win.addEventListener("resize", onResize);
  win.addEventListener("blur", onWindowBlur);
  win.addEventListener("keydown", onKeyDown as EventListener, true);

  return {
    hide: () => hideImmediate(true),
    destroy: () => {
      clearShowTimer();
      cancelMoveRaf();
      cancelRepositionRaf();
      disconnectIntersectionObserver();
      activeSource = null;
      detachDescribedBy();
      restoreStashedTitle();
      active = null;
      hoveredEl = null;
      suppressedEl = null;
      doc.removeEventListener(
        "pointerover",
        onPointerOver as EventListener,
        true,
      );
      doc.removeEventListener(
        "pointerout",
        onPointerOut as EventListener,
        true,
      );
      doc.removeEventListener("pointermove", onPointerMove as EventListener);
      doc.removeEventListener("pointerdown", onPointerDown, true);
      doc.removeEventListener("focusin", onFocusIn as EventListener, true);
      doc.removeEventListener("focusout", onFocusOut as EventListener, true);
      win.removeEventListener("scroll", onScroll, true);
      win.removeEventListener("resize", onResize);
      win.removeEventListener("blur", onWindowBlur);
      win.removeEventListener("keydown", onKeyDown as EventListener, true);
    },
  };
}

export function GlobalTooltip() {
  const tooltipId = useId();
  const [active, setActive] = useState<ActiveTooltipState | null>(null);
  const [position, setPosition] = useState<TooltipPosition | null>(null);
  const [repositionTick, setRepositionTick] = useState(0);

  const tooltipRef = useRef<HTMLDivElement | null>(null);
  const controllerRef = useRef<GlobalTooltipController | null>(null);

  useEffect(() => {
    if (typeof document === "undefined" || typeof window === "undefined") {
      return;
    }

    const controller = createGlobalTooltipController({
      doc: document,
      win: window,
      tooltipId,
      onActiveChange: (next) => {
        setPosition(null);
        setActive(next);
      },
      onReposition: () => {
        setRepositionTick((tick) => tick + 1);
      },
    });
    controllerRef.current = controller;

    return () => {
      controllerRef.current = null;
      controller.destroy();
    };
  }, [tooltipId]);

  useLayoutEffect(() => {
    if (!active || active.occluded || !tooltipRef.current) return;
    if (!active.el.isConnected) {
      controllerRef.current?.hide();
      return;
    }
    const anchorRect = active.el.getBoundingClientRect();
    if (anchorRect.width === 0 && anchorRect.height === 0) {
      controllerRef.current?.hide();
      return;
    }
    const tipRect = tooltipRef.current.getBoundingClientRect();
    const next = computeTooltipPosition(
      anchorRect,
      { width: tipRect.width, height: tipRect.height },
      { width: window.innerWidth, height: window.innerHeight },
      active.placement,
    );
    setPosition(next);
  }, [
    active?.el,
    active?.text,
    active?.placement,
    active?.seq,
    active?.occluded,
    repositionTick,
  ]);

  if (typeof document === "undefined" || !active) {
    return null;
  }

  const tooltipClassName = active.occluded
    ? "app-tooltip is-occluded"
    : position
      ? "app-tooltip is-positioned"
      : "app-tooltip";

  return createPortal(
    <div
      id={tooltipId}
      key={active.seq}
      ref={tooltipRef}
      role="tooltip"
      className={tooltipClassName}
      data-placement={position ? position.placement : active.placement}
      style={{
        top: !active.occluded && position ? position.top : 0,
        left: !active.occluded && position ? position.left : 0,
      }}
    >
      {active.text}
    </div>,
    document.body,
  );
}
