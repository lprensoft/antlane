import { useEffect, useLayoutEffect, useRef, useState } from "react";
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

export const DEFAULT_TOOLTIP_DELAY_MS = 380;
export const WARM_TOOLTIP_DELAY_MS = 80;
export const WARM_TOOLTIP_WINDOW_MS = 260;
export const DEFAULT_TOOLTIP_GAP = 6;
export const DEFAULT_TOOLTIP_MARGIN = 8;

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
  if (customDelayRaw !== undefined && customDelayRaw !== null && customDelayRaw !== "") {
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
    top: Math.round(clamp(rawTop, margin, viewport.height - tooltip.height - margin)),
    left: Math.round(clamp(rawLeft, margin, viewport.width - tooltip.width - margin)),
    placement,
  };
}

interface ActiveTooltipState {
  el: Element;
  text: string;
  placement: TooltipPlacement;
  seq: number;
}

interface StashedTitle {
  el: Element;
  title: string;
}

function matchesFocusVisible(el: Element): boolean {
  try {
    return el.matches(":focus-visible");
  } catch {
    return false;
  }
}

export function GlobalTooltip() {
  const [active, setActive] = useState<ActiveTooltipState | null>(null);
  const [position, setPosition] = useState<TooltipPosition | null>(null);

  const tooltipRef = useRef<HTMLDivElement | null>(null);
  const activeRef = useRef<ActiveTooltipState | null>(null);
  const hoveredElRef = useRef<Element | null>(null);
  const suppressedElRef = useRef<Element | null>(null);
  const stashedRef = useRef<StashedTitle | null>(null);
  const isMutatingSelfRef = useRef(false);
  const observerRef = useRef<MutationObserver | null>(null);
  const showTimerRef = useRef<number | null>(null);
  const moveRafRef = useRef<number | null>(null);
  const lastPointerRef = useRef<{ x: number; y: number } | null>(null);
  const lastHiddenAtRef = useRef<number | null>(null);
  const seqRef = useRef(0);

  activeRef.current = active;

  useEffect(() => {
    if (typeof document === "undefined" || typeof window === "undefined") {
      return;
    }

    const clearShowTimer = () => {
      if (showTimerRef.current !== null) {
        window.clearTimeout(showTimerRef.current);
        showTimerRef.current = null;
      }
    };

    const disconnectObserver = () => {
      if (observerRef.current) {
        observerRef.current.disconnect();
        observerRef.current = null;
      }
    };

    const restoreStashedTitle = () => {
      disconnectObserver();
      const stashed = stashedRef.current;
      if (!stashed) return;
      stashedRef.current = null;
      if (stashed.el.isConnected && !stashed.el.hasAttribute("title")) {
        isMutatingSelfRef.current = true;
        try {
          stashed.el.setAttribute("title", stashed.title);
        } finally {
          isMutatingSelfRef.current = false;
        }
      }
    };

    const readTooltipText = (el: Element): string | null => {
      const explicit = normalizeTooltipText(el.getAttribute("data-tooltip"));
      if (explicit !== null) return explicit;
      if (stashedRef.current?.el === el) {
        return normalizeTooltipText(stashedRef.current.title);
      }
      return normalizeTooltipText(el.getAttribute("title"));
    };

    const findTooltipTarget = (node: EventTarget | null): Element | null => {
      let current: Element | null =
        node instanceof Element
          ? node
          : node instanceof Node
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
          stashedRef.current?.el === current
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
      const hadVisible = activeRef.current !== null;
      if (hadVisible) {
        lastHiddenAtRef.current = options?.resetWarm ? null : Date.now();
        activeRef.current = null;
        setActive(null);
        setPosition(null);
      } else if (options?.resetWarm) {
        lastHiddenAtRef.current = null;
      }
      if (options?.clearHovered !== false) {
        hoveredElRef.current = null;
      }
      if (restoreTitle) {
        restoreStashedTitle();
      }
    };

    const attachObserver = (el: Element) => {
      disconnectObserver();
      if (typeof MutationObserver === "undefined") return;
      const observer = new MutationObserver(() => {
        if (isMutatingSelfRef.current) return;
        const explicit = normalizeTooltipText(el.getAttribute("data-tooltip"));
        const freshTitle = normalizeTooltipText(el.getAttribute("title"));

        if (freshTitle !== null && explicit === null) {
          stashedRef.current = { el, title: freshTitle };
          isMutatingSelfRef.current = true;
          try {
            el.removeAttribute("title");
          } finally {
            isMutatingSelfRef.current = false;
          }
          if (activeRef.current?.el === el) {
            const nextSeq = ++seqRef.current;
            setActive({
              el,
              text: freshTitle,
              placement: parseTooltipPlacement(
                el.getAttribute("data-tooltip-placement"),
              ),
              seq: nextSeq,
            });
          }
          return;
        }

        if (explicit !== null) {
          if (activeRef.current?.el === el) {
            const nextSeq = ++seqRef.current;
            setActive({
              el,
              text: explicit,
              placement: parseTooltipPlacement(
                el.getAttribute("data-tooltip-placement"),
              ),
              seq: nextSeq,
            });
          }
          return;
        }

        if (stashedRef.current?.el !== el) {
          hideImmediate(false, { clearHovered: false });
        }
      });
      observer.observe(el, {
        attributes: true,
        attributeFilter: ["title", "data-tooltip"],
      });
      observerRef.current = observer;
    };

    const stashNativeTitle = (el: Element) => {
      if (stashedRef.current?.el !== el) {
        restoreStashedTitle();
      }
      const explicit = normalizeTooltipText(el.getAttribute("data-tooltip"));
      if (explicit === null) {
        const rawTitle = normalizeTooltipText(el.getAttribute("title"));
        if (rawTitle !== null) {
          stashedRef.current = { el, title: rawTitle };
          isMutatingSelfRef.current = true;
          try {
            el.removeAttribute("title");
          } finally {
            isMutatingSelfRef.current = false;
          }
        }
      }
      attachObserver(el);
    };

    const showForTarget = (el: Element, customDelay?: number) => {
      const text = readTooltipText(el);
      if (text === null) {
        hideImmediate(true);
        return;
      }

      if (hoveredElRef.current === el && activeRef.current?.el === el) {
        return;
      }

      clearShowTimer();
      stashNativeTitle(el);
      hoveredElRef.current = el;

      const delay =
        customDelay !== undefined
          ? customDelay
          : resolveTooltipDelay(
              Date.now(),
              lastHiddenAtRef.current,
              el.getAttribute("data-tooltip-delay"),
            );

      const triggerShow = () => {
        showTimerRef.current = null;
        if (!el.isConnected || hoveredElRef.current !== el) return;
        const latestText = readTooltipText(el);
        if (latestText === null) {
          hideImmediate(true);
          return;
        }
        const placement = parseTooltipPlacement(
          el.getAttribute("data-tooltip-placement"),
        );
        const nextSeq = ++seqRef.current;
        setPosition(null);
        setActive({ el, text: latestText, placement, seq: nextSeq });
      };

      if (delay <= 0) {
        triggerShow();
      } else {
        showTimerRef.current = window.setTimeout(triggerShow, delay);
      }
    };

    const syncPointerTarget = (resolved: Element | null) => {
      if (suppressedElRef.current && suppressedElRef.current !== resolved) {
        suppressedElRef.current = null;
      }
      if (resolved === hoveredElRef.current) return;
      if (!resolved) {
        hideImmediate(true);
        return;
      }
      if (suppressedElRef.current === resolved) return;
      showForTarget(resolved);
    };

    const onPointerOver = (event: PointerEvent) => {
      if (event.pointerType === "touch") return;
      const target = findTooltipTarget(event.target);
      syncPointerTarget(target);
    };

    const onPointerOut = (event: PointerEvent) => {
      if (event.pointerType === "touch") return;
      const current = hoveredElRef.current;
      if (!current) return;
      const related = event.relatedTarget;
      if (related instanceof Node && current.contains(related)) {
        return;
      }
      const nextTarget = findTooltipTarget(related);
      if (nextTarget === current) return;
      syncPointerTarget(nextTarget);
    };

    const onPointerMove = (event: PointerEvent) => {
      if (event.pointerType === "touch") return;
      lastPointerRef.current = { x: event.clientX, y: event.clientY };
      if (moveRafRef.current !== null) return;
      moveRafRef.current = window.requestAnimationFrame(() => {
        moveRafRef.current = null;
        const pt = lastPointerRef.current;
        if (!pt) return;
        const hit = document.elementFromPoint(pt.x, pt.y);
        const resolved = findTooltipTarget(hit);
        syncPointerTarget(resolved);
      });
    };

    const onPointerDown = () => {
      const current = hoveredElRef.current ?? activeRef.current?.el ?? null;
      if (current) {
        suppressedElRef.current = current;
      }
      hideImmediate(true);
    };

    const onFocusIn = (event: FocusEvent) => {
      const targetEl = event.target instanceof Element ? event.target : null;
      if (!targetEl || !matchesFocusVisible(targetEl)) return;
      const resolved = findTooltipTarget(targetEl);
      if (!resolved) return;
      showForTarget(resolved, WARM_TOOLTIP_DELAY_MS);
    };

    const onFocusOut = (event: FocusEvent) => {
      const current = hoveredElRef.current ?? activeRef.current?.el ?? null;
      if (!current) return;
      const related = event.relatedTarget;
      if (related instanceof Node && current.contains(related)) return;
      hideImmediate(true);
    };

    const onScroll = () => {
      hideImmediate(true, { resetWarm: true });
    };

    const onResize = () => {
      hideImmediate(true);
    };

    const onWindowBlur = () => {
      hideImmediate(true);
    };

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        hideImmediate(true);
      }
    };

    document.addEventListener("pointerover", onPointerOver, true);
    document.addEventListener("pointerout", onPointerOut, true);
    document.addEventListener("pointermove", onPointerMove, { passive: true });
    document.addEventListener("pointerdown", onPointerDown, true);
    document.addEventListener("focusin", onFocusIn, true);
    document.addEventListener("focusout", onFocusOut, true);
    window.addEventListener("scroll", onScroll, { capture: true, passive: true });
    window.addEventListener("resize", onResize);
    window.addEventListener("blur", onWindowBlur);
    window.addEventListener("keydown", onKeyDown, true);

    return () => {
      clearShowTimer();
      if (moveRafRef.current !== null) {
        window.cancelAnimationFrame(moveRafRef.current);
        moveRafRef.current = null;
      }
      restoreStashedTitle();
      document.removeEventListener("pointerover", onPointerOver, true);
      document.removeEventListener("pointerout", onPointerOut, true);
      document.removeEventListener("pointermove", onPointerMove);
      document.removeEventListener("pointerdown", onPointerDown, true);
      document.removeEventListener("focusin", onFocusIn, true);
      document.removeEventListener("focusout", onFocusOut, true);
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("blur", onWindowBlur);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, []);

  useLayoutEffect(() => {
    if (!active || !tooltipRef.current) return;
    if (!active.el.isConnected) {
      setActive(null);
      setPosition(null);
      return;
    }
    const anchorRect = active.el.getBoundingClientRect();
    if (anchorRect.width === 0 && anchorRect.height === 0) {
      setActive(null);
      setPosition(null);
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
  }, [active?.el, active?.text, active?.placement, active?.seq]);

  if (typeof document === "undefined" || !active) {
    return null;
  }

  return createPortal(
    <div
      key={active.seq}
      ref={tooltipRef}
      role="tooltip"
      className={position ? "app-tooltip is-positioned" : "app-tooltip"}
      data-placement={position ? position.placement : active.placement}
      style={{
        top: position ? position.top : 0,
        left: position ? position.left : 0,
      }}
    >
      {active.text}
    </div>,
    document.body,
  );
}
