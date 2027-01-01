import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { isProtectStateLive, type ProtectState } from "../protectState";
import { LockIcon } from "./Icons";

export type LaneKind = "proxy" | "direct" | "block";

export interface LaneAppDetail {
  label: string;
  value: ReactNode;
  tone?: "lane" | "accent" | "muted";
  wrap?: boolean;
}

export interface LaneApp {
  id: string;
  name: string;
  sub: string;
  subContent?: ReactNode;
  /** Where this app's traffic currently ends up. */
  target: LaneKind;
  /** All output lanes currently receiving connections from this app. */
  activeTargets?: LaneKind[];
  pending?: boolean;
  readOnly?: boolean;
  killSwitch: boolean;
  icon: ReactNode;
  details?: LaneAppDetail[];
  /** Recently active lane retained briefly to prevent flicker; stops animating ants. */
  idle?: boolean;
}

export interface LaneOutput {
  kind: LaneKind;
  title: string;
  sub: string;
  count?: string | null;
  /** Whether any traffic is routed to this output at all. */
  active: boolean;
}

interface LaneMapProps {
  apps: LaneApp[];
  overflowLabel?: string | null;
  onNextPage?: () => void;
  pageSize?: number;
  outputs: LaneOutput[];
  state: ProtectState;
  hubLabel: string;
  hubSub: string;
  /** Seconds per ant cycle on live lanes; lower is faster. */
  speed: number;
  killSwitchLabel: string;
  emptyContent?: ReactNode;
  onAppClick?: (id: string) => void;
}

const APP_ROW_H = 44;
const APP_ROW_GAP = 10;
const OUT_ROW_H = 54;
const OUT_ROW_GAP = 12;
const HUB_SIZE = 64;
const MIN_HEIGHT = 168;

function clamp(v: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, v));
}

function curve(x0: number, y0: number, x1: number, y1: number): string {
  const dx = x1 - x0;
  return `M ${x0} ${y0} C ${x0 + dx * 0.55} ${y0}, ${x1 - dx * 0.45} ${y1}, ${x1} ${y1}`;
}

function AntlaneHubMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="6 5 87 87"
      className={className}
      aria-hidden="true"
      focusable="false"
    >
      <path
        fill="currentColor"
        d="M9 81.25 38 21Q41 14 49 14T60 21L70 42Q63 45 54 46L49 34 29 78Q27.5 81.25 24 81.25ZM64 70Q74 68 81 64L89 81.25H73Q70 81.25 68 78Z"
      />
      <path
        fill="currentColor"
        d="M35 82C43 45 70 63 90 31C85 70 57 58 35 82Z"
      />
    </svg>
  );
}

export interface LaneCardPositionInput {
  anchorRect: {
    left: number;
    top: number;
    bottom: number;
    width: number;
    height: number;
  };
  cardHeight: number;
  viewportWidth: number;
  viewportHeight: number;
  safeTop: number;
  gap?: number;
  margin?: number;
}

export interface LaneCardPosition {
  left: number;
  top: number;
  width: number;
  placement: "bottom" | "top";
}

export function computeLaneCardPosition(
  input: LaneCardPositionInput,
): LaneCardPosition {
  const { anchorRect, cardHeight, viewportWidth, viewportHeight, safeTop } =
    input;
  const gap = input.gap ?? 6;
  const margin = input.margin ?? 8;
  const maxBottom = viewportHeight - margin;
  const spaceBelow = maxBottom - (anchorRect.bottom + gap);
  const spaceAbove = anchorRect.top - gap - safeTop;

  const placement: "bottom" | "top" =
    spaceBelow >= cardHeight || spaceBelow >= spaceAbove ? "bottom" : "top";
  const rawTop =
    placement === "bottom"
      ? anchorRect.bottom + gap
      : anchorRect.top - gap - cardHeight;
  const top = Math.round(
    clamp(rawTop, safeTop, Math.max(safeTop, maxBottom - cardHeight)),
  );
  const width = Math.round(
    Math.min(anchorRect.width, Math.max(0, viewportWidth - margin * 2)),
  );
  const left = Math.round(
    clamp(anchorRect.left, margin, Math.max(margin, viewportWidth - width - margin)),
  );

  return { left, top, width, placement };
}

/**
 * Dashboard "lane map": every controlled app → Antlane hub → outcome
 * (proxy / direct / block). Marching-ant dots flow along live lanes.
 */
export function LaneMap({
  apps,
  overflowLabel,
  onNextPage,
  pageSize,
  outputs,
  state,
  hubLabel,
  hubSub,
  speed,
  killSwitchLabel,
  emptyContent,
  onAppClick,
}: LaneMapProps) {
  const rootRef = useRef<HTMLDivElement | null>(null);
  const emptyColRef = useRef<HTMLDivElement | null>(null);
  const nodeRefs = useRef<Map<string, HTMLButtonElement>>(new Map());
  const cardRef = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(0);
  const [emptyHeight, setEmptyHeight] = useState(0);
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [cardPos, setCardPos] = useState<LaneCardPosition | null>(null);

  useLayoutEffect(() => {
    const el = rootRef.current;
    if (!el) return;
    setWidth(el.getBoundingClientRect().width);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect.width;
      if (typeof w === "number") setWidth(w);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useLayoutEffect(() => {
    if (apps.length > 0) {
      setEmptyHeight(0);
      return;
    }
    const el = emptyColRef.current;
    if (!el) return;
    const measure = () => {
      const nextH = Math.ceil(el.getBoundingClientRect().height);
      setEmptyHeight((prev) => (prev === nextH ? prev : nextH));
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, [apps.length, width]);

  const live = isProtectStateLive(state);
  const locked = state === "locked";
  const coreUnavailable = state === "locked" || state === "core_down";

  const leftRows = apps.length + (overflowLabel ? 1 : 0);
  const leftH =
    apps.length === 0 ? emptyHeight : leftRows * APP_ROW_H + (leftRows - 1) * APP_ROW_GAP;
  const rightH = outputs.length * OUT_ROW_H + (outputs.length - 1) * OUT_ROW_GAP;
  // Keep the hub and outputs stationary even on a shorter final page.
  const pageHeight =
    overflowLabel && pageSize ? pageSize * APP_ROW_H + (pageSize - 1) * APP_ROW_GAP : 0;
  const height = Math.max(leftH, rightH, MIN_HEIGHT, pageHeight);

  const W = Math.max(width, 480);
  const leftW = clamp(W * 0.3, 168, 230);
  const rightW = clamp(W * 0.3, 180, 260);
  const hubX = leftW + (W - leftW - rightW) / 2;
  const hubY = height / 2;
  const leftTop = apps.length === 0 ? 0 : (height - Math.max(leftH, pageHeight)) / 2;
  const rightTop = (height - rightH) / 2;

  const hovered = hoverId ? apps.find((a) => a.id === hoverId) ?? null : null;
  const hoveredIndex = hovered ? apps.indexOf(hovered) : -1;

  useLayoutEffect(() => {
    if (!hovered || !hovered.details || hovered.details.length === 0) {
      setCardPos(null);
      return;
    }
    if (typeof window === "undefined" || typeof document === "undefined") {
      return;
    }

    const updatePosition = () => {
      const anchor = nodeRefs.current.get(hovered.id);
      const card = cardRef.current;
      if (!anchor || !card) return;
      const titlebarBottom =
        document.querySelector(".titlebar")?.getBoundingClientRect().bottom ?? 38;
      const safeTop = Math.max(0, titlebarBottom) + 8;
      const anchorRect = anchor.getBoundingClientRect();
      if (anchorRect.bottom <= safeTop || anchorRect.top >= window.innerHeight) {
        setHoverId(null);
        setCardPos(null);
        return;
      }
      const cardHeight = card.getBoundingClientRect().height;
      const next = computeLaneCardPosition({
        anchorRect,
        cardHeight,
        viewportWidth: window.innerWidth,
        viewportHeight: window.innerHeight,
        safeTop,
      });
      setCardPos((prev) =>
        prev &&
        prev.left === next.left &&
        prev.top === next.top &&
        prev.width === next.width &&
        prev.placement === next.placement
          ? prev
          : next,
      );
    };

    updatePosition();
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver(updatePosition);
      if (cardRef.current) ro.observe(cardRef.current);
      if (rootRef.current) ro.observe(rootRef.current);
      const container = rootRef.current?.closest(".workspace-inner");
      if (container) ro.observe(container);
    }
    window.addEventListener("scroll", updatePosition, true);
    window.addEventListener("resize", updatePosition);
    return () => {
      ro?.disconnect();
      window.removeEventListener("scroll", updatePosition, true);
      window.removeEventListener("resize", updatePosition);
    };
  }, [
    hovered?.id,
    hovered?.details?.length,
    hoveredIndex,
    leftTop,
    height,
    apps.length,
    Boolean(overflowLabel),
    width,
  ]);

  const appLaneLive = (app: LaneApp) =>
    live && !app.idle && !app.pending && !(coreUnavailable && app.target === "proxy");
  const outLaneLive = (out: LaneOutput) =>
    live && out.active && !(coreUnavailable && out.kind === "proxy");
  const isOutputHovered = (kind: LaneKind) =>
    Boolean(
      hovered &&
        (hovered.activeTargets
          ? hovered.activeTargets.includes(kind)
          : hovered.target === kind),
    );

  return (
    <div
      ref={rootRef}
      className={`lane-map is-${state} ${hovered ? "has-hover" : ""}`}
      style={{ height }}
    >
      {width > 0 && (
        <svg
          className="lane-map-svg"
          width={W}
          height={height}
          viewBox={`0 0 ${W} ${height}`}
          aria-hidden="true"
        >
          {apps.map((app, i) => {
            const y = leftTop + i * (APP_ROW_H + APP_ROW_GAP) + APP_ROW_H / 2;
            const d = curve(leftW, y, hubX - HUB_SIZE / 2, hubY);
            const isOn = hovered?.id === app.id;
            return (
              <g
                key={app.id}
                className={`lane is-${app.pending ? "pending" : app.target} ${appLaneLive(app) ? "is-live" : ""} ${
                  app.idle ? "is-idle" : ""
                } ${isOn ? "is-on" : ""}`}
              >
                <path className="lane-base" d={d} />
                <path
                  className="lane-ants"
                  d={d}
                  style={{ animationDuration: `${(speed * (1 + (i % 3) * 0.15)).toFixed(2)}s` }}
                />
              </g>
            );
          })}
          {outputs.map((out, i) => {
            const y = rightTop + i * (OUT_ROW_H + OUT_ROW_GAP) + OUT_ROW_H / 2;
            const d = curve(hubX + HUB_SIZE / 2, hubY, W - rightW, y);
            const isOn = isOutputHovered(out.kind);
            return (
              <g
                key={out.kind}
                className={`lane is-${out.kind} ${outLaneLive(out) ? "is-live" : ""} ${
                  out.active ? "" : "is-idle"
                } ${isOn ? "is-on" : ""}`}
              >
                <path className="lane-base" d={d} />
                <path
                  className="lane-ants"
                  d={d}
                  style={{
                    animationDuration: `${(out.kind === "proxy" ? speed : speed * 1.4).toFixed(2)}s`,
                  }}
                />
              </g>
            );
          })}
        </svg>
      )}

      <div
        className={`lane-col is-apps ${apps.length === 0 ? "is-empty-col" : ""}`}
        style={
          apps.length === 0
            ? { width: leftW, top: 0, height }
            : { width: leftW, top: leftTop, gap: APP_ROW_GAP }
        }
      >
        {apps.length === 0 && (
          <div ref={emptyColRef} className="lane-empty-wrap">
            {emptyContent}
          </div>
        )}
        {apps.map((app) => (
          <button
            key={app.id}
            ref={(el) => {
              if (el) {
                nodeRefs.current.set(app.id, el);
              } else {
                nodeRefs.current.delete(app.id);
              }
            }}
            type="button"
            className={`lane-node is-${app.pending ? "pending" : app.target} ${app.idle ? "is-idle" : ""} ${
              hovered?.id === app.id ? "is-on" : ""
            }`}
            style={{ height: APP_ROW_H }}
            onMouseEnter={() => setHoverId(app.id)}
            onMouseLeave={() => setHoverId(null)}
            onFocus={() => setHoverId(app.id)}
            onBlur={() => setHoverId(null)}
            aria-disabled={app.readOnly || undefined}
            onClick={app.readOnly ? undefined : () => onAppClick?.(app.id)}
            aria-label={`${app.name} · ${app.sub}`}
          >
            <span className="lane-node-icon">{app.icon}</span>
            <span className="lane-node-text">
              <span className="lane-node-name">{app.name}</span>
              <span className="lane-node-sub">{app.subContent ?? app.sub}</span>
            </span>
            {app.killSwitch && (
              <span className="lane-node-lock" title={killSwitchLabel}>
                <LockIcon width={13} height={13} />
              </span>
            )}
          </button>
        ))}
        {overflowLabel && (
          <button
            type="button"
            className="lane-node-more"
            style={{ height: APP_ROW_H, marginTop: Math.max(0, pageHeight - leftH) }}
            onClick={onNextPage}
          >
            {overflowLabel}
          </button>
        )}
      </div>

      {hovered &&
        hovered.details &&
        hovered.details.length > 0 &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={cardRef}
            className={`lane-card is-${hovered.pending ? "pending" : hovered.target}`}
            role="tooltip"
            data-placement={cardPos?.placement}
            style={
              cardPos
                ? {
                    left: cardPos.left,
                    top: cardPos.top,
                    width: cardPos.width,
                    visibility: "visible",
                  }
                : { left: 0, top: 0, width: leftW, visibility: "hidden" }
            }
          >
            <div className="lane-card-head">
              <span className="lane-card-dot" />
              <span className="lane-card-name">{hovered.name}</span>
            </div>
            <dl className="lane-card-rows">
              {hovered.details.map((d) => (
                <div
                  key={d.label}
                  className={`lane-card-row ${d.wrap ? "is-wrap" : ""}`}
                >
                  <dt>{d.label}</dt>
                  <dd className={d.tone ? `is-${d.tone}` : undefined}>{d.value}</dd>
                </div>
              ))}
            </dl>
          </div>,
          document.body,
        )}

      <div
        className="lane-hub"
        style={{ left: hubX - HUB_SIZE / 2, top: hubY - HUB_SIZE / 2, width: HUB_SIZE }}
      >
        <div className="lane-hub-core" style={{ width: HUB_SIZE, height: HUB_SIZE }}>
          {locked ? (
            <LockIcon width={26} height={26} className="lane-hub-lock" />
          ) : (
            <AntlaneHubMark className="lane-hub-logo" />
          )}
        </div>
        <div className="lane-hub-label">{hubLabel}</div>
        <div className="lane-hub-sub">{hubSub}</div>
      </div>

      <div className="lane-col is-outputs" style={{ width: rightW, top: rightTop, gap: OUT_ROW_GAP }}>
        {outputs.map((out) => (
          <div
            key={out.kind}
            className={`lane-out is-${out.kind} ${out.active ? "" : "is-idle"} ${
              isOutputHovered(out.kind) ? "is-on" : ""
            }`}
            style={{ height: OUT_ROW_H }}
            title={`${out.title} · ${out.sub}`}
          >
            <span className="lane-out-dot" />
            <span className="lane-node-text">
              <span className="lane-node-name">{out.title}</span>
              <span className="lane-node-sub">{out.sub}</span>
            </span>
            {out.count && <span className="lane-out-count mono">{out.count}</span>}
          </div>
        ))}
      </div>
    </div>
  );
}
