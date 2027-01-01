import { useCallback, useEffect, useId, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { HelpCircleIcon } from "../Icons";

export interface HelpTooltipProps {
  title?: string;
  description: string;
  ariaLabel?: string;
  maxWidth?: number;
}

interface PopoverGeometry {
  top?: number;
  bottom?: number;
  left: number;
  maxWidth: number;
}

export function HelpTooltip({
  title,
  description,
  ariaLabel,
  maxWidth = 280,
}: HelpTooltipProps) {
  const [open, setOpen] = useState(false);
  const [geometry, setGeometry] = useState<PopoverGeometry | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const tooltipId = useId();

  const updateGeometry = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const viewportW = window.innerWidth;
    const viewportH = window.innerHeight;
    const gap = 8;
    const clampedWidth = Math.min(maxWidth, Math.max(180, viewportW - 20));
    const spaceBelow = viewportH - rect.bottom - gap - 10;
    const spaceAbove = rect.top - gap - 10;
    const openUpward = spaceBelow < 140 && spaceAbove > spaceBelow;
    const centeredLeft = rect.left + rect.width / 2 - clampedWidth / 2;
    const clampedLeft = Math.max(
      10,
      Math.min(centeredLeft, viewportW - clampedWidth - 10),
    );

    if (openUpward) {
      setGeometry({
        bottom: viewportH - rect.top + gap,
        left: clampedLeft,
        maxWidth: clampedWidth,
      });
    } else {
      setGeometry({
        top: rect.bottom + gap,
        left: clampedLeft,
        maxWidth: clampedWidth,
      });
    }
  }, [maxWidth]);

  useEffect(() => {
    if (!open) return;
    updateGeometry();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        setOpen(false);
      }
    };
    const onViewportChange = () => setOpen(false);
    document.addEventListener("keydown", onKeyDown);
    window.addEventListener("scroll", onViewportChange, true);
    window.addEventListener("resize", onViewportChange);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("scroll", onViewportChange, true);
      window.removeEventListener("resize", onViewportChange);
    };
  }, [open, updateGeometry]);

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        className="help-tooltip-trigger"
        aria-label={ariaLabel ?? title ?? description}
        aria-describedby={open ? tooltipId : undefined}
        onMouseEnter={() => {
          updateGeometry();
          setOpen(true);
        }}
        onMouseLeave={() => setOpen(false)}
        onFocus={() => {
          updateGeometry();
          setOpen(true);
        }}
        onBlur={() => setOpen(false)}
        onClick={(e) => {
          e.preventDefault();
          e.stopPropagation();
          updateGeometry();
          setOpen((prev) => !prev);
        }}
      >
        <HelpCircleIcon width={14} height={14} />
      </button>

      {open &&
        geometry &&
        createPortal(
          <div
            id={tooltipId}
            role="tooltip"
            className="help-tooltip-popover"
            style={{
              top: geometry.top,
              bottom: geometry.bottom,
              left: geometry.left,
              maxWidth: geometry.maxWidth,
            }}
          >
            {title && <div className="help-tooltip-title">{title}</div>}
            <div className="help-tooltip-desc">{description}</div>
          </div>,
          document.body,
        )}
    </>
  );
}
