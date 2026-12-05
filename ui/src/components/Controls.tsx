import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { CheckIcon, ChevronDownIcon } from "./Icons";

interface ToggleSwitchProps {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  ariaLabel: string;
  title?: string;
  size?: "default" | "sm";
}

export function ToggleSwitch({
  checked,
  onChange,
  disabled,
  ariaLabel,
  title,
  size = "default",
}: ToggleSwitchProps) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      title={title}
      disabled={disabled}
      className={`switch ${size === "sm" ? "is-sm" : ""} ${checked ? "is-on" : ""}`}
      onClick={() => onChange(!checked)}
    >
      <span className="switch-thumb" />
    </button>
  );
}

interface SettingGroupProps {
  title: string;
  action?: ReactNode;
  children: ReactNode;
}

export function SettingGroup({ title, action, children }: SettingGroupProps) {
  return (
    <section className="setting-group">
      <div className="setting-group-header">
        <h2 className="setting-group-title">{title}</h2>
        {action && <div className="setting-group-action">{action}</div>}
      </div>
      <div className="setting-card">{children}</div>
    </section>
  );
}

export type IconTone = "neutral" | "accent" | "warn" | "danger" | "info";

interface SettingRowProps {
  id?: string;
  highlighted?: boolean;
  icon: ReactNode;
  iconTone?: IconTone;
  title: ReactNode;
  description?: ReactNode;
  control?: ReactNode;
}

export function SettingRow({
  id,
  highlighted = false,
  icon,
  iconTone = "neutral",
  title,
  description,
  control,
}: SettingRowProps) {
  return (
    <div
      id={id}
      className={`setting-row${highlighted ? " is-focus-highlight" : ""}`}
    >
      <div className={`row-icon tone-${iconTone}`}>{icon}</div>
      <div className="row-main">
        <div className="row-title">{title}</div>
        {description && <div className="row-desc">{description}</div>}
      </div>
      {control && <div className="row-control">{control}</div>}
    </div>
  );
}

export interface SelectOption<T extends string = string> {
  value: T;
  label: string;
  group?: string;
  disabled?: boolean;
}

interface CustomSelectProps<T extends string = string> {
  value: T;
  options: SelectOption<T>[];
  onChange: (next: T) => void;
  disabled?: boolean;
  ariaLabel?: string;
  className?: string;
  size?: "default" | "sm";
  fullWidth?: boolean;
  placeholder?: string;
}

interface MenuGeometry {
  top?: number;
  bottom?: number;
  left: number;
  minWidth: number;
  maxWidth: number;
  maxHeight: number;
}

export function CustomSelect<T extends string = string>({
  value,
  options,
  onChange,
  disabled,
  ariaLabel,
  className = "",
  size = "default",
  fullWidth = false,
  placeholder = "",
}: CustomSelectProps<T>) {
  const [open, setOpen] = useState(false);
  const [highlightedIdx, setHighlightedIdx] = useState<number>(-1);
  const [geometry, setGeometry] = useState<MenuGeometry | null>(null);

  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);

  const selectedIdx = useMemo(
    () => options.findIndex((opt) => opt.value === value),
    [options, value],
  );
  const selectedOption = selectedIdx >= 0 ? options[selectedIdx] : undefined;

  const updateGeometry = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const viewportW = window.innerWidth;
    const viewportH = window.innerHeight;
    const gap = 6;
    const maxAllowed = 260;

    const spaceBelow = Math.max(0, viewportH - rect.bottom - gap - 8);
    const spaceAbove = Math.max(0, rect.top - gap - 8);
    const estimatedHeight = Math.min(maxAllowed, Math.max(48, options.length * 34 + 16));
    const openUpward = spaceBelow < estimatedHeight && spaceAbove > spaceBelow;

    const minWidth = Math.max(rect.width, 120);
    const maxWidth = Math.min(Math.max(rect.width, 320), viewportW - 16);
    const clampedLeft = Math.max(8, Math.min(rect.left, viewportW - minWidth - 8));

    if (openUpward) {
      setGeometry({
        bottom: viewportH - rect.top + gap,
        left: clampedLeft,
        minWidth,
        maxWidth,
        maxHeight: Math.min(maxAllowed, spaceAbove),
      });
    } else {
      setGeometry({
        top: rect.bottom + gap,
        left: clampedLeft,
        minWidth,
        maxWidth,
        maxHeight: Math.min(maxAllowed, Math.max(120, spaceBelow)),
      });
    }
  }, [options.length]);

  useLayoutEffect(() => {
    if (!open) return;
    updateGeometry();
  }, [open, updateGeometry]);

  useEffect(() => {
    if (!open) return;
    if (selectedIdx >= 0) {
      setHighlightedIdx(selectedIdx);
    } else {
      setHighlightedIdx(options.findIndex((o) => !o.disabled));
    }
  }, [open, options, selectedIdx]);

  useEffect(() => {
    if (disabled && open) {
      setOpen(false);
    }
  }, [disabled, open]);

  useEffect(() => {
    if (!open) return;

    const handleMouseDown = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (
        (triggerRef.current && triggerRef.current.contains(target)) ||
        (menuRef.current && menuRef.current.contains(target))
      ) {
        return;
      }
      setOpen(false);
    };

    const handleKeyDown = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        setOpen(false);
        triggerRef.current?.focus();
      }
    };

    const handleScroll = (e: Event) => {
      const target = e.target as Node | null;
      if (menuRef.current && target && menuRef.current.contains(target)) {
        return;
      }
      setOpen(false);
    };

    const handleResize = () => {
      setOpen(false);
    };

    document.addEventListener("mousedown", handleMouseDown);
    document.addEventListener("keydown", handleKeyDown);
    window.addEventListener("scroll", handleScroll, true);
    window.addEventListener("resize", handleResize);
    return () => {
      document.removeEventListener("mousedown", handleMouseDown);
      document.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("scroll", handleScroll, true);
      window.removeEventListener("resize", handleResize);
    };
  }, [open]);

  const moveHighlight = (delta: number) => {
    if (options.length === 0) return;
    let next = highlightedIdx;
    for (let step = 0; step < options.length; step += 1) {
      next = (next + delta + options.length) % options.length;
      if (!options[next].disabled) {
        setHighlightedIdx(next);
        return;
      }
    }
  };

  const commitIndex = (idx: number) => {
    const opt = options[idx];
    if (!opt || opt.disabled) return;
    setOpen(false);
    if (opt.value !== value) {
      onChange(opt.value);
    }
    triggerRef.current?.focus();
  };

  const handleTriggerKeyDown = (e: KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (!open) {
        setOpen(true);
      } else {
        moveHighlight(e.key === "ArrowDown" ? 1 : -1);
      }
    } else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (!open) {
        setOpen(true);
      } else if (highlightedIdx >= 0) {
        commitIndex(highlightedIdx);
      } else {
        setOpen(false);
      }
    }
  };

  const triggerClasses = [
    "cselect-trigger",
    size === "sm" ? "is-sm" : "",
    fullWidth ? "is-full" : "",
    open ? "is-open" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        role="combobox"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        disabled={disabled}
        className={triggerClasses}
        onClick={() => {
          if (!disabled) {
            setOpen((prev) => !prev);
          }
        }}
        onKeyDown={handleTriggerKeyDown}
      >
        <span className="cselect-value">
          {selectedOption?.label ?? placeholder}
        </span>
        <span className={`cselect-chevron ${open ? "is-open" : ""}`}>
          <ChevronDownIcon width={14} height={14} />
        </span>
      </button>

      {open &&
        geometry &&
        createPortal(
          <div
            ref={menuRef}
            role="listbox"
            aria-label={ariaLabel}
            className="cselect-menu"
            style={{
              top: geometry.top,
              bottom: geometry.bottom,
              left: geometry.left,
              minWidth: geometry.minWidth,
              maxWidth: geometry.maxWidth,
              maxHeight: geometry.maxHeight,
            }}
          >
            {options.map((opt, idx) => {
              const prevGroup = idx > 0 ? options[idx - 1].group : undefined;
              const showGroup = Boolean(opt.group && opt.group !== prevGroup);
              const isSelected = opt.value === value;
              const isHighlighted = idx === highlightedIdx;
              return (
                <div key={`${opt.group ?? ""}:${opt.value}:${idx}`}>
                  {showGroup && (
                    <div className="cselect-group-label">{opt.group}</div>
                  )}
                  <button
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    disabled={opt.disabled}
                    className={`cselect-option ${isSelected ? "is-selected" : ""} ${
                      isHighlighted ? "is-highlighted" : ""
                    }`}
                    onMouseEnter={() => setHighlightedIdx(idx)}
                    onClick={() => commitIndex(idx)}
                  >
                    <span className="cselect-option-label">{opt.label}</span>
                    {isSelected && (
                      <span className="cselect-option-check">
                        <CheckIcon width={14} height={14} />
                      </span>
                    )}
                  </button>
                </div>
              );
            })}
          </div>,
          document.body,
        )}
    </>
  );
}
