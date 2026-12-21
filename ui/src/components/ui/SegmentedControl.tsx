import { useRef, type KeyboardEvent, type ReactNode } from "react";

export interface SegmentedOption<T extends string = string> {
  value: T;
  label: ReactNode;
  title?: string;
  ariaLabel?: string;
  disabled?: boolean;
}

export interface SegmentedControlProps<T extends string = string> {
  value: T;
  options: SegmentedOption<T>[];
  onChange: (next: T) => void;
  tone?: "accent" | "surface";
  size?: "default" | "sm" | "xs";
  disabled?: boolean;
  ariaLabel?: string;
  title?: string;
  role?: "group" | "radiogroup";
  className?: string;
}

/** Resolve which radio option receives `tabIndex={0}` in a radiogroup. */
export function resolveRadioGroupTabStopIndex<T extends string>(
  options: readonly Pick<SegmentedOption<T>, "value" | "disabled">[],
  value: T,
  groupDisabled = false,
): number {
  if (groupDisabled || options.length === 0) return -1;
  const activeIdx = options.findIndex(
    (opt) => opt.value === value && !opt.disabled,
  );
  if (activeIdx >= 0) return activeIdx;
  return options.findIndex((opt) => !opt.disabled);
}

/** Resolve the next enabled radio index for arrow/Home/End keys in a radiogroup. */
export function resolveRadioGroupKeyTargetIndex<T extends string>(
  options: readonly Pick<SegmentedOption<T>, "disabled">[],
  currentIndex: number,
  key: string,
  groupDisabled = false,
): number | null {
  const len = options.length;
  if (groupDisabled || len === 0) return null;
  const start = Math.max(0, Math.min(len - 1, currentIndex));

  if (key === "ArrowRight" || key === "ArrowDown") {
    for (let offset = 1; offset <= len; offset += 1) {
      const idx = (start + offset) % len;
      if (!options[idx]?.disabled) return idx;
    }
    return null;
  }

  if (key === "ArrowLeft" || key === "ArrowUp") {
    for (let offset = 1; offset <= len; offset += 1) {
      const idx = (start - offset + len) % len;
      if (!options[idx]?.disabled) return idx;
    }
    return null;
  }

  if (key === "Home") {
    const first = options.findIndex((opt) => !opt.disabled);
    return first >= 0 ? first : null;
  }

  if (key === "End") {
    for (let idx = len - 1; idx >= 0; idx -= 1) {
      if (!options[idx]?.disabled) return idx;
    }
    return null;
  }

  return null;
}

/** Shared segmented button group supporting accent (solid) and surface (pill) tones. */
export function SegmentedControl<T extends string = string>({
  value,
  options,
  onChange,
  tone = "accent",
  size = "default",
  disabled = false,
  ariaLabel,
  title,
  role = "group",
  className = "",
}: SegmentedControlProps<T>) {
  const buttonRefs = useRef<Array<HTMLButtonElement | null>>([]);
  buttonRefs.current.length = options.length;

  const isRadioGroup = role === "radiogroup";
  const radioTabStopIndex = isRadioGroup
    ? resolveRadioGroupTabStopIndex(options, value, disabled)
    : -1;

  const handleRadioKeyDown = (
    index: number,
    ev: KeyboardEvent<HTMLButtonElement>,
  ) => {
    if (!isRadioGroup || ev.altKey || ev.ctrlKey || ev.metaKey) return;
    const targetIndex = resolveRadioGroupKeyTargetIndex(
      options,
      index,
      ev.key,
      disabled,
    );
    if (targetIndex === null) return;
    ev.preventDefault();
    buttonRefs.current[targetIndex]?.focus();
    const targetOpt = options[targetIndex];
    if (targetOpt && targetOpt.value !== value) {
      onChange(targetOpt.value);
    }
  };

  const classes = [
    "seg-control",
    tone === "surface" ? "is-surface" : "",
    size === "sm" ? "is-sm" : size === "xs" ? "is-xs" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div className={classes} role={role} aria-label={ariaLabel}>
      {options.map((opt, index) => {
        const isActive = opt.value === value;
        const optDisabled = disabled || opt.disabled;
        return (
          <button
            key={opt.value}
            ref={(el) => {
              buttonRefs.current[index] = el;
            }}
            type="button"
            role={isRadioGroup ? "radio" : undefined}
            tabIndex={
              isRadioGroup ? (index === radioTabStopIndex ? 0 : -1) : undefined
            }
            className={`seg-btn ${isActive ? "active" : ""}`}
            aria-label={opt.ariaLabel}
            aria-pressed={role === "group" ? isActive : undefined}
            aria-checked={isRadioGroup ? isActive : undefined}
            disabled={optDisabled}
            title={opt.title ?? title}
            onClick={() => onChange(opt.value)}
            onKeyDown={
              isRadioGroup ? (ev) => handleRadioKeyDown(index, ev) : undefined
            }
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
