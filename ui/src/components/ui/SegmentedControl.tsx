import type { ReactNode } from "react";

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
  role?: "group" | "radiogroup";
  className?: string;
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
  role = "group",
  className = "",
}: SegmentedControlProps<T>) {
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
      {options.map((opt) => {
        const isActive = opt.value === value;
        const optDisabled = disabled || opt.disabled;
        return (
          <button
            key={opt.value}
            type="button"
            role={role === "radiogroup" ? "radio" : undefined}
            className={`seg-btn ${isActive ? "active" : ""}`}
            aria-label={opt.ariaLabel}
            aria-pressed={role === "group" ? isActive : undefined}
            aria-checked={role === "radiogroup" ? isActive : undefined}
            disabled={optDisabled}
            title={opt.title}
            onClick={() => onChange(opt.value)}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
