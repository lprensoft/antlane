import type { MouseEventHandler, ReactNode } from "react";

export type BadgeTone = "neutral" | "accent" | "warn" | "danger" | "info";

export interface BadgeProps {
  tone?: BadgeTone;
  mono?: boolean;
  title?: string;
  className?: string;
  onClick?: MouseEventHandler<HTMLButtonElement>;
  children: ReactNode;
}

const TONE_CLASS_MAP: Record<BadgeTone, string> = {
  neutral: "neutral",
  accent: "ok",
  warn: "warn",
  danger: "err",
  info: "info",
};

/** Compact status badge mapped onto Antlane's semantic palette, optionally clickable. */
export function Badge({
  tone = "neutral",
  mono = false,
  title,
  className = "",
  onClick,
  children,
}: BadgeProps) {
  const classes = [
    "badge",
    TONE_CLASS_MAP[tone],
    mono ? "mono" : "",
    onClick ? "is-clickable" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  if (onClick) {
    return (
      <button type="button" className={classes} title={title} onClick={onClick}>
        {children}
      </button>
    );
  }

  return (
    <span className={classes} title={title}>
      {children}
    </span>
  );
}
