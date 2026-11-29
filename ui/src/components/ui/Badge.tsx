import type { ReactNode } from "react";

export type BadgeTone = "neutral" | "accent" | "warn" | "danger" | "info";

export interface BadgeProps {
  tone?: BadgeTone;
  mono?: boolean;
  title?: string;
  className?: string;
  children: ReactNode;
}

const TONE_CLASS_MAP: Record<BadgeTone, string> = {
  neutral: "neutral",
  accent: "ok",
  warn: "warn",
  danger: "err",
  info: "info",
};

/** Compact status pill mapped onto Antlane's semantic badge palette. */
export function Badge({
  tone = "neutral",
  mono = false,
  title,
  className = "",
  children,
}: BadgeProps) {
  const classes = [
    "badge",
    TONE_CLASS_MAP[tone],
    mono ? "mono" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <span className={classes} title={title}>
      {children}
    </span>
  );
}
