import type { ReactNode } from "react";

export type BannerTone = "warn" | "info" | "danger" | "accent";

export interface BannerProps {
  tone?: BannerTone;
  icon?: ReactNode;
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  compact?: boolean;
  className?: string;
}

/** Shared notification/status banner for global headers and inline notices. */
export function Banner({
  tone = "warn",
  icon,
  title,
  description,
  actions,
  compact = false,
  className = "",
}: BannerProps) {
  const toneClass = tone === "warn" ? "" : `is-${tone}`;
  const classes = ["banner", toneClass, compact ? "is-compact" : "", className]
    .filter(Boolean)
    .join(" ");

  return (
    <div className={classes}>
      <div className="banner-body">
        {icon && <span className="banner-icon">{icon}</span>}
        <div>
          {title && <div className="banner-title">{title}</div>}
          {description && <div className="banner-desc">{description}</div>}
        </div>
      </div>
      {actions && <div className="banner-actions">{actions}</div>}
    </div>
  );
}
