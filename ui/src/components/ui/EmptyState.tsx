import type { ReactNode } from "react";

export interface EmptyStateProps {
  icon?: ReactNode;
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  card?: boolean;
  className?: string;
}

/** Shared empty-state display, either bordered `.empty-card` or inline `.empty-state`. */
export function EmptyState({
  icon,
  title,
  description,
  actions,
  card = false,
  className = "",
}: EmptyStateProps) {
  const containerClass = card ? "empty-card" : "empty-state";
  return (
    <div className={`${containerClass} ${className}`.trim()}>
      {icon}
      {title && <div className="empty-state-title">{title}</div>}
      {description && <div className="empty-state-desc">{description}</div>}
      {actions && (
        <div className={card ? "empty-state-actions" : "empty-state-action"}>
          {actions}
        </div>
      )}
    </div>
  );
}
