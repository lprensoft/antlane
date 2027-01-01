import { useEffect, useRef, type ReactNode } from "react";

export interface ModalProps {
  open: boolean;
  onClose: () => void;
  title?: ReactNode;
  subtitle?: ReactNode;
  headerLead?: ReactNode;
  headerActions?: ReactNode;
  footer?: ReactNode;
  size?: "sm" | "md" | "lg";
  preventClose?: boolean;
  cardClassName?: string;
  bodyClassName?: string;
  ariaLabel?: string;
  children: ReactNode;
}

/** Shared modal dialog with Escape handling and backdrop dismissal guards. */
export function Modal({
  open,
  onClose,
  title,
  subtitle,
  headerLead,
  headerActions,
  footer,
  size = "md",
  preventClose = false,
  cardClassName = "",
  bodyClassName = "",
  ariaLabel,
  children,
}: ModalProps) {
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const mouseDownOnBackdropRef = useRef(false);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape" && !ev.defaultPrevented && !preventClose) {
        onCloseRef.current();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, preventClose]);

  if (!open) {
    return null;
  }

  const sizeClass = size === "sm" ? "is-sm" : size === "lg" ? "is-lg" : "";
  const showHeader = Boolean(title || subtitle || headerLead || headerActions);

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        mouseDownOnBackdropRef.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        if (
          !preventClose &&
          e.target === e.currentTarget &&
          mouseDownOnBackdropRef.current
        ) {
          onCloseRef.current();
        }
        mouseDownOnBackdropRef.current = false;
      }}
      role="dialog"
      aria-modal="true"
      aria-label={ariaLabel}
    >
      <div
        className={`modal-card ${sizeClass} ${cardClassName}`.trim()}
        onClick={(e) => e.stopPropagation()}
      >
        {showHeader && (
          <div className="modal-header">
            {headerLead ? (
              <div className="modal-header-lead">
                {headerLead}
                {(title || subtitle) && (
                  <div>
                    {title && <h2 className="modal-title">{title}</h2>}
                    {subtitle && <p className="modal-subtitle">{subtitle}</p>}
                  </div>
                )}
              </div>
            ) : (
              <div>
                {title && <h2 className="modal-title">{title}</h2>}
                {subtitle && <p className="modal-subtitle">{subtitle}</p>}
              </div>
            )}
            {headerActions && <div className="modal-header-actions">{headerActions}</div>}
          </div>
        )}

        {bodyClassName ? <div className={bodyClassName}>{children}</div> : children}

        {footer && <div className="modal-footer">{footer}</div>}
      </div>
    </div>
  );
}
