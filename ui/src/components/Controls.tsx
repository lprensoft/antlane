import type { ReactNode } from "react";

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
  icon: ReactNode;
  iconTone?: IconTone;
  title: ReactNode;
  description?: ReactNode;
  control?: ReactNode;
}

export function SettingRow({
  icon,
  iconTone = "neutral",
  title,
  description,
  control,
}: SettingRowProps) {
  return (
    <div className="setting-row">
      <div className={`row-icon tone-${iconTone}`}>{icon}</div>
      <div className="row-main">
        <div className="row-title">{title}</div>
        {description && <div className="row-desc">{description}</div>}
      </div>
      {control && <div className="row-control">{control}</div>}
    </div>
  );
}
