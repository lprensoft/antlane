import { useEffect, useRef, type ReactNode } from "react";

export interface SubTabOption<T extends string = string> {
  value: T;
  label: ReactNode;
  count?: number;
  disabled?: boolean;
}

export interface SubTabBarProps<T extends string = string> {
  value: T;
  tabs: SubTabOption<T>[];
  onChange: (next: T) => void;
  extra?: ReactNode;
  ariaLabel?: string;
  compact?: boolean;
  className?: string;
}

/** Keep the active sub-tab fully visible when the tablist scrolls horizontally. */
export function scrollActiveSubTabIntoView(tablist: HTMLElement | null): void {
  const activeTab = tablist?.querySelector?.<HTMLElement>(
    '[role="tab"][aria-selected="true"]',
  );
  if (typeof activeTab?.scrollIntoView === "function") {
    activeTab.scrollIntoView({ block: "nearest", inline: "nearest" });
  }
}

/** Shared page sub-tab switcher with optional right-aligned extra slot. */
export function SubTabBar<T extends string = string>({
  value,
  tabs,
  onChange,
  extra,
  ariaLabel,
  compact = false,
  className = "",
}: SubTabBarProps<T>) {
  const tablistRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    scrollActiveSubTabIntoView(tablistRef.current);
  }, [value]);

  return (
    <div className={`subtab-row ${compact ? "is-compact" : ""} ${className}`.trim()}>
      <div
        ref={tablistRef}
        className="subtab-bar"
        role="tablist"
        aria-label={ariaLabel}
      >
        {tabs.map((tab) => {
          const selected = tab.value === value;
          return (
            <button
              key={tab.value}
              type="button"
              role="tab"
              aria-selected={selected}
              disabled={tab.disabled}
              className={`subtab-btn ${selected ? "active" : ""}`}
              onClick={() => onChange(tab.value)}
            >
              <span className="subtab-label">{tab.label}</span>
              {tab.count !== undefined && (
                <span className="subtab-count">{tab.count}</span>
              )}
            </button>
          );
        })}
      </div>
      {extra && <div className="subtab-row-extra">{extra}</div>}
    </div>
  );
}
