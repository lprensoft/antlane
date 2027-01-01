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
import { CheckIcon, ChevronDownIcon, SearchIcon, UacShieldIcon, XIcon } from "./Icons";
import {
  filterSelectOptions,
  resolveHighlightedValue,
  shouldIgnoreImeKeyEvent,
} from "../ruleFormHelpers";

export {
  filterSelectOptions,
  resolveHighlightedValue,
  shouldIgnoreImeKeyEvent,
};

interface ToggleSwitchProps {
  id?: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  uacLocked?: boolean;
  onUacElevate?: () => void;
  ariaLabel: string;
  title?: string;
  size?: "default" | "sm";
}

export function ToggleSwitch({
  id,
  checked,
  onChange,
  disabled,
  uacLocked = false,
  onUacElevate,
  ariaLabel,
  title,
  size = "default",
}: ToggleSwitchProps) {
  const uacInteractive = Boolean(uacLocked && !disabled);
  const btn = (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      title={title}
      disabled={disabled}
      data-uac-locked={uacInteractive ? "true" : undefined}
      className={`switch ${size === "sm" ? "is-sm" : ""} ${checked ? "is-on" : ""}${
        uacInteractive ? " is-uac-locked" : ""
      }`}
      onClick={
        uacInteractive
          ? (e) => {
              e.stopPropagation();
              onUacElevate?.();
            }
          : () => onChange(!checked)
      }
    >
      <span className="switch-thumb" />
    </button>
  );

  if (!uacInteractive) return btn;

  return (
    <span className="uac-control-wrap is-uac-locked">
      <span
        className="uac-control-badge"
        aria-hidden="true"
        title={title}
        onClick={(e) => {
          e.stopPropagation();
          onUacElevate?.();
        }}
      >
        <UacShieldIcon width={13} height={13} />
      </span>
      {btn}
    </span>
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
  uacLocked?: boolean;
  onUacElevate?: () => void;
  ariaLabel?: string;
  title?: string;
  className?: string;
  size?: "default" | "sm";
  fullWidth?: boolean;
  placeholder?: string;
  searchable?: boolean;
  searchPlaceholder?: string;
  emptySearchText?: string;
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
  uacLocked = false,
  onUacElevate,
  ariaLabel,
  title,
  className = "",
  size = "default",
  fullWidth = false,
  placeholder = "",
  searchable = false,
  searchPlaceholder = "",
  emptySearchText = "",
}: CustomSelectProps<T>) {
  const uacInteractive = Boolean(uacLocked && !disabled);
  const [open, setOpen] = useState(false);
  const [highlightedValue, setHighlightedValue] = useState<T | null>(null);
  const [geometry, setGeometry] = useState<MenuGeometry | null>(null);
  const [searchQuery, setSearchQuery] = useState("");

  const triggerRef = useRef<HTMLButtonElement | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const searchQueryRef = useRef("");
  searchQueryRef.current = searchQuery;
  const prevOpenRef = useRef(false);
  const isComposingRef = useRef(false);

  const selectedIdx = useMemo(
    () => options.findIndex((opt) => opt.value === value),
    [options, value],
  );
  const selectedOption = selectedIdx >= 0 ? options[selectedIdx] : undefined;

  const filteredOptions = useMemo(
    () => (searchable ? filterSelectOptions(options, searchQuery) : options),
    [searchable, options, searchQuery],
  );

  const effectiveHighlightedValue = useMemo(
    () =>
      open
        ? resolveHighlightedValue(filteredOptions, highlightedValue, value, false)
        : null,
    [open, filteredOptions, highlightedValue, value],
  );

  const highlightedIdx = useMemo(
    () =>
      effectiveHighlightedValue !== null
        ? filteredOptions.findIndex(
            (o) => o.value === effectiveHighlightedValue && !o.disabled,
          )
        : -1,
    [filteredOptions, effectiveHighlightedValue],
  );

  const updateGeometry = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const viewportW = window.innerWidth;
    const viewportH = window.innerHeight;
    const gap = 6;
    const maxAllowed = searchable ? 320 : 260;
    const searchBarHeight = searchable ? 44 : 0;

    const spaceBelow = Math.max(0, viewportH - rect.bottom - gap - 8);
    const spaceAbove = Math.max(0, rect.top - gap - 8);
    const estimatedHeight = Math.min(
      maxAllowed,
      Math.max(48 + searchBarHeight, options.length * 34 + 16 + searchBarHeight),
    );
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
        maxHeight: Math.min(maxAllowed, Math.max(searchable ? 160 : 120, spaceBelow)),
      });
    }
  }, [options.length, searchable]);

  useLayoutEffect(() => {
    if (!open) return;
    updateGeometry();
  }, [open, updateGeometry]);

  useEffect(() => {
    const wasOpen = prevOpenRef.current;
    prevOpenRef.current = open;
    if (!open) {
      setGeometry(null);
      setSearchQuery("");
      setHighlightedValue(null);
      isComposingRef.current = false;
      return;
    }
    if (!wasOpen) {
      isComposingRef.current = false;
      setHighlightedValue(
        resolveHighlightedValue(filteredOptions, null, value, true),
      );
    }
    if (!searchable) return;
    const rafId = requestAnimationFrame(() => {
      searchInputRef.current?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(rafId);
    // Only initialize highlight & focus when `open` transitions.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, searchable]);

  useEffect(() => {
    if (!open) return;
    if (effectiveHighlightedValue !== highlightedValue) {
      setHighlightedValue(effectiveHighlightedValue);
    }
  }, [open, effectiveHighlightedValue, highlightedValue]);

  const menuReady = open && geometry !== null;

  useEffect(() => {
    if (!menuReady || highlightedIdx < 0) return;
    const menuEl = menuRef.current;
    if (!menuEl) return;
    const targetEl = menuEl.querySelector<HTMLElement>(
      `[data-cselect-idx="${highlightedIdx}"]`,
    );
    targetEl?.scrollIntoView({ block: "nearest" });
  }, [menuReady, highlightedIdx]);

  useEffect(() => {
    if ((disabled || uacInteractive) && open) {
      setOpen(false);
    }
  }, [disabled, uacInteractive, open]);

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
      if (shouldIgnoreImeKeyEvent(e, isComposingRef.current)) {
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        if (searchable && searchQueryRef.current.length > 0) {
          setSearchQuery("");
          setHighlightedValue(null);
          searchInputRef.current?.focus({ preventScroll: true });
          return;
        }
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
  }, [open, searchable]);

  const moveHighlight = (delta: number) => {
    if (filteredOptions.length === 0) return;
    let next = highlightedIdx;
    for (let step = 0; step < filteredOptions.length; step += 1) {
      next = (next + delta + filteredOptions.length) % filteredOptions.length;
      if (!filteredOptions[next].disabled) {
        setHighlightedValue(filteredOptions[next].value);
        return;
      }
    }
  };

  const commitIndex = (idx: number) => {
    const opt = filteredOptions[idx];
    if (!opt || opt.disabled) return;
    setOpen(false);
    if (opt.value !== value) {
      onChange(opt.value);
    }
    triggerRef.current?.focus();
  };

  const handleSearchKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (shouldIgnoreImeKeyEvent(e.nativeEvent, isComposingRef.current)) {
      return;
    }
    if (e.key === "ArrowDown") {
      e.preventDefault();
      moveHighlight(1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      moveHighlight(-1);
    } else if (e.key === "Enter") {
      e.preventDefault();
      if (highlightedIdx >= 0 && highlightedIdx < filteredOptions.length) {
        commitIndex(highlightedIdx);
      }
    }
  };

  const handleTriggerKeyDown = (e: KeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;
    if (uacInteractive) {
      if (
        e.key === "ArrowDown" ||
        e.key === "ArrowUp" ||
        e.key === "Enter" ||
        e.key === " "
      ) {
        e.preventDefault();
        onUacElevate?.();
      }
      return;
    }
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
      } else if (highlightedIdx >= 0 && highlightedIdx < filteredOptions.length) {
        commitIndex(highlightedIdx);
      } else {
        setOpen(false);
      }
    }
  };

  const renderOptionNodes = (list: SelectOption<T>[]) =>
    list.map((opt, idx) => {
      const prevGroup = idx > 0 ? list[idx - 1].group : undefined;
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
            data-cselect-idx={idx}
            aria-selected={isSelected}
            disabled={opt.disabled}
            className={`cselect-option ${isSelected ? "is-selected" : ""} ${
              isHighlighted ? "is-highlighted" : ""
            }`}
            onMouseEnter={() => {
              if (!opt.disabled) {
                setHighlightedValue(opt.value);
              }
            }}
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
    });

  const triggerClasses = [
    "cselect-trigger",
    size === "sm" ? "is-sm" : "",
    fullWidth ? "is-full" : "",
    open ? "is-open" : "",
    uacInteractive ? "is-uac-locked" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  const triggerBtn = (
    <button
      ref={triggerRef}
      type="button"
      role="combobox"
      aria-haspopup="listbox"
      aria-expanded={uacInteractive ? false : open}
      aria-label={ariaLabel}
      title={title}
      disabled={disabled}
      data-uac-locked={uacInteractive ? "true" : undefined}
      className={triggerClasses}
      onClick={() => {
        if (disabled) return;
        if (uacInteractive) {
          onUacElevate?.();
          return;
        }
        setOpen((prev) => !prev);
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
  );

  return (
    <>
      {uacInteractive ? (
        <span
          className={`uac-control-wrap is-uac-locked${fullWidth ? " is-full" : ""}`}
        >
          <span
            className="uac-control-badge"
            aria-hidden="true"
            title={title}
            onClick={(e) => {
              e.stopPropagation();
              onUacElevate?.();
            }}
          >
            <UacShieldIcon width={13} height={13} />
          </span>
          {triggerBtn}
        </span>
      ) : (
        triggerBtn
      )}

      {open &&
        geometry &&
        createPortal(
          searchable ? (
            <div
              ref={menuRef}
              className="cselect-menu is-searchable"
              style={{
                top: geometry.top,
                bottom: geometry.bottom,
                left: geometry.left,
                minWidth: geometry.minWidth,
                maxWidth: geometry.maxWidth,
                maxHeight: geometry.maxHeight,
              }}
            >
              <div className="cselect-search-wrap">
                <span className="cselect-search-icon">
                  <SearchIcon width={13} height={13} />
                </span>
                <input
                  ref={searchInputRef}
                  type="text"
                  className="cselect-search-input"
                  value={searchQuery}
                  onCompositionStart={() => {
                    isComposingRef.current = true;
                  }}
                  onCompositionEnd={() => {
                    isComposingRef.current = false;
                  }}
                  onChange={(e) => {
                    setSearchQuery(e.target.value);
                    setHighlightedValue(null);
                  }}
                  onKeyDown={handleSearchKeyDown}
                  placeholder={searchPlaceholder}
                  aria-label={searchPlaceholder || ariaLabel}
                />
                {searchQuery.length > 0 && (
                  <button
                    type="button"
                    className="cselect-search-clear"
                    tabIndex={-1}
                    aria-label="Clear search"
                    onClick={() => {
                      setSearchQuery("");
                      setHighlightedValue(null);
                      searchInputRef.current?.focus({ preventScroll: true });
                    }}
                  >
                    <XIcon width={12} height={12} />
                  </button>
                )}
              </div>
              <div
                role="listbox"
                aria-label={ariaLabel}
                className="cselect-options-list"
              >
                {filteredOptions.length === 0 ? (
                  <div className="cselect-empty">
                    {emptySearchText || "No matches"}
                  </div>
                ) : (
                  renderOptionNodes(filteredOptions)
                )}
              </div>
            </div>
          ) : (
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
              {renderOptionNodes(options)}
            </div>
          ),
          document.body,
        )}
    </>
  );
}
