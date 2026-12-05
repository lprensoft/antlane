import { SearchIcon } from "../Icons";

export type SearchInputSize = "default" | "sm";

export interface SearchInputProps {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  autoFocus?: boolean;
  ariaLabel?: string;
  size?: SearchInputSize;
  className?: string;
  inputClassName?: string;
}

/** Search field with leading magnifying-glass icon matching toolbar styling. */
export function SearchInput({
  value,
  onChange,
  placeholder,
  autoFocus = false,
  ariaLabel,
  size = "default",
  className = "",
  inputClassName = "",
}: SearchInputProps) {
  const boxClasses = [
    "search-box",
    size === "sm" ? "is-sm" : "",
    className,
  ]
    .filter(Boolean)
    .join(" ");

  return (
    <div className={boxClasses}>
      <span className="search-box-icon">
        <SearchIcon />
      </span>
      <input
        className={`search-input ${inputClassName}`.trim()}
        type="text"
        autoFocus={autoFocus}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={ariaLabel}
      />
    </div>
  );
}
