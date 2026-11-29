import { SearchIcon } from "../Icons";

export interface SearchInputProps {
  value: string;
  onChange: (next: string) => void;
  placeholder?: string;
  autoFocus?: boolean;
  ariaLabel?: string;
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
  className = "",
  inputClassName = "",
}: SearchInputProps) {
  return (
    <div className={`search-box ${className}`.trim()}>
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
