import type { CSSProperties, HTMLAttributes } from "react";
import { SIDEBAR_ICON_GLYPHS, type SidebarIconName } from "./sidebarIconGlyphs";

export type { SidebarIconName };

export interface SidebarFontIconProps
  extends Omit<HTMLAttributes<HTMLSpanElement>, "children"> {
  name: SidebarIconName;
  size?: number;
}

export function SidebarFontIcon({
  name,
  size,
  className,
  style,
  ...rest
}: SidebarFontIconProps) {
  const classes = className ? `sidebar-font-icon ${className}` : "sidebar-font-icon";
  const mergedStyle: CSSProperties | undefined =
    size !== undefined ? { ...style, fontSize: `${size}px` } : style;

  return (
    <span
      className={classes}
      style={mergedStyle}
      aria-hidden="true"
      data-sidebar-icon={name}
      {...rest}
    >
      {SIDEBAR_ICON_GLYPHS[name]}
    </span>
  );
}
