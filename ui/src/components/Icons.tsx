import type { CSSProperties, HTMLAttributes } from "react";
import { UI_ICON_GLYPHS, type UiIconName } from "./iconGlyphs";

export type IconProps = Omit<HTMLAttributes<HTMLSpanElement>, "children"> & {
  width?: number | string;
  height?: number | string;
};

export type BoldableIconProps = IconProps & {
  bold?: boolean;
};

interface IconBaseProps extends IconProps {
  name: UiIconName;
}

function IconBase({
  name,
  width,
  height,
  className,
  style,
  ...rest
}: IconBaseProps) {
  const rawSize = width ?? height;
  const mergedStyle: CSSProperties | undefined =
    rawSize !== undefined
      ? {
          ...style,
          fontSize: typeof rawSize === "number" ? `${rawSize}px` : rawSize,
        }
      : style;
  const classes = className ? `ui-icon ${className}` : "ui-icon";

  return (
    <span
      className={classes}
      style={mergedStyle}
      aria-hidden="true"
      data-icon={name}
      data-glyph={UI_ICON_GLYPHS[name]}
      {...rest}
    />
  );
}

export function ShieldIcon(props: IconProps) {
  return <IconBase name="shield" {...props} />;
}

export function RulesIcon(props: IconProps) {
  return <IconBase name="rules" {...props} />;
}

export function ServerIcon(props: IconProps) {
  return <IconBase name="server" {...props} />;
}

export function ActivityIcon(props: IconProps) {
  return <IconBase name="activity" {...props} />;
}

export function SettingsIcon(props: IconProps) {
  return <IconBase name="settings" {...props} />;
}

export function SunIcon(props: IconProps) {
  return <IconBase name="sun" {...props} />;
}

export function MoonIcon(props: IconProps) {
  return <IconBase name="moon" {...props} />;
}

export function MonitorIcon(props: IconProps) {
  return <IconBase name="monitor" {...props} />;
}

export function PlusIcon(props: IconProps) {
  return <IconBase name="plus" {...props} />;
}

export function EditIcon(props: IconProps) {
  return <IconBase name="edit" {...props} />;
}

export function TrashIcon(props: IconProps) {
  return <IconBase name="trash" {...props} />;
}

export function LockIcon(props: IconProps) {
  return <IconBase name="lock" {...props} />;
}

export function UnlockIcon(props: IconProps) {
  return <IconBase name="unlock" {...props} />;
}

export function FolderIcon(props: IconProps) {
  return <IconBase name="folder" {...props} />;
}

export function FileIcon(props: IconProps) {
  return <IconBase name="file" {...props} />;
}

export function SearchIcon(props: IconProps) {
  return <IconBase name="search" {...props} />;
}

export function PowerIcon(props: IconProps) {
  return <IconBase name="power" {...props} />;
}

export function AlertIcon(props: IconProps) {
  return <IconBase name="alert" {...props} />;
}

export function CheckCircleIcon(props: IconProps) {
  return <IconBase name="check-circle" {...props} />;
}

export function CpuIcon(props: IconProps) {
  return <IconBase name="cpu" {...props} />;
}

export function RefreshIcon(props: IconProps) {
  return <IconBase name="refresh" {...props} />;
}

export function ChevronDownIcon(props: IconProps) {
  return <IconBase name="chevron-down" {...props} />;
}

export function GlobeIcon(props: IconProps) {
  return <IconBase name="globe" {...props} />;
}

export function DownloadIcon(props: IconProps) {
  return <IconBase name="download" {...props} />;
}

export function UploadIcon(props: IconProps) {
  return <IconBase name="upload" {...props} />;
}

export function InfoIcon(props: IconProps) {
  return <IconBase name="info" {...props} />;
}

export function DashboardIcon(props: IconProps) {
  return <IconBase name="dashboard" {...props} />;
}

export function LayersIcon(props: IconProps) {
  return <IconBase name="layers" {...props} />;
}

export function ZapIcon(props: IconProps) {
  return <IconBase name="zap" {...props} />;
}

export function LinkIcon(props: IconProps) {
  return <IconBase name="link" {...props} />;
}

export function ClockIcon(props: IconProps) {
  return <IconBase name="clock" {...props} />;
}

export function ExternalLinkIcon(props: IconProps) {
  return <IconBase name="external-link" {...props} />;
}

export function PlayIcon(props: IconProps) {
  return <IconBase name="play" {...props} />;
}

export function StopIcon(props: IconProps) {
  return <IconBase name="stop" {...props} />;
}

export function CheckIcon({ bold, ...props }: BoldableIconProps) {
  return <IconBase name={bold ? "check-bold" : "check"} {...props} />;
}

export function XIcon({ bold, ...props }: BoldableIconProps) {
  return <IconBase name={bold ? "x-bold" : "x"} {...props} />;
}

export function AlertCircleIcon(props: IconProps) {
  return <IconBase name="alert-circle" {...props} />;
}

export function TerminalIcon(props: IconProps) {
  return <IconBase name="terminal" {...props} />;
}

export function CopyIcon(props: IconProps) {
  return <IconBase name="copy" {...props} />;
}

export function RouteIcon(props: IconProps) {
  return <IconBase name="route" {...props} />;
}

export function ArrowUpIcon(props: IconProps) {
  return <IconBase name="arrow-up" {...props} />;
}

export function ArrowDownIcon(props: IconProps) {
  return <IconBase name="arrow-down" {...props} />;
}

export function ArrowLeftRightIcon(props: IconProps) {
  return <IconBase name="arrow-left-right" {...props} />;
}

export function HelpCircleIcon(props: IconProps) {
  return <IconBase name="help-circle" {...props} />;
}

export function BarChartIcon(props: IconProps) {
  return <IconBase name="bar-chart" {...props} />;
}

export function ChevronRightIcon(props: IconProps) {
  return <IconBase name="chevron-right" {...props} />;
}

export function EyeIcon(props: IconProps) {
  return <IconBase name="eye" {...props} />;
}

export function EyeOffIcon(props: IconProps) {
  return <IconBase name="eye-off" {...props} />;
}

export function ChevronsDownUpIcon(props: IconProps) {
  return <IconBase name="chevrons-down-up" {...props} />;
}

export function ChevronsUpDownIcon(props: IconProps) {
  return <IconBase name="chevrons-up-down" {...props} />;
}

export function WifiIcon(props: IconProps) {
  return <IconBase name="wifi" {...props} />;
}

export function SlidersIcon(props: IconProps) {
  return <IconBase name="sliders" {...props} />;
}

/** Monochrome diagonal 4-quadrant UAC shield icon indicating Administrator elevation. */
export function UacShieldIcon({
  width = 13,
  height,
  className = "",
  ...rest
}: IconProps) {
  const classes = ["uac-shield-icon", className].filter(Boolean).join(" ");
  return (
    <IconBase
      name="uac-shield"
      width={width ?? height}
      className={classes}
      {...rest}
    />
  );
}

/** Fluent-style panel icon for collapsing/expanding the left sidebar. */
export function PanelLeftIcon({ width = 15, height, ...rest }: IconProps) {
  return <IconBase name="panel-left" width={width ?? height} {...rest} />;
}

/** Icon representing horizontal workspace content width bounds. */
export function ContentWidthIcon(props: IconProps) {
  return <IconBase name="content-width" {...props} />;
}

/** Palette icon representing theme style selection. */
export function PaletteIcon(props: IconProps) {
  return <IconBase name="palette" {...props} />;
}

/** Monochrome Antlane brand mark for the dashboard Live Lanes hub. */
export function AntlaneMarkIcon(props: IconProps) {
  return <IconBase name="antlane-mark" {...props} />;
}

/** Window minimize control glyph matching the custom TitleBar. */
export function ChromeMinimizeIcon(props: IconProps) {
  return <IconBase name="chrome-minimize" {...props} />;
}

/** Window maximize control glyph matching the custom TitleBar. */
export function ChromeMaximizeIcon(props: IconProps) {
  return <IconBase name="chrome-maximize" {...props} />;
}

/** Window restore control glyph matching the custom TitleBar. */
export function ChromeRestoreIcon(props: IconProps) {
  return <IconBase name="chrome-restore" {...props} />;
}

/** Window close control glyph matching the custom TitleBar. */
export function ChromeCloseIcon(props: IconProps) {
  return <IconBase name="chrome-close" {...props} />;
}
