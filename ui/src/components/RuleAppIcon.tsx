import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import { useResolvedTheme } from "../theme";
import type { IconBackplate, MatchMode, ResolvedAppIcon, ResolvedTheme } from "../types";
import type { IconTone } from "./Controls";
import { CpuIcon, RulesIcon } from "./Icons";

interface IconCacheEntry {
  icon: ResolvedAppIcon | null;
  expiresAt: number | null;
}

type AppIconKind = "exe" | "package";

interface AppIconTarget {
  kind: AppIconKind;
  value: string;
}

const MAX_CACHE_ENTRIES = 512;
const NEGATIVE_CACHE_TTL_MS = 60_000;
const POSITIVE_CACHE_TTL_MS = 5 * 60_000;

const iconCache = new Map<string, IconCacheEntry>();
const inflightRequests = new Map<string, Promise<ResolvedAppIcon | null>>();

function getCacheKey(kind: AppIconKind, value: string, theme: ResolvedTheme): string {
  const trimmed = value.trim();
  if (kind === "package") {
    return `pfn:${theme}:${trimmed.toLowerCase()}`;
  }
  return `exe:${theme}:${trimmed.replace(/\//g, "\\").toLowerCase()}`;
}

export { getCacheKey as getAppIconCacheKey };

function targetCacheKey(
  target: AppIconTarget | null | undefined,
  theme: ResolvedTheme,
): string {
  return target ? getCacheKey(target.kind, target.value, theme) : "";
}

function getFreshCachedIcon(key: string): { hit: boolean; icon: ResolvedAppIcon | null } {
  const entry = iconCache.get(key);
  if (!entry) {
    return { hit: false, icon: null };
  }
  if (entry.expiresAt !== null && Date.now() >= entry.expiresAt) {
    iconCache.delete(key);
    return { hit: false, icon: null };
  }
  return { hit: true, icon: entry.icon };
}

function setCachedIcon(key: string, icon: ResolvedAppIcon | null) {
  if (iconCache.size >= MAX_CACHE_ENTRIES && !iconCache.has(key)) {
    const oldestKey = iconCache.keys().next().value;
    if (oldestKey !== undefined) {
      iconCache.delete(oldestKey);
    }
  }
  const expiresAt =
    icon === null
      ? Date.now() + NEGATIVE_CACHE_TTL_MS
      : Date.now() + POSITIVE_CACHE_TTL_MS;
  iconCache.set(key, { icon, expiresAt });
}

export function clearAppIconCache() {
  iconCache.clear();
  inflightRequests.clear();
}

export function loadAppIcon(
  kind: AppIconKind,
  value: string,
  theme: ResolvedTheme,
): Promise<ResolvedAppIcon | null> {
  const key = getCacheKey(kind, value, theme);
  const cached = getFreshCachedIcon(key);
  if (cached.hit) {
    return Promise.resolve(cached.icon);
  }
  const existing = inflightRequests.get(key);
  if (existing) {
    return existing;
  }
  const promise =
    kind === "package"
      ? api.getPackageIcon(value, theme)
      : api.getExeIcon(value, theme);
  const req = promise
    .then((res) => {
      const val = res && res.dataUrl ? res : null;
      setCachedIcon(key, val);
      inflightRequests.delete(key);
      return val;
    })
    .catch(() => {
      setCachedIcon(key, null);
      inflightRequests.delete(key);
      return null;
    });
  inflightRequests.set(key, req);
  return req;
}

export function resolveSyncCachedIcon(
  primary: AppIconTarget | null,
  fallback: AppIconTarget | null,
  theme: ResolvedTheme,
): { resolved: boolean; icon: ResolvedAppIcon | null } {
  if (!primary) {
    return { resolved: true, icon: null };
  }
  const primaryKey = targetCacheKey(primary, theme);
  const cached = getFreshCachedIcon(primaryKey);
  if (cached.hit) {
    if (cached.icon !== null) {
      return { resolved: true, icon: cached.icon };
    }
    const fallbackKey = targetCacheKey(fallback, theme);
    if (!fallback || fallbackKey === primaryKey) {
      return { resolved: true, icon: null };
    }
    const fbCached = getFreshCachedIcon(fallbackKey);
    if (fbCached.hit) {
      return { resolved: true, icon: fbCached.icon };
    }
  }
  return { resolved: false, icon: null };
}

interface RuleAppIconProps {
  matchMode: MatchMode;
  pattern: string;
  iconTone: IconTone;
  fallbackPackageFamily?: string | null;
  lazy?: boolean;
}

function useAppIcon(
  primary: AppIconTarget | null,
  fallback: AppIconTarget | null = null,
  enabled = true,
) {
  const theme = useResolvedTheme();
  const primaryKey = targetCacheKey(primary, theme);
  const fallbackKey = targetCacheKey(fallback, theme);
  const requestKey = primary ? `${primaryKey}|${fallbackKey}` : "";

  const [iconState, setIconState] = useState<{
    requestKey: string;
    icon: ResolvedAppIcon | null;
  }>(() => ({
    requestKey,
    icon: resolveSyncCachedIcon(primary, fallback, theme).icon,
  }));
  const [failedKey, setFailedKey] = useState("");

  const primaryKind = primary?.kind ?? null;
  const primaryValue = primary?.value ?? "";
  const fallbackKind = fallback?.kind ?? null;
  const fallbackValue = fallback?.value ?? "";

  useEffect(() => {
    if (!primaryKind) {
      setIconState({ requestKey: "", icon: null });
      return;
    }
    const pTarget: AppIconTarget = { kind: primaryKind, value: primaryValue };
    const fbTarget: AppIconTarget | null = fallbackKind
      ? { kind: fallbackKind, value: fallbackValue }
      : null;
    const sync = resolveSyncCachedIcon(pTarget, fbTarget, theme);
    if (sync.resolved) {
      setIconState({ requestKey, icon: sync.icon });
      return;
    }
    if (!enabled) {
      setIconState({ requestKey, icon: null });
      return;
    }

    let active = true;
    setIconState({ requestKey, icon: null });
    (async () => {
      let icon = await loadAppIcon(pTarget.kind, pTarget.value, theme);
      if (!icon && fbTarget && fallbackKey !== primaryKey) {
        icon = await loadAppIcon(fbTarget.kind, fbTarget.value, theme);
      }
      if (active) {
        setIconState({ requestKey, icon });
      }
    })();
    return () => {
      active = false;
    };
  }, [
    requestKey,
    primaryKey,
    fallbackKey,
    primaryKind,
    primaryValue,
    fallbackKind,
    fallbackValue,
    theme,
    enabled,
  ]);

  const currentIcon =
    iconState.requestKey === requestKey
      ? iconState.icon
      : resolveSyncCachedIcon(primary, fallback, theme).icon;
  const hasError = failedKey === requestKey;
  const validIcon = currentIcon && !hasError ? currentIcon : null;
  const backplate: IconBackplate = validIcon ? validIcon.backplate : "none";

  return {
    iconUrl: validIcon ? validIcon.dataUrl : null,
    backplate,
    onError: () => setFailedKey(requestKey),
  };
}

export function RuleAppIcon({
  matchMode,
  pattern,
  iconTone,
  fallbackPackageFamily,
  lazy = false,
}: RuleAppIconProps) {
  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const [inViewport, setInViewport] = useState(!lazy);

  useEffect(() => {
    if (!lazy) {
      setInViewport(true);
      return;
    }
    if (inViewport) {
      return;
    }
    if (typeof IntersectionObserver === "undefined") {
      setInViewport(true);
      return;
    }
    const el = wrapperRef.current;
    if (!el) {
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting || entry.intersectionRatio > 0)) {
          setInViewport(true);
          observer.disconnect();
        }
      },
      { rootMargin: "160px" },
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [lazy, inViewport]);

  const trimmed = pattern.trim();
  const trimmedFallbackPkg = fallbackPackageFamily?.trim() ?? "";

  const primary: AppIconTarget | null =
    matchMode === "executable_path" && trimmed.toLowerCase().endsWith(".exe")
      ? { kind: "exe", value: trimmed }
      : matchMode === "package_family" && trimmed.length > 0
        ? { kind: "package", value: trimmed }
        : null;
  const fallback: AppIconTarget | null =
    matchMode === "executable_path" && trimmedFallbackPkg.length > 0
      ? { kind: "package", value: trimmedFallbackPkg }
      : null;

  const { iconUrl, backplate, onError } = useAppIcon(primary, fallback, !lazy || inViewport);

  if (iconUrl) {
    const className =
      backplate !== "none"
        ? `rule-app-icon has-image icon-backplate-${backplate}`
        : "rule-app-icon has-image";
    return (
      <div ref={wrapperRef} className={className}>
        <img
          src={iconUrl}
          alt=""
          className="rule-app-icon-img"
          draggable={false}
          onError={onError}
        />
      </div>
    );
  }

  return (
    <div ref={wrapperRef} className={`row-icon tone-${iconTone}`}>
      <RulesIcon />
    </div>
  );
}

export function CompactProcessIcon({
  exePath,
  packageFamily,
}: {
  exePath?: string | null;
  packageFamily?: string | null;
}) {
  const trimmedPkg = packageFamily?.trim() ?? "";
  const trimmedExe = exePath?.trim() ?? "";
  const isValidExe = trimmedExe.toLowerCase().endsWith(".exe");

  const primary: AppIconTarget | null =
    trimmedPkg.length > 0
      ? { kind: "package", value: trimmedPkg }
      : isValidExe
        ? { kind: "exe", value: trimmedExe }
        : null;
  const fallback: AppIconTarget | null =
    trimmedPkg.length > 0 && isValidExe
      ? { kind: "exe", value: trimmedExe }
      : null;

  const { iconUrl, backplate, onError } = useAppIcon(primary, fallback);

  if (iconUrl) {
    const className =
      backplate !== "none"
        ? `conn-app-icon has-image icon-backplate-${backplate}`
        : "conn-app-icon has-image";
    return (
      <span className={className}>
        <img
          src={iconUrl}
          alt=""
          className="conn-app-icon-img"
          draggable={false}
          onError={onError}
        />
      </span>
    );
  }

  return (
    <span className="conn-app-icon is-fallback">
      <CpuIcon width={12} height={12} />
    </span>
  );
}
