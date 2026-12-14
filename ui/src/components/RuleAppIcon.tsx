import { useEffect, useRef, useState } from "react";
import { api } from "../api";
import type { MatchMode } from "../types";
import type { IconTone } from "./Controls";
import { CpuIcon, RulesIcon } from "./Icons";

interface IconCacheEntry {
  url: string | null;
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
const inflightRequests = new Map<string, Promise<string | null>>();

function getCacheKey(kind: AppIconKind, value: string): string {
  const trimmed = value.trim();
  if (kind === "package") {
    return `pfn:${trimmed.toLowerCase()}`;
  }
  return `exe:${trimmed.replace(/\//g, "\\").toLowerCase()}`;
}

function targetCacheKey(target: AppIconTarget | null | undefined): string {
  return target ? getCacheKey(target.kind, target.value) : "";
}

function getFreshCachedIcon(key: string): { hit: boolean; url: string | null } {
  const entry = iconCache.get(key);
  if (!entry) {
    return { hit: false, url: null };
  }
  if (entry.expiresAt !== null && Date.now() >= entry.expiresAt) {
    iconCache.delete(key);
    return { hit: false, url: null };
  }
  return { hit: true, url: entry.url };
}

function setCachedIcon(key: string, url: string | null) {
  if (iconCache.size >= MAX_CACHE_ENTRIES && !iconCache.has(key)) {
    const oldestKey = iconCache.keys().next().value;
    if (oldestKey !== undefined) {
      iconCache.delete(oldestKey);
    }
  }
  const expiresAt =
    url === null
      ? Date.now() + NEGATIVE_CACHE_TTL_MS
      : Date.now() + POSITIVE_CACHE_TTL_MS;
  iconCache.set(key, { url, expiresAt });
}

function loadAppIcon(kind: AppIconKind, value: string): Promise<string | null> {
  const key = getCacheKey(kind, value);
  const cached = getFreshCachedIcon(key);
  if (cached.hit) {
    return Promise.resolve(cached.url);
  }
  const existing = inflightRequests.get(key);
  if (existing) {
    return existing;
  }
  const promise =
    kind === "package" ? api.getPackageIcon(value) : api.getExeIcon(value);
  const req = promise
    .then((res) => {
      const val = res || null;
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

function resolveSyncCachedUrl(
  primary: AppIconTarget | null,
  fallback: AppIconTarget | null,
): { resolved: boolean; url: string | null } {
  if (!primary) {
    return { resolved: true, url: null };
  }
  const primaryKey = targetCacheKey(primary);
  const cached = getFreshCachedIcon(primaryKey);
  if (cached.hit) {
    if (cached.url !== null) {
      return { resolved: true, url: cached.url };
    }
    const fallbackKey = targetCacheKey(fallback);
    if (!fallback || fallbackKey === primaryKey) {
      return { resolved: true, url: null };
    }
    const fbCached = getFreshCachedIcon(fallbackKey);
    if (fbCached.hit) {
      return { resolved: true, url: fbCached.url };
    }
  }
  return { resolved: false, url: null };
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
  const primaryKey = targetCacheKey(primary);
  const fallbackKey = targetCacheKey(fallback);
  const requestKey = primary ? `${primaryKey}|${fallbackKey}` : "";

  const [iconState, setIconState] = useState<{
    requestKey: string;
    url: string | null;
  }>(() => ({
    requestKey,
    url: resolveSyncCachedUrl(primary, fallback).url,
  }));
  const [failedKey, setFailedKey] = useState("");

  const primaryKind = primary?.kind ?? null;
  const primaryValue = primary?.value ?? "";
  const fallbackKind = fallback?.kind ?? null;
  const fallbackValue = fallback?.value ?? "";

  useEffect(() => {
    if (!primaryKind) {
      setIconState({ requestKey: "", url: null });
      return;
    }
    const pTarget: AppIconTarget = { kind: primaryKind, value: primaryValue };
    const fbTarget: AppIconTarget | null = fallbackKind
      ? { kind: fallbackKind, value: fallbackValue }
      : null;
    const sync = resolveSyncCachedUrl(pTarget, fbTarget);
    if (sync.resolved) {
      setIconState({ requestKey, url: sync.url });
      return;
    }
    if (!enabled) {
      setIconState({ requestKey, url: null });
      return;
    }

    let active = true;
    setIconState({ requestKey, url: null });
    (async () => {
      let url = await loadAppIcon(pTarget.kind, pTarget.value);
      if (!url && fbTarget && fallbackKey !== primaryKey) {
        url = await loadAppIcon(fbTarget.kind, fbTarget.value);
      }
      if (active) {
        setIconState({ requestKey, url });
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
    enabled,
  ]);

  const currentUrl =
    iconState.requestKey === requestKey
      ? iconState.url
      : resolveSyncCachedUrl(primary, fallback).url;
  const hasError = failedKey === requestKey;

  return {
    iconUrl: currentUrl && !hasError ? currentUrl : null,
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

  const { iconUrl, onError } = useAppIcon(primary, fallback, !lazy || inViewport);

  if (iconUrl) {
    return (
      <div ref={wrapperRef} className="rule-app-icon has-image">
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

  const { iconUrl, onError } = useAppIcon(primary, fallback);

  if (iconUrl) {
    return (
      <span className="conn-app-icon has-image">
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
