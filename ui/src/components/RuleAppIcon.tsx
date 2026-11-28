import { useEffect, useState } from "react";
import { api } from "../api";
import type { MatchMode } from "../types";
import type { IconTone } from "./Controls";
import { CpuIcon, RulesIcon } from "./Icons";

interface IconCacheEntry {
  url: string | null;
  expiresAt: number | null;
}

const MAX_CACHE_ENTRIES = 256;
const NEGATIVE_CACHE_TTL_MS = 60_000;

const iconCache = new Map<string, IconCacheEntry>();
const inflightRequests = new Map<string, Promise<string | null>>();

function getCacheKey(pattern: string): string {
  return pattern.trim().replace(/\//g, "\\").toLowerCase();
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
  iconCache.set(key, {
    url,
    expiresAt: url === null ? Date.now() + NEGATIVE_CACHE_TTL_MS : null,
  });
}

function loadExeIcon(pattern: string): Promise<string | null> {
  const key = getCacheKey(pattern);
  const cached = getFreshCachedIcon(key);
  if (cached.hit) {
    return Promise.resolve(cached.url);
  }
  const existing = inflightRequests.get(key);
  if (existing) {
    return existing;
  }
  const req = api
    .getExeIcon(pattern)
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

interface RuleAppIconProps {
  matchMode: MatchMode;
  pattern: string;
  iconTone: IconTone;
}

function useExeIcon(exePath: string | null | undefined, enabled: boolean) {
  const trimmed = exePath?.trim() ?? "";
  const isExeTarget = enabled && trimmed.toLowerCase().endsWith(".exe");
  const cacheKey = isExeTarget ? getCacheKey(trimmed) : "";

  const [iconUrl, setIconUrl] = useState<string | null>(() => {
    if (!isExeTarget) return null;
    const cached = getFreshCachedIcon(cacheKey);
    return cached.hit ? cached.url : null;
  });
  const [imgError, setImgError] = useState(false);

  useEffect(() => {
    setImgError(false);
    if (!isExeTarget) {
      setIconUrl(null);
      return;
    }
    const cached = getFreshCachedIcon(cacheKey);
    if (cached.hit) {
      setIconUrl(cached.url);
      return;
    }
    let active = true;
    setIconUrl(null);
    loadExeIcon(trimmed).then((url) => {
      if (active) {
        setIconUrl(url);
      }
    });
    return () => {
      active = false;
    };
  }, [isExeTarget, cacheKey, trimmed]);

  return {
    iconUrl: iconUrl && !imgError ? iconUrl : null,
    onError: () => setImgError(true),
  };
}

export function RuleAppIcon({ matchMode, pattern, iconTone }: RuleAppIconProps) {
  const { iconUrl, onError } = useExeIcon(pattern, matchMode === "executable_path");

  if (iconUrl) {
    return (
      <div className="rule-app-icon has-image">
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
    <div className={`row-icon tone-${iconTone}`}>
      <RulesIcon />
    </div>
  );
}

export function CompactProcessIcon({ exePath }: { exePath?: string | null }) {
  const { iconUrl, onError } = useExeIcon(exePath, true);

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
