import { useEffect, useState, useSyncExternalStore } from "react";
import { api } from "./api";
import type { ResolvedTheme, ThemeMode } from "./types";

export const THEME_STORAGE_KEY = "antlane.theme_mode";

export function getStoredThemeMode(): ThemeMode {
  try {
    const raw =
      localStorage.getItem(THEME_STORAGE_KEY) ??
      localStorage.getItem("agentwall.theme_mode");
    if (raw === "light" || raw === "dark" || raw === "system") {
      return raw;
    }
  } catch {
    // ignore storage access issues
  }
  return "system";
}

export function getSystemTheme(): ResolvedTheme {
  if (typeof window !== "undefined" && window.matchMedia) {
    return window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }
  return "dark";
}

export function resolveTheme(mode: ThemeMode): ResolvedTheme {
  return mode === "system" ? getSystemTheme() : mode;
}

const resolvedThemeListeners = new Set<() => void>();
let currentResolvedTheme: ResolvedTheme = resolveTheme(getStoredThemeMode());

export function subscribeResolvedTheme(listener: () => void): () => void {
  resolvedThemeListeners.add(listener);
  return () => {
    resolvedThemeListeners.delete(listener);
  };
}

export function getResolvedThemeSnapshot(): ResolvedTheme {
  if (typeof document !== "undefined") {
    const attr = document.documentElement.dataset.theme;
    if (attr === "light" || attr === "dark") {
      return attr;
    }
  }
  return currentResolvedTheme;
}

export function applyResolvedTheme(theme: ResolvedTheme): void {
  if (typeof document !== "undefined") {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
  }
  currentResolvedTheme = theme;
  for (const listener of resolvedThemeListeners) {
    listener();
  }
}

export function useResolvedTheme(): ResolvedTheme {
  return useSyncExternalStore(
    subscribeResolvedTheme,
    getResolvedThemeSnapshot,
    () => currentResolvedTheme,
  );
}

export function useTheme() {
  const [themeMode, setThemeMode] = useState<ThemeMode>(getStoredThemeMode);
  const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(getSystemTheme);

  const resolvedTheme: ResolvedTheme =
    themeMode === "system" ? systemTheme : themeMode;

  useEffect(() => {
    let cancelled = false;
    api
      .isWindowMicaActive()
      .then((active) => {
        if (cancelled) return;
        if (active) {
          document.documentElement.dataset.mica = "on";
        } else {
          delete document.documentElement.dataset.mica;
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    applyResolvedTheme(resolvedTheme);
  }, [resolvedTheme]);

  useEffect(() => {
    let cancelled = false;
    try {
      localStorage.setItem(THEME_STORAGE_KEY, themeMode);
    } catch {
      // ignore storage access issues
    }
    api
      .setWindowTheme(themeMode)
      .then((actual) => {
        if (!cancelled && themeMode === "system" && (actual === "light" || actual === "dark")) {
          setSystemTheme(actual);
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [themeMode]);

  useEffect(() => {
    if (themeMode !== "system" || !window.matchMedia) return;
    const mql = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (ev: MediaQueryListEvent) => {
      setSystemTheme(ev.matches ? "dark" : "light");
      api.setWindowTheme("system").catch(() => {});
    };
    setSystemTheme(mql.matches ? "dark" : "light");
    mql.addEventListener("change", onChange);
    return () => mql.removeEventListener("change", onChange);
  }, [themeMode]);

  return {
    themeMode,
    resolvedTheme,
    setThemeMode,
  };
}
