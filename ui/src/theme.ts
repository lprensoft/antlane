import { useEffect, useState } from "react";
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
    document.documentElement.dataset.theme = resolvedTheme;
    document.documentElement.style.colorScheme = resolvedTheme;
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
