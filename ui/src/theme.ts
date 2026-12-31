import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from "react";
import { api } from "./api";
import type {
  InstalledCustomTheme,
  ResolvedTheme,
  ThemeMode,
  ThemePalette,
} from "./types";

export const THEME_STORAGE_KEY = "antlane.theme_mode";
export const THEME_PALETTE_STORAGE_KEY = "antlane.theme_palette";
export const THEME_PALETTE_CSS_ID_STORAGE_KEY = "antlane.theme_palette_css_id";
export const THEME_PALETTE_CSS_STORAGE_KEY = "antlane.theme_palette_css";
export const THEME_PALETTE_TEXTURE_STORAGE_KEY = "antlane.theme_palette_texture";
export const CUSTOM_THEME_STYLE_ID = "antlane-custom-theme";
export const DEFAULT_THEME_PALETTE: ThemePalette = "default";

const CUSTOM_PALETTE_RE = /^custom:[a-z0-9][a-z0-9-]{0,39}$/;

export const BUILTIN_THEME_PALETTES = [
  { id: "default", labelKey: "theme.paletteDefault" },
  { id: "atelier", labelKey: "theme.paletteAtelier" },
  { id: "spring", labelKey: "theme.paletteSpring" },
  { id: "eve", labelKey: "theme.paletteEve" },
] as const;

export type BuiltinThemePalette = (typeof BUILTIN_THEME_PALETTES)[number]["id"];

const BUILTIN_PALETTE_IDS: ReadonlySet<string> = new Set(
  BUILTIN_THEME_PALETTES.map((palette) => palette.id),
);

export function isBuiltinThemePalette(value: unknown): value is BuiltinThemePalette {
  return typeof value === "string" && BUILTIN_PALETTE_IDS.has(value);
}

export function isCustomThemePalette(value: unknown): value is `custom:${string}` {
  return (
    typeof value === "string" &&
    CUSTOM_PALETTE_RE.test(value) &&
    value !== "custom:default" &&
    value !== "custom:atelier"
  );
}

export function isThemePalette(value: unknown): value is ThemePalette {
  return isBuiltinThemePalette(value) || isCustomThemePalette(value);
}

export function normalizeThemePalette(value: unknown): ThemePalette {
  return isThemePalette(value) ? value : DEFAULT_THEME_PALETTE;
}

export type CustomThemesLoadState = "loading" | "loaded" | "error";

function isNativePaletteFallback(): boolean {
  return (
    typeof window !== "undefined" &&
    (window as { __ANTLANE_PALETTE_FALLBACK__?: unknown })
      .__ANTLANE_PALETTE_FALLBACK__ === true
  );
}

export function readStoredThemePaletteOrNull(
  storage?: Pick<Storage, "getItem"> | null,
): ThemePalette | null {
  if (storage === undefined && isNativePaletteFallback()) {
    return DEFAULT_THEME_PALETTE;
  }
  try {
    const target =
      storage !== undefined
        ? storage
        : typeof window !== "undefined"
          ? window.localStorage
          : null;
    if (!target) return null;
    const raw = target.getItem(THEME_PALETTE_STORAGE_KEY);
    return isThemePalette(raw) ? raw : null;
  } catch {
    return null;
  }
}

export function getStoredThemePalette(
  storage?: Pick<Storage, "getItem"> | null,
): ThemePalette {
  if (storage === undefined && isNativePaletteFallback()) {
    return DEFAULT_THEME_PALETTE;
  }
  const stored = readStoredThemePaletteOrNull(storage);
  if (stored !== null) return stored;
  if (typeof window !== "undefined") {
    const injected = (window as { __ANTLANE_PALETTE__?: unknown })
      .__ANTLANE_PALETTE__;
    if (isThemePalette(injected)) {
      return injected;
    }
  }
  return DEFAULT_THEME_PALETTE;
}

function getInjectedCustomThemeCss(palette: ThemePalette): {
  css: string;
  hasTexture: boolean;
} | null {
  if (typeof window === "undefined") return null;
  const win = window as {
    __ANTLANE_PALETTE__?: unknown;
    __ANTLANE_CUSTOM_THEME_CSS__?: unknown;
    __ANTLANE_CUSTOM_THEME_HAS_TEXTURE__?: unknown;
  };
  if (
    win.__ANTLANE_PALETTE__ === palette &&
    typeof win.__ANTLANE_CUSTOM_THEME_CSS__ === "string" &&
    win.__ANTLANE_CUSTOM_THEME_CSS__.length > 0
  ) {
    return {
      css: win.__ANTLANE_CUSTOM_THEME_CSS__,
      hasTexture: win.__ANTLANE_CUSTOM_THEME_HAS_TEXTURE__ === true,
    };
  }
  return null;
}

function getCachedCustomThemeCss(
  palette: ThemePalette,
  storage?: Pick<Storage, "getItem"> | null,
): { css: string; hasTexture: boolean } | null {
  try {
    const target =
      storage !== undefined
        ? storage
        : typeof window !== "undefined"
          ? window.localStorage
          : null;
    if (!target) return null;
    if (target.getItem(THEME_PALETTE_CSS_ID_STORAGE_KEY) !== palette) {
      return null;
    }
    const css = target.getItem(THEME_PALETTE_CSS_STORAGE_KEY);
    if (!css) return null;
    return {
      css,
      hasTexture: target.getItem(THEME_PALETTE_TEXTURE_STORAGE_KEY) === "1",
    };
  } catch {
    return null;
  }
}

export function cacheCustomThemeCss(theme: InstalledCustomTheme | null): void {
  try {
    if (typeof window === "undefined" || !window.localStorage) return;
    if (!theme) {
      window.localStorage.removeItem(THEME_PALETTE_CSS_ID_STORAGE_KEY);
      window.localStorage.removeItem(THEME_PALETTE_CSS_STORAGE_KEY);
      window.localStorage.removeItem(THEME_PALETTE_TEXTURE_STORAGE_KEY);
      return;
    }
    window.localStorage.setItem(THEME_PALETTE_CSS_ID_STORAGE_KEY, theme.palette_id);
    window.localStorage.setItem(THEME_PALETTE_CSS_STORAGE_KEY, theme.css);
    window.localStorage.setItem(
      THEME_PALETTE_TEXTURE_STORAGE_KEY,
      theme.has_texture ? "1" : "0",
    );
  } catch {
    // ignore storage access issues
  }
}

function syncCustomThemeStyleTag(css: string | null): void {
  if (typeof document === "undefined") return;
  const existing =
    typeof document.getElementById === "function"
      ? document.getElementById(CUSTOM_THEME_STYLE_ID)
      : null;
  if (!css) {
    if (existing && typeof existing.remove === "function") {
      existing.remove();
    }
    return;
  }
  let styleEl = existing as HTMLStyleElement | null;
  if (
    !styleEl &&
    typeof document.createElement === "function" &&
    document.head
  ) {
    styleEl = document.createElement("style");
    styleEl.id = CUSTOM_THEME_STYLE_ID;
    document.head.appendChild(styleEl);
  }
  if (styleEl) {
    styleEl.textContent = css;
  }
}

export function applyThemePalette(
  palette: ThemePalette,
  root?: HTMLElement | null,
  customTheme?: { css: string; hasTexture: boolean } | null,
): void {
  const target =
    root !== undefined
      ? root
      : typeof document !== "undefined"
        ? document.documentElement
        : null;
  if (!target) return;

  if (isCustomThemePalette(palette)) {
    const resolved =
      customTheme ??
      getInjectedCustomThemeCss(palette) ??
      getCachedCustomThemeCss(palette);
    if (resolved && resolved.css.length > 0) {
      syncCustomThemeStyleTag(resolved.css);
      target.dataset.palette = palette;
      if (resolved.hasTexture) {
        target.dataset.paletteTexture = "on";
      } else {
        delete target.dataset.paletteTexture;
      }
      return;
    }
    syncCustomThemeStyleTag(null);
    delete target.dataset.palette;
    delete target.dataset.paletteTexture;
    return;
  }

  syncCustomThemeStyleTag(null);
  delete target.dataset.paletteTexture;
  if (palette === DEFAULT_THEME_PALETTE) {
    delete target.dataset.palette;
  } else {
    target.dataset.palette = palette;
  }
}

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

export type BackupThemeRestoreDecision =
  | { kind: "apply"; palette: ThemePalette }
  | { kind: "fallback_missing"; palette: ThemePalette; requestedId: string }
  | { kind: "keep_current_unverified"; requestedId: string }
  | { kind: "ignore" };

export async function resolveBackupRestoredPalette(
  rawPalette: unknown,
  fetchLatestThemes: () => Promise<InstalledCustomTheme[] | null>,
): Promise<BackupThemeRestoreDecision> {
  if (!isThemePalette(rawPalette)) {
    return { kind: "ignore" };
  }
  if (!isCustomThemePalette(rawPalette)) {
    return { kind: "apply", palette: rawPalette };
  }
  const latest = await fetchLatestThemes();
  if (latest === null) {
    return { kind: "keep_current_unverified", requestedId: rawPalette };
  }
  const installed = latest.some((item) => item.palette_id === rawPalette);
  if (installed) {
    return { kind: "apply", palette: rawPalette };
  }
  return {
    kind: "fallback_missing",
    palette: DEFAULT_THEME_PALETTE,
    requestedId: rawPalette,
  };
}

function sortCustomThemes(items: InstalledCustomTheme[]): InstalledCustomTheme[] {
  return [...items].sort((a, b) => {
    const nameCmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
    return nameCmp !== 0 ? nameCmp : a.id.localeCompare(b.id);
  });
}

export function useTheme() {
  const [themeMode, setThemeMode] = useState<ThemeMode>(getStoredThemeMode);
  const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(getSystemTheme);
  const [themePalette, setThemePaletteState] = useState<ThemePalette>(
    () => getStoredThemePalette(),
  );
  const [customThemes, setCustomThemes] = useState<InstalledCustomTheme[]>([]);
  const [customThemesLoadState, setCustomThemesLoadState] =
    useState<CustomThemesLoadState>("loading");
  const shouldPersistPaletteRef = useRef<boolean>(
    readStoredThemePaletteOrNull() !== null,
  );
  const customThemesReqSeqRef = useRef(0);

  const setThemePalette = useCallback((next: ThemePalette) => {
    shouldPersistPaletteRef.current = true;
    setThemePaletteState(normalizeThemePalette(next));
  }, []);

  const upsertCustomTheme = useCallback((theme: InstalledCustomTheme) => {
    customThemesReqSeqRef.current += 1;
    setCustomThemes((prev) => {
      const idx = prev.findIndex((item) => item.palette_id === theme.palette_id);
      const next =
        idx >= 0
          ? prev.map((item, i) => (i === idx ? theme : item))
          : [...prev, theme];
      return sortCustomThemes(next);
    });
  }, []);

  const removeCustomTheme = useCallback((idOrPaletteId: string) => {
    customThemesReqSeqRef.current += 1;
    setCustomThemes((prev) =>
      prev.filter(
        (item) =>
          item.id !== idOrPaletteId && item.palette_id !== idOrPaletteId,
      ),
    );
  }, []);

  const refreshCustomThemes = useCallback(async () => {
    const seq = ++customThemesReqSeqRef.current;
    try {
      const items = await api.listCustomThemes();
      if (seq !== customThemesReqSeqRef.current) {
        return null;
      }
      setCustomThemes(items);
      setCustomThemesLoadState("loaded");
      return items;
    } catch {
      if (seq !== customThemesReqSeqRef.current) {
        return null;
      }
      setCustomThemesLoadState("error");
      return null;
    }
  }, []);

  const resolvedTheme: ResolvedTheme =
    themeMode === "system" ? systemTheme : themeMode;

  useEffect(() => {
    const seq = ++customThemesReqSeqRef.current;
    api
      .listCustomThemes()
      .then((items) => {
        if (seq !== customThemesReqSeqRef.current) return;
        setCustomThemes(items);
        setCustomThemesLoadState("loaded");
      })
      .catch(() => {
        if (seq !== customThemesReqSeqRef.current) return;
        setCustomThemesLoadState("error");
      });
    return () => {
      customThemesReqSeqRef.current += 1;
    };
  }, []);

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
    if (readStoredThemePaletteOrNull() !== null) return;
    let cancelled = false;
    api
      .getUiPrefs()
      .then((prefs) => {
        if (
          cancelled ||
          shouldPersistPaletteRef.current ||
          !isThemePalette(prefs.theme_palette)
        ) {
          return;
        }
        try {
          localStorage.setItem(THEME_PALETTE_STORAGE_KEY, prefs.theme_palette);
        } catch {
          // ignore storage access issues
        }
        setThemePaletteState(prefs.theme_palette);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (isCustomThemePalette(themePalette)) {
      const matched = customThemes.find((item) => item.palette_id === themePalette);
      if (matched) {
        cacheCustomThemeCss(matched);
        applyThemePalette(themePalette, undefined, {
          css: matched.css,
          hasTexture: matched.has_texture,
        });
      } else if (customThemesLoadState === "loaded") {
        cacheCustomThemeCss(null);
        shouldPersistPaletteRef.current = true;
        setThemePaletteState(DEFAULT_THEME_PALETTE);
        return;
      } else {
        applyThemePalette(themePalette);
        return;
      }
    } else {
      cacheCustomThemeCss(null);
      applyThemePalette(themePalette);
    }
    if (!shouldPersistPaletteRef.current) return;
    try {
      localStorage.setItem(THEME_PALETTE_STORAGE_KEY, themePalette);
    } catch {
      // ignore storage access issues
    }
    api.setWindowThemePalette(themePalette).catch(() => {});
  }, [themePalette, customThemes, customThemesLoadState]);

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
    themePalette,
    setThemePalette,
    customThemes,
    customThemesLoadState,
    refreshCustomThemes,
    upsertCustomTheme,
    removeCustomTheme,
  };
}
