import { useState } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  DEFAULT_THEME_PALETTE,
  type BuiltinThemePalette,
  type CustomThemesLoadState,
} from "../theme";
import type {
  CustomThemePreview,
  InstalledCustomTheme,
  ThemePalette,
  ThemeSwatches,
} from "../types";
import {
  AlertIcon,
  CheckCircleIcon,
  DownloadIcon,
  PaletteIcon,
  TrashIcon,
  UploadIcon,
  XIcon,
} from "./Icons";
import { Badge, Banner, Button, Modal } from "./ui";

const DEFAULT_DARK_SWATCHES: ThemeSwatches = {
  shell_bg: "#1b1e1c",
  pane_bg: "#151816",
  card_bg: "#1b1f1c",
  text: "#e8ece9",
  accent: "#38b778",
  ok: "#38b778",
  warn: "#e5a93c",
  danger: "#eb6a6a",
};

const DEFAULT_LIGHT_SWATCHES: ThemeSwatches = {
  shell_bg: "#eff2f0",
  pane_bg: "#f7f9f8",
  card_bg: "#ffffff",
  text: "#161b18",
  accent: "#189958",
  ok: "#189958",
  warn: "#b45309",
  danger: "#dc2626",
};

const ATELIER_DARK_SWATCHES: ThemeSwatches = {
  shell_bg: "#0e0f12",
  pane_bg: "#141519",
  card_bg: "#191a1f",
  text: "#edeef0",
  accent: "#e2bb81",
  ok: "#87c4aa",
  warn: "#ff996c",
  danger: "#ff848f",
};

const ATELIER_LIGHT_SWATCHES: ThemeSwatches = {
  shell_bg: "#e9eeeb",
  pane_bg: "#f9fbf9",
  card_bg: "#fcfdfb",
  text: "#16241e",
  accent: "#006c46",
  ok: "#006c46",
  warn: "#9a4018",
  danger: "#ac2943",
};

const SPRING_DARK_SWATCHES: ThemeSwatches = {
  shell_bg: "#140c0b",
  pane_bg: "#1b1110",
  card_bg: "#221615",
  text: "#f5ece6",
  accent: "#f0c36a",
  ok: "#8fcfa4",
  warn: "#ff9a52",
  danger: "#ff7a8a",
};

const SPRING_LIGHT_SWATCHES: ThemeSwatches = {
  shell_bg: "#f6e6da",
  pane_bg: "#fdf8f2",
  card_bg: "#fffcf7",
  text: "#2a1612",
  accent: "#8a5300",
  ok: "#1b6b44",
  warn: "#ab390b",
  danger: "#b4232f",
};

const EVE_DARK_SWATCHES: ThemeSwatches = {
  shell_bg: "#080c1c",
  pane_bg: "#0c1226",
  card_bg: "#111833",
  text: "#eef1fa",
  accent: "#f2d28b",
  ok: "#7fd6b0",
  warn: "#ff9f5a",
  danger: "#ff7b8c",
};

const EVE_LIGHT_SWATCHES: ThemeSwatches = {
  shell_bg: "#e9edf7",
  pane_bg: "#f7f8fc",
  card_bg: "#ffffff",
  text: "#141a33",
  accent: "#263d8f",
  ok: "#146e4c",
  warn: "#994e0a",
  danger: "#b82738",
};

function swatchColors(swatches: ThemeSwatches): string[] {
  return [
    swatches.shell_bg,
    swatches.pane_bg,
    swatches.card_bg,
    swatches.text,
    swatches.accent,
    swatches.ok,
    swatches.warn,
    swatches.danger,
  ];
}

function SwatchPair({
  dark,
  light,
}: {
  dark: ThemeSwatches;
  light: ThemeSwatches;
}) {
  return (
    <div className="theme-swatch-pair" aria-hidden="true">
      <div className="theme-swatch-strip">
        {swatchColors(dark).slice(0, 5).map((color, idx) => (
          <span
            key={`d-${idx}`}
            className="theme-swatch-chip"
            style={{ backgroundColor: color }}
          />
        ))}
      </div>
      <div className="theme-swatch-strip">
        {swatchColors(light).slice(0, 5).map((color, idx) => (
          <span
            key={`l-${idx}`}
            className="theme-swatch-chip"
            style={{ backgroundColor: color }}
          />
        ))}
      </div>
    </div>
  );
}

export interface ThemeManagerModalProps {
  open: boolean;
  onClose: () => void;
  themePalette: ThemePalette;
  onSelectPalette: (palette: ThemePalette) => void;
  customThemes: InstalledCustomTheme[];
  customThemesLoadState: CustomThemesLoadState;
  onRefreshCustomThemes: () => Promise<InstalledCustomTheme[] | null>;
  onUpsertCustomTheme: (theme: InstalledCustomTheme) => void;
  onRemoveCustomTheme: (idOrPaletteId: string) => void;
  t: (key: TranslationKey, vars?: Record<string, string | number>) => string;
}

export function ThemeManagerModal({
  open,
  onClose,
  themePalette,
  onSelectPalette,
  customThemes,
  customThemesLoadState,
  onRefreshCustomThemes,
  onUpsertCustomTheme,
  onRemoveCustomTheme,
  t,
}: ThemeManagerModalProps) {
  const [preview, setPreview] = useState<CustomThemePreview | null>(null);
  const [busy, setBusy] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [retrying, setRetrying] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [noticeMsg, setNoticeMsg] = useState<string | null>(null);

  const handleRetryLoad = async () => {
    if (retrying) return;
    setRetrying(true);
    try {
      await onRefreshCustomThemes();
    } finally {
      setRetrying(false);
    }
  };

  const handleClose = () => {
    if (busy || deletingId) return;
    setPreview(null);
    setErrorMsg(null);
    setNoticeMsg(null);
    onClose();
  };

  const handlePickAndPreview = async () => {
    setErrorMsg(null);
    setNoticeMsg(null);
    setBusy(true);
    try {
      const picked = await api.pickAndPreviewCustomTheme();
      if (picked) {
        setPreview(picked);
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmImport = async (applyImmediately: boolean) => {
    if (!preview) return;
    setErrorMsg(null);
    setNoticeMsg(null);
    setBusy(true);
    try {
      const installed = await api.importCustomTheme(
        preview.canonical_json,
        applyImmediately,
      );
      onUpsertCustomTheme(installed);
      if (applyImmediately) {
        onSelectPalette(installed.palette_id);
      }
      void onRefreshCustomThemes();
      setNoticeMsg(
        applyImmediately
          ? t("themeManager.importedAndApplied", { name: installed.name })
          : t("themeManager.importedOnly", { name: installed.name }),
      );
      setPreview(null);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExportTemplate = async (base: BuiltinThemePalette) => {
    setErrorMsg(null);
    setNoticeMsg(null);
    setBusy(true);
    try {
      const savedPath = await api.exportThemeTemplate(base);
      if (savedPath) {
        setNoticeMsg(t("themeManager.templateExported", { path: savedPath }));
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleExportCustom = async (item: InstalledCustomTheme) => {
    setErrorMsg(null);
    setNoticeMsg(null);
    setBusy(true);
    try {
      const savedPath = await api.exportCustomTheme(item.id);
      if (savedPath) {
        setNoticeMsg(
          t("themeManager.themeExported", { name: item.name, path: savedPath }),
        );
      }
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (item: InstalledCustomTheme) => {
    setErrorMsg(null);
    setNoticeMsg(null);
    setDeletingId(item.id);
    try {
      const res = await api.deleteCustomTheme(item.id);
      onRemoveCustomTheme(res.deleted_id);
      if (res.fallback_to_default) {
        onSelectPalette(DEFAULT_THEME_PALETTE);
        setNoticeMsg(
          t("themeManager.deletedFallback", { name: item.name }),
        );
      } else {
        setNoticeMsg(t("themeManager.deleted", { name: item.name }));
      }
      void onRefreshCustomThemes();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setDeletingId(null);
    }
  };

  const builtinItems: {
    paletteId: BuiltinThemePalette;
    name: string;
    subtitle: string;
    dark: ThemeSwatches;
    light: ThemeSwatches;
  }[] = [
    {
      paletteId: "default",
      name: t("theme.paletteDefault"),
      subtitle: t("themeManager.builtinDefaultDesc"),
      dark: DEFAULT_DARK_SWATCHES,
      light: DEFAULT_LIGHT_SWATCHES,
    },
    {
      paletteId: "atelier",
      name: t("theme.paletteAtelier"),
      subtitle: t("themeManager.builtinAtelierDesc"),
      dark: ATELIER_DARK_SWATCHES,
      light: ATELIER_LIGHT_SWATCHES,
    },
    {
      paletteId: "spring",
      name: t("theme.paletteSpring"),
      subtitle: t("themeManager.builtinSpringDesc"),
      dark: SPRING_DARK_SWATCHES,
      light: SPRING_LIGHT_SWATCHES,
    },
    {
      paletteId: "eve",
      name: t("theme.paletteEve"),
      subtitle: t("themeManager.builtinEveDesc"),
      dark: EVE_DARK_SWATCHES,
      light: EVE_LIGHT_SWATCHES,
    },
  ];

  return (
    <Modal
      open={open}
      onClose={handleClose}
      size="lg"
      preventClose={busy || Boolean(deletingId)}
      title={t("themeManager.title")}
      subtitle={t("themeManager.subtitle")}
      headerLead={<PaletteIcon width={18} height={18} />}
      headerActions={
        <Button
          variant="ghost"
          size="sm"
          iconOnly
          aria-label={t("common.close")}
          disabled={busy || Boolean(deletingId)}
          onClick={handleClose}
        >
          <XIcon width={15} height={15} />
        </Button>
      }
      bodyClassName="theme-manager-body"
      footer={
        <Button onClick={handleClose} disabled={busy || Boolean(deletingId)}>
          {t("common.close")}
        </Button>
      }
    >
      <div className="theme-manager-toolbar">
        <Button
          variant="primary"
          size="sm"
          disabled={busy || Boolean(deletingId)}
          onClick={handlePickAndPreview}
        >
          <DownloadIcon width={14} height={14} />
          {t("themeManager.importBtn")}
        </Button>
      </div>

      {(errorMsg || noticeMsg) && (
        // Sticky so results of row-level actions (export, delete) stay visible
        // even when the list is scrolled far below the toolbar.
        <div
          className="theme-manager-feedback"
          role={errorMsg ? "alert" : "status"}
          aria-live={errorMsg ? "assertive" : "polite"}
        >
          {errorMsg && (
            <Banner
              tone="danger"
              compact
              icon={<AlertIcon width={14} height={14} />}
              description={errorMsg}
            />
          )}

          {noticeMsg && (
            <Banner
              tone="accent"
              compact
              icon={<CheckCircleIcon width={14} height={14} />}
              description={noticeMsg}
            />
          )}
        </div>
      )}

      {preview && (
        <div className="theme-preview-card">
          <div className="theme-preview-head">
            <div>
              <h3 className="theme-preview-title">
                {t("themeManager.previewTitle", { name: preview.name })}
              </h3>
              {preview.description && (
                <p className="theme-preview-desc">{preview.description}</p>
              )}
              <div className="theme-preview-meta">
                <Badge mono>{preview.id}</Badge>
                {preview.version && <Badge tone="info">v{preview.version}</Badge>}
                {preview.author && <Badge>{preview.author}</Badge>}
                {preview.license && <Badge>{preview.license}</Badge>}
                {preview.has_texture && (
                  <Badge tone="accent">
                    {t("themeManager.textureBadge", {
                      px: preview.tile_size_px ?? 160,
                    })}
                  </Badge>
                )}
              </div>
            </div>
            <Badge tone={preview.will_overwrite ? "warn" : "info"}>
              {preview.will_overwrite
                ? t("themeManager.overwriteBadge")
                : t("themeManager.newThemeBadge")}
            </Badge>
          </div>

          {(() => {
            const willOverwriteActive = Boolean(
              preview.will_overwrite && themePalette === preview.palette_id,
            );
            return (
              <>
                {preview.will_overwrite && (
                  <Banner
                    tone="warn"
                    compact
                    icon={<AlertIcon width={14} height={14} />}
                    description={t(
                      willOverwriteActive
                        ? "themeManager.overwriteActiveWarning"
                        : "themeManager.overwriteWarning",
                      { id: preview.id },
                    )}
                  />
                )}
              </>
            );
          })()}

          <div className="theme-preview-swatches-grid">
            <div className="theme-preview-swatch-box">
              <div className="theme-preview-swatch-label">
                <span>{t("theme.darkMode")}</span>
                <Badge tone={preview.has_dark ? "accent" : "neutral"}>
                  {preview.has_dark
                    ? t("themeManager.variantDefined")
                    : t("themeManager.variantInherited")}
                </Badge>
              </div>
              <div className="theme-preview-swatch-row">
                {swatchColors(preview.dark_swatches).map((color, idx) => (
                  <span
                    key={`pd-${idx}`}
                    className="theme-preview-swatch-cell"
                    style={{ backgroundColor: color }}
                    title={color}
                  />
                ))}
              </div>
            </div>

            <div className="theme-preview-swatch-box">
              <div className="theme-preview-swatch-label">
                <span>{t("theme.lightMode")}</span>
                <Badge tone={preview.has_light ? "accent" : "neutral"}>
                  {preview.has_light
                    ? t("themeManager.variantDefined")
                    : t("themeManager.variantInherited")}
                </Badge>
              </div>
              <div className="theme-preview-swatch-row">
                {swatchColors(preview.light_swatches).map((color, idx) => (
                  <span
                    key={`pl-${idx}`}
                    className="theme-preview-swatch-cell"
                    style={{ backgroundColor: color }}
                    title={color}
                  />
                ))}
              </div>
            </div>
          </div>

          {preview.warnings.length > 0 && (
            <Banner
              tone="warn"
              compact
              icon={<AlertIcon width={14} height={14} />}
              title={t("themeManager.warningsTitle", {
                count: preview.warnings.length,
              })}
              description={
                <ul className="theme-warnings-list">
                  {preview.warnings.map((w, idx) => (
                    <li key={`${w.code}-${idx}`}>{w.message}</li>
                  ))}
                </ul>
              }
            />
          )}

          <div className="theme-preview-actions">
            <Button
              size="sm"
              disabled={busy}
              onClick={() => setPreview(null)}
            >
              {t("common.cancel")}
            </Button>
            {!(preview.will_overwrite && themePalette === preview.palette_id) && (
              <Button
                size="sm"
                disabled={busy}
                onClick={() => handleConfirmImport(false)}
              >
                {t("themeManager.importOnlyBtn")}
              </Button>
            )}
            <Button
              variant="primary"
              size="sm"
              disabled={busy}
              onClick={() => handleConfirmImport(true)}
            >
              {preview.will_overwrite && themePalette === preview.palette_id
                ? t("themeManager.overwriteAndApplyBtn")
                : t("themeManager.importAndApplyBtn")}
            </Button>
          </div>
        </div>
      )}

      <div className="theme-manager-list">
        {builtinItems.map((item) => {
          const isActive = themePalette === item.paletteId;
          return (
            <div
              key={item.paletteId}
              className={`theme-manager-item${isActive ? " is-active" : ""}`}
            >
              <div className="theme-manager-item-main">
                <SwatchPair dark={item.dark} light={item.light} />
                <div className="theme-manager-item-meta">
                  <div className="theme-manager-item-title-row">
                    <span className="theme-manager-item-name" title={item.name}>{item.name}</span>
                    <Badge>{t("themeManager.builtinBadge")}</Badge>
                    {isActive && (
                      <Badge tone="accent">{t("themeManager.activeBadge")}</Badge>
                    )}
                  </div>
                  <span className="theme-manager-item-sub" title={item.subtitle}>
                    {item.subtitle}
                  </span>
                </div>
              </div>
              <div className="theme-manager-item-actions">
                <Button
                  size="sm"
                  disabled={busy || Boolean(deletingId)}
                  title={t("themeManager.exportTemplateHint")}
                  aria-label={t("themeManager.exportAria", { name: item.name })}
                  onClick={() => void handleExportTemplate(item.paletteId)}
                >
                  <UploadIcon width={13} height={13} />
                  {t("themeManager.exportBtn")}
                </Button>
                <Button
                  size="sm"
                  disabled={isActive || busy || Boolean(deletingId)}
                  onClick={() => onSelectPalette(item.paletteId)}
                >
                  {isActive
                    ? t("themeManager.inUseBtn")
                    : t("themeManager.useBtn")}
                </Button>
              </div>
            </div>
          );
        })}

        {customThemesLoadState === "error" && (
          <Banner
            tone="warn"
            compact
            icon={<AlertIcon width={14} height={14} />}
            description={t("themeManager.loadError")}
            actions={
              <Button
                size="sm"
                disabled={busy || retrying || Boolean(deletingId)}
                onClick={() => void handleRetryLoad()}
              >
                {t("themeManager.retryLoadBtn")}
              </Button>
            }
          />
        )}

        {customThemes.length === 0 ? (
          customThemesLoadState === "loading" ? (
            <div className="theme-manager-empty">
              {t("themeManager.loadingCustom")}
            </div>
          ) : customThemesLoadState === "loaded" ? (
            <div className="theme-manager-empty">
              {t("themeManager.emptyCustom")}
            </div>
          ) : null
        ) : (
          customThemes.map((item) => {
            const isActive = themePalette === item.palette_id;
            const metaParts = [item.id];
            if (item.author) metaParts.push(item.author);
            if (item.version) metaParts.push(`v${item.version}`);
            const subtitle = item.description
              ? `${item.description} · ${metaParts.join(" · ")}`
              : metaParts.join(" · ");
            return (
              <div
                key={item.palette_id}
                className={`theme-manager-item${isActive ? " is-active" : ""}`}
              >
                <div className="theme-manager-item-main">
                  <SwatchPair
                    dark={item.dark_swatches}
                    light={item.light_swatches}
                  />
                  <div className="theme-manager-item-meta">
                    <div className="theme-manager-item-title-row">
                      <span className="theme-manager-item-name" title={item.name}>{item.name}</span>
                      {item.has_texture && (
                        <Badge tone="info">
                          {t("themeManager.textureBadgeShort")}
                        </Badge>
                      )}
                      {isActive && (
                        <Badge tone="accent">{t("themeManager.activeBadge")}</Badge>
                      )}
                    </div>
                    <span className="theme-manager-item-sub" title={subtitle}>
                      {subtitle}
                    </span>
                  </div>
                </div>
                <div className="theme-manager-item-actions">
                  <Button
                    size="sm"
                    disabled={busy || Boolean(deletingId)}
                    aria-label={t("themeManager.exportAria", { name: item.name })}
                    onClick={() => void handleExportCustom(item)}
                  >
                    <UploadIcon width={13} height={13} />
                    {t("themeManager.exportBtn")}
                  </Button>
                  <Button
                    size="sm"
                    disabled={isActive || busy || Boolean(deletingId)}
                    onClick={() => onSelectPalette(item.palette_id)}
                  >
                    {isActive
                      ? t("themeManager.inUseBtn")
                      : t("themeManager.useBtn")}
                  </Button>
                  <Button
                    variant="danger"
                    size="sm"
                    disabled={busy || Boolean(deletingId)}
                    aria-label={t("themeManager.deleteAria", { name: item.name })}
                    onClick={() => handleDelete(item)}
                  >
                    <TrashIcon width={13} height={13} />
                    {t("themeManager.deleteBtn")}
                  </Button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </Modal>
  );
}
