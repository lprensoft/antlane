import type { TranslationKey } from "./i18n";

/** Extract Win32 error code from a `WinDivertOpen failed (... win32 error=NNNN)` diagnostic string. */
export function extractWinDivertWin32Error(errorMsg?: string | null): number | null {
  if (!errorMsg) return null;
  const match = errorMsg.match(/win32\s+error\s*=\s*(\d+)/i);
  if (!match) return null;
  const code = Number.parseInt(match[1], 10);
  return Number.isFinite(code) ? code : null;
}

/** Map a WinDivert load/open diagnostic message to an actionable localized hint key. */
export function getWinDivertErrorHintKey(
  errorMsg?: string | null,
): TranslationKey | null {
  if (!errorMsg?.trim()) return null;
  const code = extractWinDivertWin32Error(errorMsg);
  switch (code) {
    case 1450:
      return "banner.windivertHint1450";
    case 2:
      return "banner.windivertHint2";
    case 5:
      return "banner.windivertHint5";
    case 577:
    case 1275:
      return "banner.windivertHintDriverBlocked";
    case 1058:
    case 1072:
      return "banner.windivertHintServiceBusy";
    case 1753:
      return "banner.windivertHintBfe";
    default:
      return "banner.windivertHintGeneric";
  }
}
