import { parseAllowedChangelogUrl } from "./components/ChangelogMarkdown";
import type { Locale, ReleaseNoteEntry, UpdateCheckResult } from "./types";

export type UpdateModalView =
  | {
      mode: "update";
      version: string;
      releases: ReleaseNoteEntry[];
    }
  | {
      mode: "current_changelog";
      version: string;
      release: ReleaseNoteEntry;
      releases: [ReleaseNoteEntry];
    };

export function resolveUpdateModalView(
  open: boolean,
  updateInfo: UpdateCheckResult | null,
): UpdateModalView | null {
  if (!open || !updateInfo) {
    return null;
  }
  if (updateInfo.has_update && updateInfo.latest_version) {
    return {
      mode: "update",
      version: updateInfo.latest_version,
      releases: updateInfo.releases,
    };
  }
  if (!updateInfo.has_update && updateInfo.current_release) {
    return {
      mode: "current_changelog",
      version: updateInfo.current_release.version,
      release: updateInfo.current_release,
      releases: [updateInfo.current_release],
    };
  }
  return null;
}

export function canShowCurrentChangelogButton(
  updateInfo: UpdateCheckResult | null,
): boolean {
  return Boolean(
    updateInfo && !updateInfo.has_update && updateInfo.current_release,
  );
}

export function pickReleaseNotes(
  entry: ReleaseNoteEntry,
  locale: Locale,
): string {
  if (locale === "zh-CN" || locale === "zh-TW") {
    return entry.notes_zh ?? entry.notes_raw;
  }
  return entry.notes_en ?? entry.notes_raw;
}

export function resolveSafeReleaseHtmlUrl(
  release: ReleaseNoteEntry | null | undefined,
): string | null {
  return parseAllowedChangelogUrl(release?.html_url ?? "");
}

export function getEmptyReleaseNotesKey(
  entry: ReleaseNoteEntry,
): "update.notesUnavailable" | "update.noNotes" {
  return entry.notes_unavailable ? "update.notesUnavailable" : "update.noNotes";
}
