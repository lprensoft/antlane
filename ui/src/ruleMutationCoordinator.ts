import type { AppRule, MatchMode, ResolvedRuleTarget } from "./types";

export function stripOuterQuotesIfLocalFilePath(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length < 2) return null;
  const quoted =
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"));
  if (!quoted) return null;
  const inner = trimmed.slice(1, -1).trim();
  if (!/^(?:\\\\\?\\|\\\\\.\\)?[a-z]:[/\\]/i.test(inner)) {
    return null;
  }
  return inner;
}

export function looksInspectableRuleTargetPath(raw: string): boolean {
  const inner = (stripOuterQuotesIfLocalFilePath(raw) ?? raw.trim()).replace(
    /\//g,
    "\\",
  );
  if (!/^(?:\\\\\?\\|\\\\\.\\)?[a-z]:\\/i.test(inner)) {
    return false;
  }
  return (
    /\.(?:exe|lnk|msix|msixbundle|appx|appxbundle)$/i.test(inner) ||
    inner.toLowerCase().includes("\\windowsapps\\")
  );
}

export function needsStrictFileResolution(raw: string): boolean {
  const inner = stripOuterQuotesIfLocalFilePath(raw) ?? raw.trim();
  return /\.(?:lnk|msix|msixbundle|appx|appxbundle)$/i.test(inner);
}

export interface RuleMutationApi {
  resolveRuleTargetFile: (rawPath: string) => Promise<ResolvedRuleTarget>;
  inspectRuleTargetPath: (
    rawPath: string,
  ) => Promise<ResolvedRuleTarget | null>;
  saveRule: (rule: AppRule) => Promise<void>;
  deleteRule: (ruleId: string) => Promise<void>;
}

export interface SaveFormRuleParams {
  rule: AppRule;
  customRuleName: string;
  shouldCommit?: () => boolean;
  shouldUpdateUi?: () => boolean;
  onResolved?: (next: {
    matchMode: MatchMode;
    pattern: string;
    resolved: ResolvedRuleTarget | null;
    ruleName: string;
  }) => void;
  onSuccess?: () => void;
  onError?: (err: unknown) => void;
}

export interface RealtimeRulePatchHooks {
  onAppliedToForm?: (updated: AppRule, patch: Partial<AppRule>) => void;
  onError?: (err: unknown) => void;
}

export interface DeleteRuleHooks {
  onDeleted?: () => void;
  onError?: (err: unknown) => void;
}

export type RuleMutationOutcome =
  | { status: "ok" }
  | { status: "busy" }
  | { status: "aborted" }
  | { status: "error"; error: unknown };

export interface RuleMutationCoordinatorDeps {
  api: RuleMutationApi;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onOptimisticRulePatch: (updated: AppRule) => void;
  onRuleSavedLocal?: (saved: AppRule) => void;
  onRuleDeletedLocal?: (ruleId: string) => void;
  onPendingChange?: (
    ruleId: string,
    pending: boolean,
    pendingMap: Record<string, boolean>,
  ) => void;
}

export interface RuleMutationCoordinator {
  isPending: (ruleId: string) => boolean;
  hasPending: () => boolean;
  getPendingMap: () => Record<string, boolean>;
  saveFormRule: (params: SaveFormRuleParams) => Promise<RuleMutationOutcome>;
  updateRuleRealtime: (
    rule: AppRule,
    patch: Partial<AppRule>,
    hooks?: RealtimeRulePatchHooks,
  ) => Promise<RuleMutationOutcome>;
  deleteRule: (
    ruleId: string,
    hooks?: DeleteRuleHooks,
  ) => Promise<RuleMutationOutcome>;
}

export function createRuleMutationCoordinator(
  deps: RuleMutationCoordinatorDeps,
): RuleMutationCoordinator {
  const pendingIds = new Set<string>();

  const buildPendingMap = (): Record<string, boolean> => {
    const map: Record<string, boolean> = {};
    for (const id of pendingIds) {
      map[id] = true;
    }
    return map;
  };

  const setPending = (ruleId: string, pending: boolean) => {
    if (pending) {
      pendingIds.add(ruleId);
    } else {
      pendingIds.delete(ruleId);
    }
    deps.onPendingChange?.(ruleId, pending, buildPendingMap());
  };

  const saveFormRule = async (
    params: SaveFormRuleParams,
  ): Promise<RuleMutationOutcome> => {
    const id = params.rule.id;
    if (pendingIds.has(id)) {
      return { status: "busy" };
    }
    setPending(id, true);
    let calledSaveApi = false;

    try {
      let effectiveMatchMode = params.rule.match_mode;
      let effectivePattern = params.rule.pattern.trim();
      let effectiveName = params.customRuleName.trim();

      if (
        (effectiveMatchMode === "executable_path" ||
          effectiveMatchMode === "directory_prefix") &&
        needsStrictFileResolution(effectivePattern)
      ) {
        const resolved = await deps.api.resolveRuleTargetFile(effectivePattern);
        if (params.shouldCommit && !params.shouldCommit()) {
          return { status: "aborted" };
        }
        effectiveMatchMode =
          resolved.kind === "package_family"
            ? "package_family"
            : "executable_path";
        effectivePattern = resolved.pattern;
        if (!effectiveName && resolved.suggested_name) {
          effectiveName = resolved.suggested_name;
        }
        if (!params.shouldUpdateUi || params.shouldUpdateUi()) {
          params.onResolved?.({
            matchMode: effectiveMatchMode,
            pattern: effectivePattern,
            resolved,
            ruleName: effectiveName,
          });
        }
      } else if (
        effectiveMatchMode === "executable_path" &&
        looksInspectableRuleTargetPath(effectivePattern)
      ) {
        const unquoted = stripOuterQuotesIfLocalFilePath(effectivePattern);
        if (unquoted) {
          effectivePattern = unquoted;
        }
        try {
          const inspected =
            await deps.api.inspectRuleTargetPath(effectivePattern);
          if (params.shouldCommit && !params.shouldCommit()) {
            return { status: "aborted" };
          }
          if (
            inspected &&
            (inspected.source === "app_exec_alias" ||
              inspected.source === "executable")
          ) {
            effectiveMatchMode =
              inspected.kind === "package_family"
                ? "package_family"
                : "executable_path";
            effectivePattern = inspected.pattern;
            if (!effectiveName && inspected.suggested_name) {
              effectiveName = inspected.suggested_name;
            }
            if (!params.shouldUpdateUi || params.shouldUpdateUi()) {
              params.onResolved?.({
                matchMode: effectiveMatchMode,
                pattern: effectivePattern,
                resolved: null,
                ruleName: effectiveName,
              });
            }
          }
        } catch {
          if (params.shouldCommit && !params.shouldCommit()) {
            return { status: "aborted" };
          }
        }
      }

      if (params.shouldCommit && !params.shouldCommit()) {
        return { status: "aborted" };
      }

      const finalRule: AppRule = {
        ...params.rule,
        name: effectiveName || effectivePattern,
        match_mode: effectiveMatchMode,
        pattern: effectivePattern,
      };
      calledSaveApi = true;
      await deps.api.saveRule(finalRule);
      deps.onRuleSavedLocal?.(finalRule);
      if (!params.shouldUpdateUi || params.shouldUpdateUi()) {
        params.onSuccess?.();
      }
      await deps.onRefreshStatus(true);
      return { status: "ok" };
    } catch (err) {
      if (!params.shouldUpdateUi || params.shouldUpdateUi()) {
        params.onError?.(err);
      }
      if (calledSaveApi) {
        await deps.onRefreshStatus(true);
      }
      return { status: "error", error: err };
    } finally {
      setPending(id, false);
    }
  };

  const updateRuleRealtime = async (
    rule: AppRule,
    patch: Partial<AppRule>,
    hooks?: RealtimeRulePatchHooks,
  ): Promise<RuleMutationOutcome> => {
    if (pendingIds.has(rule.id)) {
      return { status: "busy" };
    }
    setPending(rule.id, true);
    try {
      const updated: AppRule = { ...rule, ...patch };
      deps.onOptimisticRulePatch(updated);
      await deps.api.saveRule(updated);
      hooks?.onAppliedToForm?.(updated, patch);
      await deps.onRefreshStatus(true);
      return { status: "ok" };
    } catch (err) {
      deps.onOptimisticRulePatch(rule);
      hooks?.onError?.(err);
      await deps.onRefreshStatus(true);
      return { status: "error", error: err };
    } finally {
      setPending(rule.id, false);
    }
  };

  const deleteRule = async (
    ruleId: string,
    hooks?: DeleteRuleHooks,
  ): Promise<RuleMutationOutcome> => {
    if (pendingIds.has(ruleId)) {
      return { status: "busy" };
    }
    setPending(ruleId, true);
    try {
      await deps.api.deleteRule(ruleId);
      deps.onRuleDeletedLocal?.(ruleId);
      hooks?.onDeleted?.();
      await deps.onRefreshStatus(true);
      return { status: "ok" };
    } catch (err) {
      hooks?.onError?.(err);
      await deps.onRefreshStatus(true);
      return { status: "error", error: err };
    } finally {
      setPending(ruleId, false);
    }
  };

  return {
    isPending: (ruleId: string) => pendingIds.has(ruleId),
    hasPending: () => pendingIds.size > 0,
    getPendingMap: buildPendingMap,
    saveFormRule,
    updateRuleRealtime,
    deleteRule,
  };
}
