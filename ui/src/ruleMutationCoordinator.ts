import type {
  AppRule,
  MatchMode,
  PresetConcurrencyToken,
  ResolvedRuleTarget,
  RuleDeleteResult,
  RuleSaveResult,
  RulesBatchSaveResult,
} from "./types";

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
  saveRule: (
    rule: AppRule,
    token?: PresetConcurrencyToken,
  ) => Promise<RuleSaveResult | void>;
  saveRulesBatch?: (
    rules: AppRule[],
    token?: PresetConcurrencyToken,
  ) => Promise<RulesBatchSaveResult | void>;
  deleteRule: (
    ruleId: string,
    token?: PresetConcurrencyToken,
  ) => Promise<RuleDeleteResult | void>;
}

export interface SaveFormRuleParams {
  rule: AppRule;
  customRuleName: string;
  presetToken?: PresetConcurrencyToken;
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

export interface SaveBatchFormRulesParams {
  rules: AppRule[];
  presetToken?: PresetConcurrencyToken;
  shouldCommit?: () => boolean;
  shouldUpdateUi?: () => boolean;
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
  | { status: "partial"; error: string }
  | { status: "busy" }
  | { status: "aborted" }
  | { status: "error"; error: unknown };

export interface RuleMutationCoordinatorDeps {
  api: RuleMutationApi;
  getPresetToken?: () => PresetConcurrencyToken | undefined;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onOptimisticRulePatch: (updated: AppRule) => void;
  onRuleSavedLocal?: (saved: AppRule) => void;
  onRuleDeletedLocal?: (ruleId: string) => void;
  onError?: (err: unknown) => void;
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
  saveBatchFormRules: (
    params: SaveBatchFormRulesParams,
  ) => Promise<RuleMutationOutcome>;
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

  const reportError = (err: unknown, hookOnError?: (err: unknown) => void) => {
    deps.onError?.(err);
    hookOnError?.(err);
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
    const token = params.presetToken ?? deps.getPresetToken?.();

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
      const res = await deps.api.saveRule(finalRule, token);
      const savedRule = res?.rule ?? finalRule;
      const persisted = res ? res.persisted : true;
      const applyError = res?.apply_error ?? null;
      if (!persisted) {
        throw new Error(applyError || "Rule save was not persisted");
      }
      deps.onRuleSavedLocal?.(savedRule);
      if (!params.shouldUpdateUi || params.shouldUpdateUi()) {
        params.onSuccess?.();
      }
      if (applyError) {
        reportError(applyError, params.onError);
      }
      await deps.onRefreshStatus(true);
      return applyError ? { status: "partial", error: applyError } : { status: "ok" };
    } catch (err) {
      reportError(err, params.onError);
      if (calledSaveApi) {
        await deps.onRefreshStatus(true);
      }
      return { status: "error", error: err };
    } finally {
      setPending(id, false);
    }
  };

  const saveBatchFormRules = async (
    params: SaveBatchFormRulesParams,
  ): Promise<RuleMutationOutcome> => {
    const ids = params.rules.map((r) => r.id);
    if (ids.length === 0) {
      return { status: "ok" };
    }
    if (ids.some((id) => pendingIds.has(id))) {
      return { status: "busy" };
    }
    for (const id of ids) {
      pendingIds.add(id);
    }
    const lastId = ids[ids.length - 1];
    deps.onPendingChange?.(lastId, true, buildPendingMap());

    let calledSaveApi = false;
    const token = params.presetToken ?? deps.getPresetToken?.();

    try {
      const resolvedRules: AppRule[] = [];
      for (const rule of params.rules) {
        let effectiveMatchMode = rule.match_mode;
        let effectivePattern = rule.pattern.trim();
        let effectiveName = rule.name.trim();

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
            }
          } catch {
            if (params.shouldCommit && !params.shouldCommit()) {
              return { status: "aborted" };
            }
          }
        }

        const finalRule: AppRule = {
          ...rule,
          name: effectiveName || effectivePattern,
          match_mode: effectiveMatchMode,
          pattern: effectivePattern,
        };
        if (effectiveMatchMode === "package_family") {
          delete finalRule.process_filter;
        }
        resolvedRules.push(finalRule);
      }

      if (params.shouldCommit && !params.shouldCommit()) {
        return { status: "aborted" };
      }

      calledSaveApi = true;
      let savedRules: AppRule[] = [];
      let applyError: string | null = null;

      if (deps.api.saveRulesBatch) {
        const res = await deps.api.saveRulesBatch(resolvedRules, token);
        const persisted = res ? res.persisted : true;
        applyError = res?.apply_error ?? null;
        if (!persisted) {
          throw new Error(applyError || "Batch rule save was not persisted");
        }
        savedRules = res?.rules ?? resolvedRules;
      } else {
        const errors: string[] = [];
        for (const r of resolvedRules) {
          const res = await deps.api.saveRule(r, token);
          const persisted = res ? res.persisted : true;
          if (!persisted) {
            throw new Error(res?.apply_error || "Rule save was not persisted");
          }
          if (res?.apply_error) {
            errors.push(res.apply_error);
          }
          savedRules.push(res?.rule ?? r);
        }
        applyError = errors.length > 0 ? errors.join("；") : null;
      }

      for (const saved of savedRules) {
        deps.onRuleSavedLocal?.(saved);
      }
      if (!params.shouldUpdateUi || params.shouldUpdateUi()) {
        params.onSuccess?.();
      }
      if (applyError) {
        reportError(applyError, params.onError);
      }
      await deps.onRefreshStatus(true);
      return applyError ? { status: "partial", error: applyError } : { status: "ok" };
    } catch (err) {
      reportError(err, params.onError);
      if (calledSaveApi) {
        await deps.onRefreshStatus(true);
      }
      return { status: "error", error: err };
    } finally {
      for (const id of ids) {
        pendingIds.delete(id);
      }
      deps.onPendingChange?.(lastId, false, buildPendingMap());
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
    const token = deps.getPresetToken?.();
    try {
      const updated: AppRule = { ...rule, ...patch };
      deps.onOptimisticRulePatch(updated);
      const res = await deps.api.saveRule(updated, token);
      const savedRule = res?.rule ?? updated;
      const persisted = res ? res.persisted : true;
      const applyError = res?.apply_error ?? null;
      if (!persisted) {
        throw new Error(applyError || "Rule update was not persisted");
      }
      deps.onRuleSavedLocal?.(savedRule);
      hooks?.onAppliedToForm?.(savedRule, patch);
      if (applyError) {
        reportError(applyError, hooks?.onError);
      }
      await deps.onRefreshStatus(true);
      return applyError ? { status: "partial", error: applyError } : { status: "ok" };
    } catch (err) {
      deps.onOptimisticRulePatch(rule);
      reportError(err, hooks?.onError);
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
    const token = deps.getPresetToken?.();
    try {
      const res = await deps.api.deleteRule(ruleId, token);
      const persisted = res ? res.persisted : true;
      const applyError = res?.apply_error ?? null;
      if (!persisted) {
        throw new Error(applyError || "Rule deletion was not persisted");
      }
      deps.onRuleDeletedLocal?.(ruleId);
      hooks?.onDeleted?.();
      if (applyError) {
        reportError(applyError, hooks?.onError);
      }
      await deps.onRefreshStatus(true);
      return applyError ? { status: "partial", error: applyError } : { status: "ok" };
    } catch (err) {
      reportError(err, hooks?.onError);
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
    saveBatchFormRules,
    updateRuleRealtime,
    deleteRule,
  };
}
