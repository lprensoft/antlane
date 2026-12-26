import type {
  MatchMode,
  ProcessFilterCombineMode,
  ProcessRuntimeFilter,
  RunningProcessInstance,
} from "./types";

export const MAX_PROCESS_FILTER_PATTERNS = 16;
export const MAX_PROCESS_FILTER_PATTERN_CHARS = 256;
export const MAX_PROCESS_FILTER_CWD_PREFIXES = 16;

export const SHARED_RUNTIME_EXE_NAMES = new Set([
  "node.exe",
  "python.exe",
  "pythonw.exe",
  "bun.exe",
  "deno.exe",
  "uv.exe",
  "pwsh.exe",
  "powershell.exe",
  "cmd.exe",
  "java.exe",
]);

/**
 * Returns true when the given exe name / path targets a shared runtime interpreter or shell.
 */
export function isSharedRuntimeExeName(nameOrPath: string): boolean {
  let norm = nameOrPath.trim();
  if (
    norm.length >= 2 &&
    ((norm.startsWith('"') && norm.endsWith('"')) ||
      (norm.startsWith("'") && norm.endsWith("'")))
  ) {
    norm = norm.slice(1, -1).trim();
  }
  const base = norm.replace(/\//g, "\\").split("\\").pop()?.toLowerCase() ?? "";
  return SHARED_RUNTIME_EXE_NAMES.has(base);
}

/**
 * Returns true when a rule target uses a shared runtime and supports runtime filtering.
 */
export function isSharedRuntimeTarget(matchMode: MatchMode, pattern: string): boolean {
  if (matchMode !== "executable_path" && matchMode !== "process_name") {
    return false;
  }
  return isSharedRuntimeExeName(pattern);
}

/**
 * Defensively normalizes a ProcessRuntimeFilter (including legacy/partial payloads
 * that may omit `cmdline_patterns` or `cwd_prefixes`).
 */
export function normalizeProcessFilterArrays(
  filter: Partial<ProcessRuntimeFilter> | null | undefined,
): {
  cmdline_patterns: string[];
  cwd_prefixes: string[];
  combine_mode: ProcessFilterCombineMode;
} {
  return {
    cmdline_patterns: Array.isArray(filter?.cmdline_patterns)
      ? filter!.cmdline_patterns
      : [],
    cwd_prefixes: Array.isArray(filter?.cwd_prefixes) ? filter!.cwd_prefixes : [],
    combine_mode: filter?.combine_mode === "any" ? "any" : "all",
  };
}

/**
 * Returns true when a ProcessRuntimeFilter has at least one cmdline pattern or CWD prefix.
 */
export function hasActiveProcessFilter(
  filter: Partial<ProcessRuntimeFilter> | null | undefined,
): boolean {
  if (!filter) return false;
  const norm = normalizeProcessFilterArrays(filter);
  return (
    norm.cmdline_patterns.some((p) => p.trim().length > 0) ||
    norm.cwd_prefixes.some((p) => p.trim().length > 0)
  );
}

/**
 * Computes the live effective process filter state by merging already-added chips
 * with any pending uncommitted input box text (matching save-time merge behavior).
 */
export function computeEffectiveProcessFilter(draft: {
  cmdlinePatterns: readonly string[];
  cmdlineInput: string;
  cwdPrefixes: readonly string[];
  cwdInput: string;
  combineMode: ProcessFilterCombineMode;
}): {
  cmdlinePatterns: string[];
  cwdPrefixes: string[];
  combineMode: ProcessFilterCombineMode;
  activeCount: number;
  hasBothCategories: boolean;
  isActive: boolean;
} {
  const cmdlinePatterns: string[] = [];
  const seenCmd = new Set<string>();
  const rawCmds = [
    ...draft.cmdlinePatterns,
    ...(draft.cmdlineInput.trim() ? [draft.cmdlineInput.trim()] : []),
  ];
  for (const raw of rawCmds) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const key = trimmed.toLowerCase();
    if (!seenCmd.has(key)) {
      seenCmd.add(key);
      cmdlinePatterns.push(trimmed);
    }
  }

  const cwdPrefixes: string[] = [];
  const seenCwd = new Set<string>();
  const rawCwds = [
    ...draft.cwdPrefixes,
    ...(draft.cwdInput.trim() ? [draft.cwdInput.trim()] : []),
  ];
  for (const raw of rawCwds) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const norm = normalizeCwdPrefixInput(trimmed);
    const val = norm.error ? trimmed : norm.value;
    const key = val.toLowerCase();
    if (!seenCwd.has(key)) {
      seenCwd.add(key);
      cwdPrefixes.push(val);
    }
  }

  return {
    cmdlinePatterns,
    cwdPrefixes,
    combineMode: draft.combineMode,
    activeCount: cmdlinePatterns.length + cwdPrefixes.length,
    hasBothCategories: cmdlinePatterns.length > 0 && cwdPrefixes.length > 0,
    isActive: cmdlinePatterns.length > 0 || cwdPrefixes.length > 0,
  };
}

/**
 * Resolves what action clicking a process row in the Running Processes picker should take.
 * In `filter_only` mode, rows without inspectable `instances` are disabled and can NEVER
 * invoke target selection (preventing accidental overwrite of exe_path / match_mode).
 */
export function resolvePickerProcessAction(
  pickerForFilterOnly: boolean,
  instanceCount: number,
): "select_target" | "toggle_instances" | "disabled_no_instances" {
  if (!pickerForFilterOnly) {
    return "select_target";
  }
  return instanceCount > 0 ? "toggle_instances" : "disabled_no_instances";
}

/**
 * Checks whether a string contains ASCII control characters.
 */
function hasControlChars(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Normalizes and validates a Windows absolute directory prefix with trailing `\`.
 */
export function normalizeCwdPrefixInput(
  raw: string,
): { value: string; error?: string } {
  let s = raw.trim();
  if (
    s.length >= 2 &&
    ((s.startsWith('"') && s.endsWith('"')) ||
      (s.startsWith("'") && s.endsWith("'")))
  ) {
    s = s.slice(1, -1).trim();
  }
  if (!s) {
    return { value: "", error: "empty" };
  }
  if (hasControlChars(s)) {
    return { value: "", error: "control_chars" };
  }
  if (/^\\\\\?\\unc\\/i.test(s)) {
    s = "\\\\" + s.slice(8);
  } else if (s.startsWith("\\\\?\\")) {
    s = s.slice(4);
  }
  s = s.replace(/\//g, "\\");
  const isUnc = s.startsWith("\\\\");
  let collapsed = "";
  if (isUnc) {
    collapsed = "\\\\" + s.replace(/^\\+/, "").replace(/\\+/g, "\\");
  } else {
    collapsed = s.replace(/\\+/g, "\\");
  }
  if (collapsed.split("\\").some((seg) => seg === "..")) {
    return { value: "", error: "path_traversal" };
  }
  const isAbs = isUnc
    ? collapsed
        .slice(2)
        .split("\\")
        .filter((p) => p.length > 0).length >= 2
    : /^[a-zA-Z]:(?:\\|$)/.test(collapsed);
  if (!isAbs) {
    return { value: "", error: "not_absolute" };
  }
  if (!collapsed.endsWith("\\")) {
    collapsed += "\\";
  }
  return { value: collapsed };
}

/**
 * Splits multi-line or comma-separated cmdline patterns into trimmed non-empty tokens.
 */
export function parseCmdlinePatternTokens(raw: string): string[] {
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

export type ProcessFilterValidationErrorCode =
  | "control_chars"
  | "pattern_too_long"
  | "too_many_patterns"
  | "cwd_invalid"
  | "cwd_traversal"
  | "too_many_cwds";

export interface ProcessFilterBuildResult {
  filter: ProcessRuntimeFilter | null;
  errorCode?: ProcessFilterValidationErrorCode;
  errorDetail?: string;
}

/**
 * Validates and normalizes draft cmdline patterns & CWD prefixes into a ProcessRuntimeFilter.
 */
export function buildAndValidateProcessFilter(draft: {
  cmdlinePatterns: readonly string[];
  cwdPrefixes: readonly string[];
  combineMode: ProcessFilterCombineMode;
}): ProcessFilterBuildResult {
  const cmdline_patterns: string[] = [];
  const seenCmd = new Set<string>();
  for (const raw of draft.cmdlinePatterns) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (hasControlChars(trimmed)) {
      return { filter: null, errorCode: "control_chars", errorDetail: trimmed };
    }
    if (trimmed.length > MAX_PROCESS_FILTER_PATTERN_CHARS) {
      return {
        filter: null,
        errorCode: "pattern_too_long",
        errorDetail: `${MAX_PROCESS_FILTER_PATTERN_CHARS}`,
      };
    }
    const key = trimmed.toLowerCase();
    if (!seenCmd.has(key)) {
      seenCmd.add(key);
      cmdline_patterns.push(trimmed);
    }
  }
  if (cmdline_patterns.length > MAX_PROCESS_FILTER_PATTERNS) {
    return {
      filter: null,
      errorCode: "too_many_patterns",
      errorDetail: `${MAX_PROCESS_FILTER_PATTERNS}`,
    };
  }

  const cwd_prefixes: string[] = [];
  const seenCwd = new Set<string>();
  for (const raw of draft.cwdPrefixes) {
    if (!raw.trim()) continue;
    const norm = normalizeCwdPrefixInput(raw);
    if (norm.error) {
      return {
        filter: null,
        errorCode:
          norm.error === "path_traversal"
            ? "cwd_traversal"
            : norm.error === "control_chars"
              ? "control_chars"
              : "cwd_invalid",
        errorDetail: raw.trim(),
      };
    }
    const key = norm.value.toLowerCase();
    if (!seenCwd.has(key)) {
      seenCwd.add(key);
      cwd_prefixes.push(norm.value);
    }
  }
  if (cwd_prefixes.length > MAX_PROCESS_FILTER_CWD_PREFIXES) {
    return {
      filter: null,
      errorCode: "too_many_cwds",
      errorDetail: `${MAX_PROCESS_FILTER_CWD_PREFIXES}`,
    };
  }

  if (cmdline_patterns.length === 0 && cwd_prefixes.length === 0) {
    return { filter: null };
  }
  return {
    filter: {
      cmdline_patterns,
      cwd_prefixes,
      combine_mode: draft.combineMode,
    },
  };
}

/**
 * Splits a Windows command-line preview string into tokens honoring single/double quotes.
 */
function tokenizeCommandLine(cmdline: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  while (i < cmdline.length) {
    while (i < cmdline.length && /\s/.test(cmdline[i])) i += 1;
    if (i >= cmdline.length) break;
    const start = i;
    const quote = cmdline[i];
    if (quote === '"' || quote === "'") {
      i += 1;
      while (i < cmdline.length && cmdline[i] !== quote) i += 1;
      const tok = cmdline.slice(start + 1, i).trim();
      if (i < cmdline.length) i += 1;
      if (tok) tokens.push(tok);
    } else {
      while (i < cmdline.length && !/\s/.test(cmdline[i])) i += 1;
      const tok = cmdline.slice(start, i).trim();
      if (tok) tokens.push(tok);
    }
  }
  return tokens;
}

const SCRIPT_EXT_RE = /\.(?:js|mjs|cjs|ts|tsx|py|pyw|jar|ps1|psm1|rb|go|lua)$/i;
const PURE_WILDCARD_RE = /^[*?]+$/;

/**
 * Returns false for redacted placeholders (`***`, `[REDACTED]`) or tokens consisting solely of wildcards.
 */
export function isSafeCmdlineSuggestionToken(rawToken: string): boolean {
  const stripped = rawToken
    .replace(/^["']|["']$/g, "")
    .replace(/\//g, "\\")
    .split("\\")
    .pop()
    ?.trim() ?? "";
  if (!stripped) return false;
  if (stripped.includes("***") || stripped.toUpperCase().includes("[REDACTED]")) {
    return false;
  }
  if (PURE_WILDCARD_RE.test(stripped)) return false;
  return true;
}

/**
 * Extracts a concise, non-secret cmdline pattern and optional CWD prefix from a running instance.
 */
export function suggestProcessFilterFromInstance(
  inst: Pick<RunningProcessInstance, "cmdline_preview" | "cwd">,
): { cmdlinePattern: string | null; cwdPrefix: string | null } {
  let cmdlinePattern: string | null = null;
  const rawCmd = inst.cmdline_preview?.trim() ?? "";
  if (rawCmd) {
    const tokens = tokenizeCommandLine(rawCmd);
    // Drop executable token (index 0)
    const args = tokens.slice(1);
    // Prefer a script/archive path or filename (e.g. mcp-server.js, worker.py, app.jar)
    const scriptTok = args.find(
      (tok) =>
        !tok.startsWith("-") &&
        isSafeCmdlineSuggestionToken(tok) &&
        SCRIPT_EXT_RE.test(tok),
    );
    if (scriptTok) {
      const base = scriptTok.replace(/\//g, "\\").split("\\").pop()?.trim() ?? "";
      cmdlinePattern = base || scriptTok;
    } else {
      // Fall back to first meaningful non-flag, non-redacted, non-wildcard positional token
      const positional = args.find(
        (tok) =>
          !tok.startsWith("-") &&
          !tok.startsWith("/") &&
          isSafeCmdlineSuggestionToken(tok) &&
          tok.length >= 2 &&
          tok.length <= 128,
      );
      if (positional) {
        const candidate =
          positional.replace(/\//g, "\\").split("\\").pop()?.trim() || positional;
        cmdlinePattern = isSafeCmdlineSuggestionToken(candidate) ? candidate : null;
      }
    }
  }

  let cwdPrefix: string | null = null;
  if (inst.cwd?.trim()) {
    const norm = normalizeCwdPrefixInput(inst.cwd);
    if (!norm.error && norm.value) {
      cwdPrefix = norm.value;
    }
  }

  return { cmdlinePattern, cwdPrefix };
}

/**
 * Builds a concise single-line tooltip summary listing active cmdline patterns and CWD prefixes.
 */
export function formatProcessFilterSummary(
  filter: Partial<ProcessRuntimeFilter> | null | undefined,
): string {
  if (!hasActiveProcessFilter(filter) || !filter) return "";
  const norm = normalizeProcessFilterArrays(filter);
  const parts: string[] = [];
  if (norm.cmdline_patterns.length > 0) {
    parts.push(`CMD: ${norm.cmdline_patterns.join(", ")}`);
  }
  if (norm.cwd_prefixes.length > 0) {
    parts.push(`CWD: ${norm.cwd_prefixes.join(", ")}`);
  }
  const joiner = norm.combine_mode === "any" ? " | " : " & ";
  return parts.join(joiner);
}
