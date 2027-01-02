import type { TranslationKey } from "./i18n";
import {
  hasActiveProcessFilter,
  isSharedRuntimeExeName,
  suggestProcessFilterFromInstance,
} from "./processFilterHelpers";
import {
  normalizeFlowIpTarget,
  normalizeSplitLaneDomainPattern,
} from "./splitLaneHelpers";
import type {
  AppRule,
  ConnectionEvent,
  FlowTargetCriteria,
  LineageInheritanceSource,
  ProcessLineageNode,
  ProcessLineageSnapshot,
  ProcessLineageTree,
} from "./types";

export type LineageScope = "controlled" | "sessions" | "all";

export interface LineageFilterOptions {
  scope: LineageScope;
  activeOnly: boolean;
  query: string;
}

export interface FlattenedLineageNode {
  tree: ProcessLineageTree;
  node: ProcessLineageNode;
  depth: number;
  parentPid: number | null;
}

export interface PendingSplitLaneJump {
  ruleId: string;
  domain?: string;
  ipTarget?: string;
  port?: number;
  childProcess?: string;
  seq: number;
}

export interface PendingRuleCreateJump {
  exePath: string;
  processName: string;
  cmdlineRedacted?: string;
  cwd?: string;
  isSharedRuntime?: boolean;
  suggestedPattern?: string;
  suggestedCwd?: string;
  targetScopeHost?: string;
  targetScopePort?: number;
  seq: number;
}

export interface PendingRuleEditJump {
  ruleId: string;
  section?: "split_lanes" | "exit_guard" | "process_filter" | "target";
  appendTargetScopeHost?: string;
  appendTargetScopePort?: number;
  seq: number;
}

export interface PendingLineageFocus {
  pid?: number;
  ruleId?: string;
  query?: string;
  seq: number;
}

export interface PendingConnLogFilter {
  query: string;
  decision?: "all" | "proxy" | "block" | "direct";
  seq: number;
}

export function getInheritanceLabelKey(
  source: LineageInheritanceSource | null | undefined,
): TranslationKey {
  switch (source) {
    case "direct_match":
      return "lineage.src.direct";
    case "parent_chain":
      return "lineage.src.parent";
    case "tombstone_bridge":
      return "lineage.src.tombstone";
    case "nested_job_object":
      return "lineage.src.job";
    case "cli_run_session":
      return "lineage.src.cli";
    case "shim_session":
      return "lineage.src.shim";
    case "default_policy":
      return "lineage.src.default";
    default:
      return "lineage.src.unmatched";
  }
}

export function getInheritanceTooltipKey(
  source: LineageInheritanceSource | null | undefined,
): TranslationKey {
  switch (source) {
    case "direct_match":
      return "lineage.tip.src.direct";
    case "parent_chain":
      return "lineage.tip.src.parent";
    case "tombstone_bridge":
      return "lineage.tip.src.tombstone";
    case "nested_job_object":
      return "lineage.tip.src.job";
    case "cli_run_session":
      return "lineage.tip.src.cli";
    case "shim_session":
      return "lineage.tip.src.shim";
    case "default_policy":
      return "lineage.tip.src.default";
    default:
      return "lineage.tip.src.unmatched";
  }
}

export function getTreeKindTooltipKey(
  kind: ProcessLineageTree["kind"],
): TranslationKey {
  switch (kind) {
    case "app_rule":
      return "lineage.tip.kind.appRule";
    case "shim_session":
      return "lineage.tip.kind.shimSession";
    case "cli_run_session":
      return "lineage.tip.kind.cliRunSession";
    case "default_policy":
      return "lineage.tip.kind.defaultPolicy";
    case "active_unmatched":
      return "lineage.tip.kind.unmatched";
  }
}

export function getLineageActionTooltipKey(action: string): TranslationKey {
  switch (action.toLowerCase()) {
    case "proxy":
      return "lineage.tip.action.proxy";
    case "block":
      return "lineage.tip.action.block";
    case "direct":
      return "lineage.tip.action.direct";
    case "unmatched":
    default:
      return "lineage.tip.kind.unmatched";
  }
}

function matchesScope(tree: ProcessLineageTree, scope: LineageScope): boolean {
  if (scope === "all") return true;
  if (scope === "sessions") {
    return tree.kind === "cli_run_session" || tree.kind === "shim_session";
  }
  return tree.kind === "app_rule";
}

function nodeMatchesQuery(
  node: ProcessLineageNode,
  tree: ProcessLineageTree,
  q: string,
): boolean {
  if (!q) return true;
  if (node.name.toLowerCase().includes(q)) return true;
  if (node.exe_path.toLowerCase().includes(q)) return true;
  if (String(node.pid).includes(q)) return true;
  if (node.cmdline_redacted?.toLowerCase().includes(q)) return true;
  if (node.cwd?.toLowerCase().includes(q)) return true;
  if (node.effective_rule_name?.toLowerCase().includes(q)) return true;
  if (node.shim_name?.toLowerCase().includes(q)) return true;
  if (tree.label.toLowerCase().includes(q)) return true;
  if (node.recent_domains?.some((d) => d.toLowerCase().includes(q))) return true;
  return false;
}

function filterNodeRecursive(
  node: ProcessLineageNode,
  tree: ProcessLineageTree,
  activeOnly: boolean,
  q: string,
): ProcessLineageNode | null {
  const filteredChildren: ProcessLineageNode[] = [];
  for (const child of node.children ?? []) {
    const kept = filterNodeRecursive(child, tree, activeOnly, q);
    if (kept) filteredChildren.push(kept);
  }
  const hasMatchingChild = filteredChildren.length > 0;
  const selfActiveOk =
    !activeOnly || node.active_connections > 0 || node.recent_blocked > 0;
  const selfQueryOk = nodeMatchesQuery(node, tree, q);

  if (hasMatchingChild || (selfActiveOk && selfQueryOk)) {
    return {
      ...node,
      children: filteredChildren,
    };
  }
  return null;
}

function sumTreeStats(roots: ProcessLineageNode[]): {
  live: number;
  conns: number;
  blocked: number;
} {
  let live = 0;
  let conns = 0;
  let blocked = 0;
  for (const n of roots) {
    if (n.alive) live += 1;
    conns += n.active_connections;
    blocked += n.recent_blocked;
    const sub = sumTreeStats(n.children ?? []);
    live += sub.live;
    conns += sub.conns;
    blocked += sub.blocked;
  }
  return { live, conns, blocked };
}

export function filterLineageSnapshot(
  snapshot: ProcessLineageSnapshot | null,
  options: LineageFilterOptions,
): ProcessLineageTree[] {
  if (!snapshot) return [];
  const q = options.query.trim().toLowerCase();
  const result: ProcessLineageTree[] = [];

  for (const tree of snapshot.trees) {
    if (!matchesScope(tree, options.scope)) continue;
    const keptRoots: ProcessLineageNode[] = [];
    for (const root of tree.roots) {
      const kept = filterNodeRecursive(root, tree, options.activeOnly, q);
      if (kept) keptRoots.push(kept);
    }
    if (keptRoots.length === 0) continue;
    const stats = sumTreeStats(keptRoots);
    result.push({
      ...tree,
      total_live_processes: stats.live,
      total_active_connections: stats.conns,
      total_recent_blocked: stats.blocked,
      roots: keptRoots,
    });
  }

  return result;
}

export function flattenLineageNodes(
  trees: ProcessLineageTree[],
): FlattenedLineageNode[] {
  const out: FlattenedLineageNode[] = [];
  const walk = (
    tree: ProcessLineageTree,
    node: ProcessLineageNode,
    depth: number,
    parentPid: number | null,
  ) => {
    out.push({ tree, node, depth, parentPid });
    for (const child of node.children ?? []) {
      walk(tree, child, depth + 1, node.pid);
    }
  };
  for (const tree of trees) {
    for (const root of tree.roots) {
      walk(tree, root, 0, null);
    }
  }
  return out;
}

export function findLineageNodeByFocus(
  trees: ProcessLineageTree[],
  focus: Pick<PendingLineageFocus, "pid" | "ruleId" | "query">,
): FlattenedLineageNode | null {
  const flat = flattenLineageNodes(trees);
  if (focus.pid && focus.pid > 0) {
    const byPid = flat.find((item) => item.node.pid === focus.pid);
    if (byPid) return byPid;
  }
  if (focus.ruleId) {
    const byRule = flat.find(
      (item) =>
        item.tree.rule_id === focus.ruleId ||
        item.node.effective_rule_id === focus.ruleId,
    );
    if (byRule) return byRule;
  }
  if (focus.query && focus.query.trim()) {
    const q = focus.query.trim().toLowerCase();
    const byQuery = flat.find(
      (item) =>
        item.node.name.toLowerCase().includes(q) ||
        item.tree.label.toLowerCase().includes(q) ||
        item.node.exe_path.toLowerCase().includes(q),
    );
    if (byQuery) return byQuery;
  }
  return null;
}

export function extractSuggestedCmdPattern(
  cmdlineRedacted?: string | null,
): string | undefined {
  if (!cmdlineRedacted) return undefined;
  const { cmdlinePattern } = suggestProcessFilterFromInstance({
    cmdline_preview: cmdlineRedacted,
    cwd: null,
  });
  return cmdlinePattern ?? undefined;
}

export function buildRuleCreatePrefillFromNode(
  node: Pick<ProcessLineageNode, "exe_path" | "name" | "cmdline_redacted" | "cwd">,
): PendingRuleCreateJump {
  const isSharedRuntime = isSharedRuntimeExeName(node.exe_path || node.name);
  return {
    exePath: node.exe_path,
    processName: node.name,
    cmdlineRedacted: node.cmdline_redacted ?? undefined,
    cwd: node.cwd ?? undefined,
    isSharedRuntime,
    suggestedPattern: isSharedRuntime
      ? extractSuggestedCmdPattern(node.cmdline_redacted)
      : undefined,
    suggestedCwd: isSharedRuntime ? (node.cwd ?? undefined) : undefined,
    seq: Date.now(),
  };
}

export function buildChildSplitLaneDraftFromNode(
  node: Pick<ProcessLineageNode, "name" | "effective_rule_id" | "inheritance_source">,
  tree: Pick<ProcessLineageTree, "kind" | "rule_id">,
): { ruleId: string; childProcess: string } | null {
  if (tree.kind !== "app_rule") return null;
  const ruleId = tree.rule_id ?? node.effective_rule_id;
  if (!ruleId) return null;
  if (node.inheritance_source === "direct_match") return null;
  const childProcess = node.name.trim();
  if (!childProcess) return null;
  return { ruleId, childProcess };
}

function normalizeExactConnectionDomain(raw?: string | null): string | null {
  const trimmed = raw?.trim() ?? "";
  if (!trimmed || normalizeFlowIpTarget(trimmed)) return null;
  const normalized = normalizeSplitLaneDomainPattern(trimmed);
  if (!normalized || normalized.includes("+") || normalized.includes("*")) {
    return null;
  }
  return normalized;
}

export function buildScopedRuleCreatePrefillFromConnection(
  ev: Pick<ConnectionEvent, "process_path" | "process_name" | "domain_sni" | "dst_ip" | "dst_port">,
): PendingRuleCreateJump | null {
  const exePath = ev.process_path?.trim() ?? "";
  const procName = ev.process_name?.trim() ?? "";
  if (!exePath && !procName) return null;

  const domain = normalizeExactConnectionDomain(ev.domain_sni);
  if (domain) {
    return {
      ...buildRuleCreatePrefillFromNode({
        exe_path: exePath,
        name: procName,
      }),
      targetScopeHost: domain,
      targetScopePort: undefined,
    };
  }

  const ipTarget = ev.dst_ip ? normalizeFlowIpTarget(ev.dst_ip) : null;
  if (ipTarget) {
    return {
      ...buildRuleCreatePrefillFromNode({
        exe_path: exePath,
        name: procName,
      }),
      targetScopeHost: ipTarget,
      targetScopePort:
        ev.dst_port > 0 && ev.dst_port <= 65535 ? ev.dst_port : undefined,
    };
  }

  return null;
}

export function buildTargetSplitLaneJumpFromConnection(
  ruleId: string,
  ev: Pick<ConnectionEvent, "domain_sni" | "dst_ip" | "dst_port">,
): PendingSplitLaneJump | null {
  if (!ruleId) return null;
  const domain = normalizeExactConnectionDomain(ev.domain_sni);
  if (domain) {
    return {
      ruleId,
      domain,
      seq: Date.now(),
    };
  }
  const ipTarget = ev.dst_ip ? normalizeFlowIpTarget(ev.dst_ip) : null;
  if (ipTarget) {
    return {
      ruleId,
      ipTarget,
      port:
        ev.dst_port > 0 && ev.dst_port <= 65535 ? ev.dst_port : undefined,
      seq: Date.now(),
    };
  }
  return null;
}

function normalizeExePathForMatch(raw: string): string {
  return raw.trim().replace(/\//g, "\\").toLowerCase();
}

function extractExeBasenameForMatch(raw: string): string {
  const norm = normalizeExePathForMatch(raw);
  const idx = norm.lastIndexOf("\\");
  return idx >= 0 ? norm.slice(idx + 1) : norm;
}

export function findExistingRuleForConnection(
  ev: Pick<ConnectionEvent, "process_path" | "process_name">,
  matchedRule: AppRule | null | undefined,
  rules: readonly AppRule[] | undefined,
): AppRule | null {
  if (matchedRule && matchedRule.enabled) {
    return matchedRule;
  }
  const exePath = normalizeExePathForMatch(ev.process_path ?? "");
  const procName = extractExeBasenameForMatch(
    ev.process_name?.trim() || ev.process_path || "",
  );
  if (!exePath && !procName) return null;
  for (const r of rules ?? []) {
    if (!r.enabled || hasActiveProcessFilter(r.process_filter)) {
      continue;
    }
    if (
      r.match_mode === "executable_path" &&
      exePath &&
      normalizeExePathForMatch(r.pattern) === exePath
    ) {
      return r;
    }
    if (
      r.match_mode === "process_name" &&
      procName &&
      extractExeBasenameForMatch(r.pattern) === procName
    ) {
      return r;
    }
  }
  return null;
}

export type AppendTargetScopeEvaluation =
  | { status: "already_covered" }
  | { status: "exact"; appendHost: string; appendPort?: number }
  | { status: "semantic_conflict" };

export function evaluateAppendTargetToScope(
  scope: FlowTargetCriteria | null | undefined,
  host: string,
  port?: number,
): AppendTargetScopeEvaluation {
  const cleanHost = host.trim().toLowerCase();
  if (!cleanHost) return { status: "semantic_conflict" };

  const existingDomains = (scope?.domains ?? []).map((d) => d.trim().toLowerCase());
  const existingIps = (scope?.ip_targets ?? []).map((ip) => ip.trim().toLowerCase());
  const existingPresets = scope?.domain_presets ?? [];
  const existingPorts = (scope?.ports ?? []).map((p) => p.trim()).filter(Boolean);
  const existingHasHosts =
    existingDomains.length > 0 || existingIps.length > 0 || existingPresets.length > 0;
  const hostAlreadyListed =
    existingDomains.includes(cleanHost) || existingIps.includes(cleanHost);
  const portStr = port != null && port > 0 && port <= 65535 ? String(port) : null;

  if (
    hostAlreadyListed &&
    (existingPorts.length === 0 || (portStr !== null && existingPorts.includes(portStr)))
  ) {
    return { status: "already_covered" };
  }

  if (existingHasHosts && existingPorts.length === 0 && portStr === null) {
    return { status: "exact", appendHost: cleanHost };
  }
  if (
    existingHasHosts &&
    portStr !== null &&
    existingPorts.length === 1 &&
    existingPorts[0] === portStr
  ) {
    return { status: "exact", appendHost: cleanHost, appendPort: port };
  }

  return { status: "semantic_conflict" };
}

export function buildAppendTargetScopeEditJump(
  rule: Pick<AppRule, "id" | "target_scope">,
  ev: Pick<ConnectionEvent, "domain_sni" | "dst_ip" | "dst_port">,
): PendingRuleEditJump | null {
  if (!rule?.id) return null;
  const domain = normalizeExactConnectionDomain(ev.domain_sni);
  if (domain) {
    const evalRes = evaluateAppendTargetToScope(rule.target_scope, domain, undefined);
    if (evalRes.status !== "exact") return null;
    return {
      ruleId: rule.id,
      appendTargetScopeHost: evalRes.appendHost,
      appendTargetScopePort: undefined,
      seq: Date.now(),
    };
  }
  const ipTarget = ev.dst_ip ? normalizeFlowIpTarget(ev.dst_ip) : null;
  if (ipTarget) {
    const port =
      ev.dst_port > 0 && ev.dst_port <= 65535 ? ev.dst_port : undefined;
    const evalRes = evaluateAppendTargetToScope(rule.target_scope, ipTarget, port);
    if (evalRes.status !== "exact") return null;
    return {
      ruleId: rule.id,
      appendTargetScopeHost: evalRes.appendHost,
      appendTargetScopePort: evalRes.appendPort,
      seq: Date.now(),
    };
  }
  return null;
}
