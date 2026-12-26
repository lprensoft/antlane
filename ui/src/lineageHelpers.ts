import type { TranslationKey } from "./i18n";
import { isSharedRuntimeExeName } from "./processFilterHelpers";
import type {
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
  seq: number;
}

export interface PendingRuleEditJump {
  ruleId: string;
  section?: "split_lanes" | "exit_guard" | "process_filter" | "target";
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
  const trimmed = cmdlineRedacted.trim();
  if (!trimmed) return undefined;
  // Prefer script/argument token after the executable name.
  const tokens = trimmed.match(/(?:"[^"]*"|'[^']*'|\S+)/g) ?? [];
  if (tokens.length < 2) return undefined;
  for (let i = 1; i < tokens.length; i++) {
    const tok = tokens[i].replace(/^["']|["']$/g, "");
    if (!tok || tok.startsWith("-") || tok.includes("[REDACTED]")) continue;
    const base = tok.replace(/\//g, "\\").split("\\").pop() ?? tok;
    if (base.length >= 3) return base;
  }
  return undefined;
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
