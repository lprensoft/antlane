import type { DnsNameserverPolicyEntry } from "./types";

export type DnsPolicyParseErrorReason =
  | "missing_separator"
  | "empty_pattern"
  | "invalid_pattern"
  | "empty_servers"
  | "duplicate_pattern";

export interface DnsPolicyParseError {
  lineNumber: number;
  line: string;
  reason: DnsPolicyParseErrorReason;
}

export interface DnsPolicyParseResult {
  entries: DnsNameserverPolicyEntry[];
  error?: DnsPolicyParseError;
}

export function formatDnsNameserverPolicyInput(
  entries?: DnsNameserverPolicyEntry[] | null,
): string {
  if (!entries || entries.length === 0) {
    return "";
  }
  return entries
    .map((entry) => `${entry.pattern} = ${entry.servers.join(", ")}`)
    .join("\n");
}

function normalizePolicyPattern(
  rawPattern: string,
): {
  pattern?: string;
  dedupKeys?: string[];
  reason?: "empty_pattern" | "invalid_pattern";
} {
  const lower = rawPattern.toLowerCase();
  if (lower.startsWith("geosite:") || lower.startsWith("rule-set:")) {
    const colonIdx = rawPattern.indexOf(":");
    const prefix = rawPattern.slice(0, colonIdx).toLowerCase();
    const rest = rawPattern.slice(colonIdx + 1);
    const items = rest.split(",").map((tok) => tok.trim());
    if (items.some((tok) => tok.length === 0 || /\s/.test(tok))) {
      return { reason: "empty_pattern" };
    }
    if (
      items.some(
        (tok) =>
          tok.includes(":") ||
          tok.startsWith("+.") ||
          tok.startsWith("*.") ||
          tok.startsWith(".") ||
          tok.includes("*"),
      )
    ) {
      return { reason: "invalid_pattern" };
    }
    const expr = `${prefix}:${items.join(",")}`;
    return { pattern: expr, dedupKeys: [expr.toLowerCase()] };
  }

  const rawTokens = rawPattern.split(",").map((tok) => tok.trim());
  if (rawTokens.some((tok) => tok.length === 0 || /\s/.test(tok))) {
    return { reason: "empty_pattern" };
  }
  const normalized: string[] = [];
  for (const tok of rawTokens) {
    const colonIdx = tok.indexOf(":");
    if (colonIdx >= 0) {
      const prefix = tok.slice(0, colonIdx).toLowerCase();
      const rest = tok.slice(colonIdx + 1).trim();
      if (prefix === "domain" || prefix === "suffix") {
        const dom = rest.replace(/^\.+/, "");
        if (dom.length === 0 || dom.includes(":") || dom === "*" || dom === "**") {
          return { reason: "invalid_pattern" };
        }
        normalized.push(`+.${dom}`);
      } else if (prefix === "full") {
        const dom = rest.replace(/^\.+/, "");
        if (dom.length === 0 || dom.includes(":") || dom === "*" || dom === "**") {
          return { reason: "invalid_pattern" };
        }
        normalized.push(dom);
      } else {
        return { reason: "invalid_pattern" };
      }
    } else {
      normalized.push(tok);
    }
  }
  return {
    pattern: normalized.join(","),
    dedupKeys: normalized.map((tok) => tok.toLowerCase()),
  };
}

export function parseDnsNameserverPolicyInput(text: string): DnsPolicyParseResult {
  const lines = text.split(/\r?\n/);
  const entries: DnsNameserverPolicyEntry[] = [];
  const seenPatterns = new Set<string>();

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed.length === 0) {
      continue;
    }
    const lineNumber = i + 1;
    const eqIdx = trimmed.indexOf("=");
    if (eqIdx < 0) {
      return {
        entries: [],
        error: { lineNumber, line: trimmed, reason: "missing_separator" },
      };
    }

    const rawPattern = trimmed.slice(0, eqIdx).trim();
    if (rawPattern.length === 0) {
      return {
        entries: [],
        error: { lineNumber, line: trimmed, reason: "empty_pattern" },
      };
    }
    const norm = normalizePolicyPattern(rawPattern);
    if (!norm.pattern || !norm.dedupKeys) {
      return {
        entries: [],
        error: {
          lineNumber,
          line: trimmed,
          reason: norm.reason ?? "invalid_pattern",
        },
      };
    }
    const pattern = norm.pattern;
    for (const key of norm.dedupKeys) {
      if (seenPatterns.has(key)) {
        return {
          entries: [],
          error: { lineNumber, line: trimmed, reason: "duplicate_pattern" },
        };
      }
      seenPatterns.add(key);
    }

    const rawRight = trimmed.slice(eqIdx + 1);
    const servers = rawRight
      .split(",")
      .map((srv) => srv.trim())
      .filter((srv) => srv.length > 0);
    if (servers.length === 0) {
      return {
        entries: [],
        error: { lineNumber, line: trimmed, reason: "empty_servers" },
      };
    }

    entries.push({ pattern, servers });
  }

  return { entries };
}
