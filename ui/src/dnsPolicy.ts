import type { DnsNameserverPolicyEntry } from "./types";

export type DnsPolicyParseErrorReason =
  | "missing_separator"
  | "empty_pattern"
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
    const tokens = rawPattern.split(",").map((tok) => tok.trim());
    if (tokens.some((tok) => tok.length === 0 || /\s/.test(tok))) {
      return {
        entries: [],
        error: { lineNumber, line: trimmed, reason: "empty_pattern" },
      };
    }
    const pattern = tokens.join(",");
    const patternKey = pattern.toLowerCase();
    if (seenPatterns.has(patternKey)) {
      return {
        entries: [],
        error: { lineNumber, line: trimmed, reason: "duplicate_pattern" },
      };
    }
    seenPatterns.add(patternKey);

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
