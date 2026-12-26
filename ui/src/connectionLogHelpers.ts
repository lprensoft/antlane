import type { ConnectionEvent } from "./types";

export interface CompactConnectionRow {
  event: ConnectionEvent;
  count: number;
  memberIds: number[];
}

export function compactConnectionEvents(
  filteredEvents: ConnectionEvent[],
): CompactConnectionRow[] {
  const rows: CompactConnectionRow[] = [];
  let prevKey = "";
  for (const ev of filteredEvents) {
    const key = [
      ev.preset_id ?? "",
      ev.rule_id ?? "",
      ev.root_pid ?? "",
      ev.inheritance_source ?? "",
      ev.process_name,
      ev.process_path,
      ev.root_process_name ?? "",
      ev.protocol,
      ev.domain_sni ?? "",
      ev.dst_ip,
      ev.dst_port,
      ev.decision,
      ev.rule_name ?? "",
      ev.split_lane_id ?? "",
      ev.split_lane_name ?? "",
      ev.shim_name ?? "",
      ev.diagnostic_code ?? "",
      ev.mihomo_outbound ?? "",
      ev.mihomo_rule ?? "",
      ev.error ?? "",
    ].join("\0");
    if (rows.length > 0 && key === prevKey) {
      rows[rows.length - 1].count += 1;
      rows[rows.length - 1].memberIds.push(ev.id);
    } else {
      rows.push({ event: ev, count: 1, memberIds: [ev.id] });
      prevKey = key;
    }
  }
  return rows;
}

export interface ConnectionLogMetaDisplay {
  showRuleText: boolean;
  showOutboundBadge: boolean;
  outboundTooltip: string;
}

const HIDDEN_OUTBOUND_BADGES = new Set(["DIRECT", "REJECT", "REJECT-DROP"]);

export function resolveConnectionLogMetaDisplay(
  ev: Pick<
    ConnectionEvent,
    "rule_name" | "mihomo_outbound" | "mihomo_chains" | "mihomo_rule"
  >,
): ConnectionLogMetaDisplay {
  const showOutboundBadge = Boolean(
    ev.mihomo_outbound &&
      !HIDDEN_OUTBOUND_BADGES.has(ev.mihomo_outbound.toUpperCase()),
  );
  const showRuleText = Boolean(
    ev.rule_name && !(showOutboundBadge && ev.rule_name === ev.mihomo_outbound),
  );
  const outboundTooltip = showOutboundBadge
    ? [
        ev.mihomo_chains && ev.mihomo_chains.length > 0
          ? [...ev.mihomo_chains].reverse().join(" → ")
          : ev.mihomo_outbound,
        ev.mihomo_rule,
      ]
        .filter(Boolean)
        .join("\n")
    : "";
  return {
    showRuleText,
    showOutboundBadge,
    outboundTooltip,
  };
}

export function resolveSelectedConnectionDetail(
  selectedEvent: ConnectionEvent | null,
  rawEvents: ConnectionEvent[],
  compactRows: CompactConnectionRow[],
): { event: ConnectionEvent; count: number } | null {
  if (!selectedEvent) return null;
  const liveEvent =
    rawEvents.find((e) => e.id === selectedEvent.id) ?? selectedEvent;
  const compactRow = compactRows.find(
    (r) => r.event.id === liveEvent.id || r.memberIds.includes(liveEvent.id),
  );
  return {
    event: liveEvent,
    count: compactRow ? compactRow.count : 1,
  };
}

export interface ConnectionProtocolDisplay {
  label: string;
  toneClass: "is-dns" | "is-udp" | "";
}

export function resolveConnectionProtocolDisplay(
  ev: Pick<ConnectionEvent, "protocol" | "decision">,
): ConnectionProtocolDisplay {
  const isDnsProxy = ev.decision.trim().toLowerCase() === "dns_proxy";
  const label = isDnsProxy ? "DNS" : ev.protocol.trim().toUpperCase();
  const toneClass = isDnsProxy
    ? "is-dns"
    : label === "UDP"
      ? "is-udp"
      : "";
  return { label, toneClass };
}
