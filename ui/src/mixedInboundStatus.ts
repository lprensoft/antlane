import type { TranslationKey } from "./i18n";
import type { LanGuardReason, MihomoStatus } from "./types";

export type MixedInboundTone = "danger" | "warn" | "accent" | "neutral";
export type MixedInboundStateKind =
  | "drift"
  | "not_listening"
  | "disabled"
  | "listening"
  | "core_stopped";

export interface MainMixedInboundState {
  enabled: boolean;
  port: number;
  allowLan: boolean;
  coreRunning: boolean;
  lanGuardActive: boolean;
  lanGuardReason: LanGuardReason | null;
  lanGuardReasonKey: TranslationKey;
  runtimeActivePort: number | null;
  runtimePort: number;
  runtimeListening: boolean;
  runtimeAddr: string | null;
  runtimeIsLan: boolean;
  expectedAddr: string | null;
  clampedByGuard: boolean;
  addrLabel: string;
  configSyncing: boolean;
  staleLanExposure: boolean;
  notListening: boolean;
  firewallWarn: boolean;
  stateKind: MixedInboundStateKind;
  stateLabelKey: TranslationKey;
  stateTone: MixedInboundTone;
  iconTone: MixedInboundTone;
}

export function resolveLanGuardReasonKey(
  reason: LanGuardReason | null | undefined,
): TranslationKey {
  switch (reason) {
    case "public_network":
      return "automation.lanGuardReasonShortPublic";
    case "category_unavailable":
      return "automation.lanGuardReasonShortUnavailable";
    case "untrusted_network":
      return "automation.lanGuardReasonShortUntrusted";
    default:
      return "automation.lanGuardReasonShortInitializing";
  }
}

export function computeMainMixedInboundState(params: {
  serviceOffline: boolean;
  mihomo?: MihomoStatus | null;
}): MainMixedInboundState {
  const { serviceOffline, mihomo } = params;
  const enabled = Boolean(mihomo?.config.mixed_port_enabled);
  const port = mihomo?.config.mixed_port ?? 7897;
  const allowLan = Boolean(mihomo?.config.mixed_allow_lan);
  const coreRunning = Boolean(!serviceOffline && mihomo && mihomo.running);
  const lanGuardActive = Boolean(coreRunning && mihomo?.lan_guard_active);
  const lanGuardReason = mihomo?.lan_guard_reason ?? null;
  const lanGuardReasonKey = resolveLanGuardReasonKey(lanGuardReason);

  const runtimeActivePort =
    coreRunning && (mihomo?.mixed_port ?? 0) > 0
      ? (mihomo?.mixed_port ?? null)
      : null;
  const runtimePort = runtimeActivePort ?? port;
  const runtimeListening = runtimeActivePort !== null;
  const configuredHost = allowLan && !lanGuardActive ? "0.0.0.0" : "127.0.0.1";
  const runtimeAddr = runtimeListening
    ? mihomo?.mixed_listen_addr?.trim() ||
      `${configuredHost}:${runtimeActivePort}`
    : null;
  const runtimeIsLan = Boolean(runtimeAddr?.startsWith("0.0.0.0:"));
  const expectedAddr = enabled ? `${configuredHost}:${port}` : null;
  const clampedByGuard = Boolean(
    runtimeListening && allowLan && lanGuardActive && !runtimeIsLan,
  );
  const addrLabel = runtimeAddr ?? `${configuredHost}:${port}`;

  const configSyncing = Boolean(
    runtimeListening && (!enabled || runtimeAddr !== expectedAddr),
  );
  const staleLanExposure = Boolean(
    configSyncing &&
      runtimeIsLan &&
      (!enabled || !allowLan || lanGuardActive),
  );
  const notListening = Boolean(coreRunning && enabled && !runtimeListening);
  const firewallWarn = Boolean(
    coreRunning &&
      enabled &&
      allowLan &&
      !lanGuardActive &&
      !configSyncing &&
      !notListening &&
      mihomo?.mixed_firewall_rule_synced === false,
  );

  const stateKind: MixedInboundStateKind = configSyncing
    ? "drift"
    : notListening
      ? "not_listening"
      : !enabled
        ? "disabled"
        : coreRunning
          ? "listening"
          : "core_stopped";

  const stateLabelKey: TranslationKey =
    stateKind === "drift"
      ? "rules.mixedStateDriftListening"
      : stateKind === "not_listening"
        ? "rules.mixedStateNotListening"
        : stateKind === "disabled"
          ? "rules.mixedStateDisabled"
          : stateKind === "listening"
            ? "rules.mixedStateEnabled"
            : "rules.mixedStateCoreStopped";

  const stateTone: MixedInboundTone = staleLanExposure
    ? "danger"
    : stateKind === "drift" ||
        stateKind === "not_listening" ||
        stateKind === "core_stopped"
      ? "warn"
      : stateKind === "disabled"
        ? "neutral"
        : "accent";

  const iconTone: MixedInboundTone = staleLanExposure
    ? "danger"
    : configSyncing ||
        notListening ||
        firewallWarn ||
        clampedByGuard ||
        (enabled && !coreRunning)
      ? "warn"
      : enabled
        ? "accent"
        : "neutral";

  return {
    enabled,
    port,
    allowLan,
    coreRunning,
    lanGuardActive,
    lanGuardReason,
    lanGuardReasonKey,
    runtimeActivePort,
    runtimePort,
    runtimeListening,
    runtimeAddr,
    runtimeIsLan,
    expectedAddr,
    clampedByGuard,
    addrLabel,
    configSyncing,
    staleLanExposure,
    notListening,
    firewallWarn,
    stateKind,
    stateLabelKey,
    stateTone,
    iconTone,
  };
}
