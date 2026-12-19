/**
 * Overall protection posture shown by the app shell (ambient accent, sidebar
 * indicator) and the dashboard hero / lane map.
 *
 * - `ok`        engine running, driver loaded, outbound core healthy
 * - `locked`    engine running, built-in core unavailable, and Kill Switch
 *               protection is active (blocking controlled apps instead of leaking)
 * - `core_down` engine running, built-in core unavailable, and no Kill Switch
 *               protection is enabled
 * - `degraded`  engine running but the WinDivert driver is not loaded
 * - `paused`    engine master switch is off
 * - `offline`   background service not connected
 * - `starting`  background service is starting
 */
export type ProtectState =
  | "ok"
  | "locked"
  | "core_down"
  | "degraded"
  | "paused"
  | "offline"
  | "starting";

export interface ProtectStateInput {
  serviceOffline: boolean;
  isStartingService: boolean;
  engineEnabled: boolean;
  driverLoaded: boolean;
  coreEnabled: boolean;
  coreRunning: boolean;
  /** `undefined` when no health sample is available yet. */
  coreHealthy?: boolean;
  /** Whether any Kill Switch protection is active when the core goes down. */
  hasKillSwitchProtection?: boolean;
}

export function resolveProtectState(input: ProtectStateInput): ProtectState {
  if (input.serviceOffline) {
    return input.isStartingService ? "starting" : "offline";
  }
  if (!input.engineEnabled) {
    return "paused";
  }
  if (!input.driverLoaded) {
    return "degraded";
  }
  if (
    input.coreEnabled &&
    (!input.coreRunning || input.coreHealthy === false)
  ) {
    return input.hasKillSwitchProtection ? "locked" : "core_down";
  }
  return "ok";
}

/** Whether lanes should animate (traffic can actually flow through Antlane). */
export function isProtectStateLive(state: ProtectState): boolean {
  return state === "ok" || state === "locked";
}
