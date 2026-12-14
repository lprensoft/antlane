import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type Dispatch,
  type FormEvent,
  type SetStateAction,
} from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import {
  createProviderUpdateQueue,
  formatExpireDate,
  formatProviderUpdatedAt,
  formatTrafficBytes,
  isInlineProviderVehicle,
  type ProviderQueueSnapshot,
  type ProviderUpdateQueue,
  type ProviderUpdateScope,
} from "../providerHelpers";
import {
  BUILTIN_MIHOMO_PROXY_ID,
  customProxyMihomoName,
  parseCustomProxyMihomoName,
  type EngineStatus,
  type Locale,
  type MihomoConfig,
  type MihomoMode,
  type MihomoProxiesSnapshot,
  type MihomoProxyProviderInfo,
  type ProxyHealthStatus,
  type ProxyProtocol,
  type ProxyServerConfig,
} from "../types";
import {
  AlertIcon,
  EditIcon,
  InfoIcon,
  LayersIcon,
  PlusIcon,
  RefreshIcon,
  ServerIcon,
  TrashIcon,
  ZapIcon,
} from "../components/Icons";
import { MihomoProxiesPanel } from "../components/MihomoProxiesPanel";
import {
  Badge,
  Banner,
  Button,
  CustomSelect,
  EmptyState,
  PageHeader,
  SearchInput,
  SettingGroup,
  SettingRow,
  SubTabBar,
  ToggleSwitch,
} from "../components/ui";

export type ProxySubTab = "mihomo" | "providers" | "external";

function isLoopbackHost(host: string): boolean {
  const cleaned = host.trim().replace(/^\[|\]$/g, "").toLowerCase();
  if (!cleaned) return false;
  if (cleaned === "localhost" || cleaned.endsWith(".localhost")) return true;
  if (cleaned === "::1") return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(cleaned);
}

interface ProxiesPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  adminUnavailable: boolean;
  proxySubTab: ProxySubTab;
  onSubTabChange: (tab: ProxySubTab) => void;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  mihomoProxiesLoading: boolean;
  proxyProviders: MihomoProxyProviderInfo[] | null;
  proxyProvidersLoading: boolean;
  proxyGroupsDefaultCollapsed: boolean;
  proxyGroupCollapseOverrides: Record<string, boolean>;
  onChangeProxyGroupCollapseOverrides: Dispatch<
    SetStateAction<Record<string, boolean>>
  >;
  locale: Locale;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshMihomoProxies: (silent?: boolean) => Promise<void>;
  onRefreshProxyProviders: (silent?: boolean) => Promise<void>;
  onSaveMihomoPatch: (patch: Partial<MihomoConfig>) => Promise<boolean>;
  onSetMihomoMode: (mode: MihomoMode) => Promise<void>;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onProxyMutated?: () => void;
  onGoProfiles: () => void;
  onScrollTop: () => void;
  onError: (msg: string | null) => void;
}

export function ProxiesPage({
  status,
  serviceOffline,
  adminUnavailable,
  proxySubTab,
  onSubTabChange,
  mihomoProxiesSnap,
  mihomoProxiesLoading,
  proxyProviders,
  proxyProvidersLoading,
  proxyGroupsDefaultCollapsed,
  proxyGroupCollapseOverrides,
  onChangeProxyGroupCollapseOverrides,
  locale,
  t,
  onRefreshMihomoProxies,
  onRefreshProxyProviders,
  onSaveMihomoPatch,
  onSetMihomoMode,
  onRefreshStatus,
  onProxyMutated,
  onGoProfiles,
  onScrollTop,
  onError,
}: ProxiesPageProps) {
  const [showProxyForm, setShowProxyForm] = useState(false);
  const [proxyId, setProxyId] = useState<string>(() => crypto.randomUUID());
  const [editingProxy, setEditingProxy] = useState(false);
  const [proxyName, setProxyName] = useState(() => t("proxies.defaultName"));
  const [proxyProto, setProxyProto] = useState<ProxyProtocol>("socks5");
  const [proxyHost, setProxyHost] = useState("");
  const [proxyPort, setProxyPort] = useState("1080");
  const [proxyUser, setProxyUser] = useState("");
  const [proxyPass, setProxyPass] = useState("");
  const [proxyUdp, setProxyUdp] = useState(true);
  const [proxyTls, setProxyTls] = useState(false);
  const [proxyTlsSni, setProxyTlsSni] = useState("");
  const [proxyProbeTarget, setProxyProbeTarget] = useState("");
  const [probeResult, setProbeResult] = useState<ProxyHealthStatus | null>(null);
  const [testingRowIds, setTestingRowIds] = useState<Record<string, boolean>>({});
  const [rowTestResults, setRowTestResults] = useState<
    Record<string, { latencyMs?: number | null; error?: string | null }>
  >({});
  const [providerSearch, setProviderSearch] = useState("");
  const [providerQueueState, setProviderQueueState] =
    useState<ProviderQueueSnapshot>({
      updatingNames: {},
      updatingAll: false,
      hasAnyUpdating: false,
      errors: {},
    });

  const proxies = status?.config.proxies ?? [];
  const proxyEditorOpen = showProxyForm || editingProxy;
  const mihomoRunning = Boolean(!serviceOffline && status?.mihomo?.running);
  const providerScope = useMemo<ProviderUpdateScope>(
    () => ({
      profileId: status?.mihomo?.active_profile_id ?? null,
      templateId: status?.mihomo?.active_routing_template_id ?? null,
      profileUpdatedAtMs: status?.mihomo?.active_profile_updated_at_ms ?? null,
      generation: status?.mihomo?.runtime_config_generation ?? null,
      running: mihomoRunning,
    }),
    [
      status?.mihomo?.active_profile_id,
      status?.mihomo?.active_routing_template_id,
      status?.mihomo?.active_profile_updated_at_ms,
      status?.mihomo?.runtime_config_generation,
      mihomoRunning,
    ],
  );
  const proxyCallbacksRef = useRef({
    onProxyMutated,
    onRefreshProxyProviders,
    onRefreshMihomoProxies,
    onRefreshStatus,
  });
  proxyCallbacksRef.current = {
    onProxyMutated,
    onRefreshProxyProviders,
    onRefreshMihomoProxies,
    onRefreshStatus,
  };
  const providerQueueRef = useRef<ProviderUpdateQueue | null>(null);
  if (!providerQueueRef.current) {
    providerQueueRef.current = createProviderUpdateQueue({
      initialScope: providerScope,
      updateProvider: (name, scope) =>
        api.updateMihomoProxyProvider(name, scope),
      onStateChange: setProviderQueueState,
      onSettled: async () => {
        proxyCallbacksRef.current.onProxyMutated?.();
        await Promise.all([
          proxyCallbacksRef.current.onRefreshProxyProviders(true),
          proxyCallbacksRef.current.onRefreshMihomoProxies(true),
          proxyCallbacksRef.current.onRefreshStatus(true),
        ]);
      },
    });
  }
  useEffect(() => {
    providerQueueRef.current?.syncScope(providerScope);
  }, [providerScope]);

  const updatingProviders = providerQueueState.updatingNames;
  const updatingAllProviders = providerQueueState.updatingAll;
  const hasAnyProviderUpdating = providerQueueState.hasAnyUpdating;
  const providerErrors = providerQueueState.errors;

  const filteredProxyProviders = useMemo(() => {
    const items = proxyProviders ?? [];
    const q = providerSearch.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (item) =>
        item.name.toLowerCase().includes(q) ||
        item.vehicle_type.toLowerCase().includes(q),
    );
  }, [proxyProviders, providerSearch]);
  const updatableProxyProviderNames = useMemo(
    () =>
      (proxyProviders ?? [])
        .filter((p) => !isInlineProviderVehicle(p.vehicle_type))
        .map((p) => p.name),
    [proxyProviders],
  );

  const handleUpdateSingleProxyProvider = async (name: string) => {
    onError(null);
    providerQueueRef.current?.syncScope(providerScope);
    await providerQueueRef.current?.runSingle(name);
  };

  const handleUpdateAllProxyProviders = async () => {
    onError(null);
    providerQueueRef.current?.syncScope(providerScope);
    await providerQueueRef.current?.runAll(updatableProxyProviderNames);
  };
  const privilegedBoundProxyIds = useMemo(() => {
    const bound = new Set<string>();
    for (const id of status?.privileged_proxy_ids ?? []) {
      bound.add(id.toLowerCase());
    }
    for (const rule of status?.config.rules ?? []) {
      if (
        rule.action.type === "proxy" &&
        rule.action.proxy_id !== BUILTIN_MIHOMO_PROXY_ID
      ) {
        bound.add(rule.action.proxy_id.toLowerCase());
      }
      const mihomoCustomId = parseCustomProxyMihomoName(rule.mihomo_target);
      if (mihomoCustomId) {
        bound.add(mihomoCustomId.toLowerCase());
      }
    }
    const upd = status?.config.system_updater;
    if (upd?.fallback_proxy_id) {
      bound.add(upd.fallback_proxy_id.toLowerCase());
    }
    if (upd?.target_override) {
      const updTargetId = parseCustomProxyMihomoName(upd.target_override);
      if (updTargetId) {
        bound.add(updTargetId.toLowerCase());
      }
    }
    if (upd?.enabled) {
      if (status?.config.default_proxy_id) {
        const hasDefault = proxies.some(
          (p) => p.id === status.config.default_proxy_id,
        );
        if (hasDefault) {
          bound.add(status.config.default_proxy_id.toLowerCase());
        }
      }
      if (!upd.target_override?.trim()) {
        const activeFallback =
          (upd.fallback_proxy_id
            ? proxies.find((p) => p.id === upd.fallback_proxy_id)
            : undefined) ??
          (status?.config.default_proxy_id
            ? proxies.find((p) => p.id === status.config.default_proxy_id)
            : undefined) ??
          proxies[0];
        if (activeFallback) {
          bound.add(activeFallback.id.toLowerCase());
        }
      }
    }
    return bound;
  }, [
    status?.privileged_proxy_ids,
    status?.config.rules,
    status?.config.system_updater,
    status?.config.default_proxy_id,
    proxies,
  ]);

  const resetProxyForm = () => {
    setProxyId(crypto.randomUUID());
    setEditingProxy(false);
    setProxyName(t("proxies.defaultName"));
    setProxyProto("socks5");
    setProxyHost("");
    setProxyPort("1080");
    setProxyUser("");
    setProxyPass("");
    setProxyUdp(true);
    setProxyTls(false);
    setProxyTlsSni("");
    setProxyProbeTarget("");
    setProbeResult(null);
  };

  const clearMaskedPasswordOnIdentityChange = () => {
    if (editingProxy && proxyPass === "********") {
      setProxyPass("");
    }
  };

  const clearMaskedCredentialsOnIdentityChange = () => {
    if (editingProxy && proxyUser === "********") {
      setProxyUser("");
    }
    if (editingProxy && proxyPass === "********") {
      setProxyPass("");
    }
  };

  const buildProxyPayload = (portNum: number, nameFallback: string): ProxyServerConfig => ({
    id: proxyId,
    name: proxyName.trim() || nameFallback,
    protocol: proxyProto,
    host: proxyHost.trim(),
    port: portNum,
    username: proxyUser.trim() || null,
    password: proxyPass || null,
    udp_enabled: proxyProto === "socks5" ? proxyUdp : false,
    probe_target: proxyProto === "http" ? (proxyProbeTarget.trim() || null) : null,
    tls: proxyTls,
    tls_server_name: proxyProto === "http" && proxyTls ? (proxyTlsSni.trim() || null) : null,
  });

  const handleSaveProxy = async (e: FormEvent) => {
    e.preventDefault();
    onError(null);
    const portNum = Number(proxyPort.trim());
    if (!proxyHost.trim()) {
      onError(t("proxies.errMissingHost"));
      return;
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      onError(t("proxies.errInvalidPort"));
      return;
    }
    const proxy = buildProxyPayload(portNum, `${proxyHost.trim()}:${portNum}`);
    try {
      await api.saveProxy(proxy);
      onProxyMutated?.();
      setRowTestResults((prev) => {
        const next = { ...prev };
        delete next[proxy.id];
        return next;
      });
      resetProxyForm();
      setShowProxyForm(false);
      await onRefreshStatus();
      if (status?.mihomo?.running) {
        await onRefreshMihomoProxies(true);
      }
    } catch (err) {
      onError(String(err));
    }
  };

  const handleEditProxy = (proxy: ProxyServerConfig) => {
    setProxyId(proxy.id);
    setEditingProxy(true);
    setShowProxyForm(true);
    setProxyName(proxy.name);
    setProxyProto(proxy.protocol);
    setProxyHost(proxy.host);
    setProxyPort(String(proxy.port));
    setProxyUser(proxy.username ?? "");
    setProxyPass(proxy.password ?? "");
    setProxyUdp(proxy.udp_enabled);
    setProxyTls(Boolean(proxy.tls));
    setProxyTlsSni(proxy.tls_server_name ?? "");
    setProxyProbeTarget(proxy.probe_target ?? "");
    setProbeResult(null);
    onScrollTop();
  };

  const handleTestProxy = async () => {
    onError(null);
    const portNum = Number(proxyPort.trim());
    if (!proxyHost.trim()) {
      onError(t("proxies.errMissingHost"));
      return;
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      onError(t("proxies.errInvalidPort"));
      return;
    }
    const proxy = buildProxyPayload(portNum, proxyName);
    try {
      const res = await api.testProxy(proxy);
      setProbeResult(res);
    } catch (err) {
      onError(String(err));
    }
  };

  const handleTestRowProxy = async (proxy: ProxyServerConfig) => {
    if (testingRowIds[proxy.id]) return;
    onError(null);
    setTestingRowIds((prev) => ({ ...prev, [proxy.id]: true }));
    try {
      const hasCustomHttpProbe =
        proxy.protocol === "http" && Boolean(proxy.probe_target?.trim());
      if (mihomoRunning && !hasCustomHttpProbe) {
        const res = await api.testMihomoProxyDelay(customProxyMihomoName(proxy.id));
        if (res.delay_ms != null && res.delay_ms >= 0) {
          setRowTestResults((prev) => ({
            ...prev,
            [proxy.id]: { latencyMs: res.delay_ms, error: null },
          }));
        } else {
          setRowTestResults((prev) => ({
            ...prev,
            [proxy.id]: {
              latencyMs: null,
              error: res.error ?? t("proxies.unreachable"),
            },
          }));
        }
      } else {
        const res = await api.testProxy(proxy);
        setRowTestResults((prev) => ({
          ...prev,
          [proxy.id]: res.healthy
            ? { latencyMs: res.latency_ms ?? 0, error: null }
            : { latencyMs: null, error: res.last_error ?? t("proxies.unreachable") },
        }));
      }
    } catch (err) {
      setRowTestResults((prev) => ({
        ...prev,
        [proxy.id]: { latencyMs: null, error: String(err) },
      }));
    } finally {
      setTestingRowIds((prev) => ({ ...prev, [proxy.id]: false }));
    }
  };

  return (
    <>
      <PageHeader
        title={t("proxies.title")}
        actions={
          proxySubTab === "external" ? (
            <Button
              variant="primary"
              disabled={serviceOffline}
              onClick={() => {
                if (proxyEditorOpen && !editingProxy) {
                  setShowProxyForm(false);
                } else {
                  resetProxyForm();
                  setShowProxyForm(true);
                  onScrollTop();
                }
              }}
            >
              <PlusIcon />
              <span>
                {proxyEditorOpen && !editingProxy
                  ? t("proxies.collapseForm")
                  : t("proxies.addProxy")}
              </span>
            </Button>
          ) : undefined
        }
      />

      <SubTabBar<ProxySubTab>
        value={proxySubTab}
        onChange={onSubTabChange}
        tabs={[
          { value: "mihomo", label: t("proxies.tabMihomo") },
          {
            value: "providers",
            label:
              mihomoRunning && proxyProviders !== null
                ? t("proxies.tabProviders", { count: proxyProviders.length })
                : t("proxies.tabProvidersEmpty"),
          },
          {
            value: "external",
            label: t("proxies.tabExternal", { count: proxies.length }),
          },
        ]}
      />

      {proxySubTab === "mihomo" && (
        <MihomoProxiesPanel
          mihomoStatus={status?.mihomo}
          snapshot={mihomoProxiesSnap}
          customProxies={proxies}
          loading={mihomoProxiesLoading}
          serviceOffline={serviceOffline}
          adminUnavailable={adminUnavailable}
          defaultCollapsed={proxyGroupsDefaultCollapsed}
          collapseOverrides={proxyGroupCollapseOverrides}
          onChangeCollapseOverrides={onChangeProxyGroupCollapseOverrides}
          t={t}
          onRefreshSnapshot={() => onRefreshMihomoProxies(false)}
          onRefreshStatus={onRefreshStatus}
          onEnableMihomo={async (patch) => {
            await onSaveMihomoPatch(patch);
          }}
          onSetMode={onSetMihomoMode}
          onGoProfiles={onGoProfiles}
          onError={onError}
        />
      )}

      {proxySubTab === "providers" && (
        <>
          {serviceOffline || !mihomoRunning ? (
            <EmptyState
              card
              title={t("mihomoProxies.disabledTitle")}
              description={t("providers.proxyCoreDisabledDesc")}
              actions={
                <>
                  {!serviceOffline && !status?.mihomo?.enabled && (
                    <Button
                      variant="primary"
                      disabled={adminUnavailable}
                      title={
                        adminUnavailable
                          ? t("mihomoProxies.enableCoreAdminTip")
                          : undefined
                      }
                      onClick={() => void onSaveMihomoPatch({ enabled: true })}
                    >
                      {t("mihomoProxies.enableCoreBtn")}
                    </Button>
                  )}
                  <Button onClick={onGoProfiles}>
                    {t("mihomoProxies.goProfilesBtn")}
                  </Button>
                </>
              }
            />
          ) : (
            <>
              <div className="providers-toolbar">
                <SearchInput
                  size="sm"
                  className="mihomo-search-box"
                  value={providerSearch}
                  onChange={setProviderSearch}
                  placeholder={t("providers.proxySearchPlaceholder")}
                />
                <div className="providers-toolbar-actions">
                  <Button
                    size="sm"
                    disabled={proxyProvidersLoading || hasAnyProviderUpdating}
                    onClick={() => void onRefreshProxyProviders(false)}
                  >
                    <RefreshIcon />
                    <span>{t("providers.refreshListBtn")}</span>
                  </Button>
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={
                      hasAnyProviderUpdating ||
                      updatableProxyProviderNames.length === 0
                    }
                    onClick={() => void handleUpdateAllProxyProviders()}
                  >
                    <RefreshIcon
                      className={updatingAllProviders ? "spin" : undefined}
                    />
                    <span>
                      {updatingAllProviders
                        ? t("providers.updatingBtn")
                        : t("providers.updateAllBtn")}
                    </span>
                  </Button>
                </div>
              </div>

              <SettingGroup
                title={t("providers.proxyListTitle", {
                  count: filteredProxyProviders.length,
                })}
              >
                {(proxyProviders?.length ?? 0) === 0 ? (
                  <EmptyState
                    icon={<LayersIcon width={28} height={28} />}
                    title={t("providers.proxyEmptyTitle")}
                    description={t("providers.proxyEmptyDesc")}
                  />
                ) : filteredProxyProviders.length === 0 ? (
                  <EmptyState
                    title={t("providers.noSearchMatchTitle")}
                    description={t("providers.noSearchMatchDesc")}
                  />
                ) : (
                  filteredProxyProviders.map((prov) => {
                    const isInline = isInlineProviderVehicle(prov.vehicle_type);
                    const isUpdating = Boolean(updatingProviders[prov.name]);
                    const err = providerErrors[prov.name];
                    const updatedStr = formatProviderUpdatedAt(
                      prov.updated_at,
                      locale,
                      t("providers.neverUpdated"),
                    );
                    const subInfo = prov.subscription_info;
                    const usedBytes =
                      (subInfo?.upload ?? 0) + (subInfo?.download ?? 0);
                    const totalBytes = subInfo?.total ?? null;
                    const expireSecs = subInfo?.expire ?? null;

                    return (
                      <SettingRow
                        key={prov.name}
                        icon={<LayersIcon />}
                        iconTone={err ? "danger" : "accent"}
                        title={
                          <>
                            <span>{prov.name}</span>
                            <Badge tone="neutral" mono>
                              {prov.vehicle_type}
                            </Badge>
                            <Badge tone="info">
                              {t("mihomoProxies.nodeCount", {
                                count: prov.proxy_count,
                              })}
                            </Badge>
                          </>
                        }
                        description={
                          <span className="mono">
                            {t("providers.updatedAt", { time: updatedStr })}
                            {totalBytes && totalBytes > 0
                              ? ` · ${t("profiles.quotaUsed", {
                                  used: formatTrafficBytes(usedBytes),
                                  total: formatTrafficBytes(totalBytes),
                                })}`
                              : ""}
                            {expireSecs && expireSecs > 0
                              ? ` · ${t("profiles.expireLabel", {
                                  date: formatExpireDate(expireSecs, locale),
                                })}`
                              : ""}
                          </span>
                        }
                        control={
                          <>
                            {err && (
                              <span
                                className="badge err selectable"
                                title={err}
                              >
                                {t("providers.updateFailedBadge")}
                              </span>
                            )}
                            <Button
                              size="sm"
                              disabled={
                                isInline || isUpdating || hasAnyProviderUpdating
                              }
                              title={
                                isInline
                                  ? t("providers.inlineNotUpdatableTip")
                                  : err ?? t("providers.updateBtn")
                              }
                              onClick={() =>
                                void handleUpdateSingleProxyProvider(prov.name)
                              }
                            >
                              <RefreshIcon
                                className={isUpdating ? "spin" : undefined}
                              />
                              <span>
                                {isUpdating
                                  ? t("providers.updatingBtn")
                                  : t("providers.updateBtn")}
                              </span>
                            </Button>
                          </>
                        }
                      />
                    );
                  })
                )}
              </SettingGroup>
            </>
          )}
        </>
      )}

      {proxySubTab === "external" && (
        <>
          {!serviceOffline && status?.mihomo && !status.mihomo.running && (
            <Banner
              tone="warn"
              icon={<AlertIcon />}
              title={t("proxies.coreStoppedTitle")}
              description={t("proxies.coreStoppedHint")}
              actions={
                !status.mihomo.enabled ? (
                  <Button
                    variant="primary"
                    size="sm"
                    disabled={adminUnavailable}
                    title={adminUnavailable ? t("mihomoProxies.enableCoreAdminTip") : undefined}
                    onClick={() => void onSaveMihomoPatch({ enabled: true })}
                  >
                    {t("mihomoProxies.enableCoreBtn")}
                  </Button>
                ) : undefined
              }
            />
          )}

          {proxyEditorOpen && (
            <form className="form-card" onSubmit={(e) => void handleSaveProxy(e)}>
              <div className="form-card-header">
                <h2 className="form-card-title">
                  {editingProxy
                    ? t("proxies.formEditTitle")
                    : t("proxies.formCreateTitle")}
                </h2>
                <Button
                  size="sm"
                  onClick={() => {
                    resetProxyForm();
                    setShowProxyForm(false);
                  }}
                >
                  {t("common.cancel")}
                </Button>
              </div>

              <div className="form-grid">
                <div className="field">
                  <label>{t("proxies.nameLabel")}</label>
                  <input
                    className="input"
                    type="text"
                    value={proxyName}
                    onChange={(e) => setProxyName(e.target.value)}
                  />
                </div>

                <div className="field">
                  <label>{t("proxies.protoLabel")}</label>
                  <CustomSelect<ProxyProtocol>
                    fullWidth
                    value={proxyProto}
                    onChange={(next) => {
                      clearMaskedCredentialsOnIdentityChange();
                      setProxyProto(next);
                    }}
                    options={[
                      { value: "socks5", label: t("proxies.protoSocks5") },
                      { value: "http", label: t("proxies.protoHttp") },
                    ]}
                  />
                </div>

                <div className="field">
                  <label>{t("proxies.hostLabel")}</label>
                  <input
                    className="input mono"
                    type="text"
                    placeholder="1.2.3.4 / proxy.example.com"
                    value={proxyHost}
                    onChange={(e) => {
                      clearMaskedCredentialsOnIdentityChange();
                      setProxyHost(e.target.value);
                    }}
                  />
                </div>

                <div className="field">
                  <label>{t("proxies.portLabel")}</label>
                  <input
                    className="input mono"
                    type="number"
                    min={1}
                    max={65535}
                    value={proxyPort}
                    onChange={(e) => {
                      clearMaskedCredentialsOnIdentityChange();
                      setProxyPort(e.target.value);
                    }}
                  />
                </div>

                <div className="field">
                  <label>{t("proxies.userLabel")}</label>
                  <input
                    className="input"
                    type="text"
                    value={proxyUser}
                    onChange={(e) => {
                      clearMaskedPasswordOnIdentityChange();
                      setProxyUser(e.target.value);
                    }}
                  />
                </div>

                <div className="field">
                  <label>{t("proxies.passLabel")}</label>
                  <input
                    className="input"
                    type="password"
                    value={proxyPass}
                    onChange={(e) => setProxyPass(e.target.value)}
                  />
                </div>
              </div>

              <div className="form-toggles">
                <SettingRow
                  icon={<ServerIcon />}
                  iconTone="info"
                  title={t("proxies.tlsTitle")}
                  description={t("proxies.tlsDesc")}
                  control={
                    <ToggleSwitch
                      checked={proxyTls}
                      onChange={(next) => {
                        clearMaskedCredentialsOnIdentityChange();
                        setProxyTls(next);
                      }}
                      ariaLabel={t("proxies.tlsAria")}
                    />
                  }
                />
                {proxyProto === "socks5" && (
                  <SettingRow
                    icon={<ServerIcon />}
                    iconTone="info"
                    title={t("proxies.udpTitle")}
                    description={t("proxies.udpDesc")}
                    control={
                      <ToggleSwitch
                        checked={proxyUdp}
                        onChange={setProxyUdp}
                        ariaLabel={t("proxies.udpAria")}
                      />
                    }
                  />
                )}
              </div>

              {proxyTls && proxyProto === "http" && (
                <div className="field">
                  <label>{t("proxies.tlsSniLabel")}</label>
                  <input
                    className="input mono"
                    type="text"
                    placeholder={proxyHost.trim() || "proxy.example.com"}
                    value={proxyTlsSni}
                    onChange={(e) => {
                      clearMaskedCredentialsOnIdentityChange();
                      setProxyTlsSni(e.target.value);
                    }}
                  />
                  <div className="inline-hint">{t("proxies.tlsSniHint")}</div>
                </div>
              )}

              {proxyTls && proxyProto === "socks5" && (
                <div className="inline-hint">{t("proxies.socksTlsHint")}</div>
              )}

              {proxyProto === "http" && (
                <div className="field">
                  <label>{t("proxies.probeTargetLabel")}</label>
                  <input
                    className="input mono"
                    type="text"
                    placeholder="cp.cloudflare.com:443"
                    value={proxyProbeTarget}
                    onChange={(e) => setProxyProbeTarget(e.target.value)}
                  />
                  <div className="inline-hint">{t("proxies.probeTargetHint")}</div>
                </div>
              )}

              {!proxyTls &&
                proxyHost.trim() !== "" &&
                !isLoopbackHost(proxyHost) &&
                (proxyUser.trim() !== "" || proxyPass !== "") && (
                  <div className="inline-hint warn">{t("proxies.plaintextAuthWarn")}</div>
                )}

              {isLoopbackHost(proxyHost) && (
                <div className="inline-hint warn">{t("proxies.loopbackWarn")}</div>
              )}

              {probeResult && (
                <div
                  className={`inline-hint ${probeResult.healthy ? "" : "warn"} mono`}
                >
                  {probeResult.healthy
                    ? t("proxies.probeOk", { ms: probeResult.latency_ms ?? 0 })
                    : t("proxies.probeFail", {
                        err: probeResult.last_error ?? t("proxies.unreachable"),
                      })}
                </div>
              )}

              <div className="form-footer">
                <Button onClick={() => void handleTestProxy()}>
                  {t("proxies.testBtn")}
                </Button>
                <Button type="submit" variant="primary">
                  {t("proxies.saveBtn")}
                </Button>
              </div>
            </form>
          )}

          <div className="inline-hint" style={{ marginTop: 0, marginBottom: 12, display: "flex", alignItems: "center", gap: 8 }}>
            <InfoIcon width={15} height={15} />
            <span>{t("proxies.customManagedHint")}</span>
          </div>

          <SettingGroup title={t("proxies.listTitle", { count: proxies.length })}>
            {proxies.length === 0 ? (
              <EmptyState
                description={t("proxies.emptyText")}
                actions={
                  !proxyEditorOpen ? (
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => {
                        resetProxyForm();
                        setShowProxyForm(true);
                        onScrollTop();
                      }}
                    >
                      <PlusIcon />
                      <span>{t("proxies.addFirst")}</span>
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              proxies.map((p) => {
                const mihomoName = customProxyMihomoName(p.id);
                const rowTest = rowTestResults[p.id];
                const snapDelay = mihomoRunning
                  ? (mihomoProxiesSnap?.nodes[mihomoName]?.delay_ms ?? null)
                  : null;
                const effectiveLatency =
                  rowTest?.latencyMs != null && rowTest.latencyMs >= 0
                    ? rowTest.latencyMs
                    : snapDelay != null && snapDelay > 0
                      ? snapDelay
                      : null;
                const hasTestError = Boolean(rowTest?.error);
                const isTestingRow = Boolean(testingRowIds[p.id]);
                const isRuleBound = privilegedBoundProxyIds.has(p.id.toLowerCase());
                const mutateLocked = serviceOffline || (adminUnavailable && isRuleBound);
                const mutateLockTip =
                  adminUnavailable && isRuleBound
                    ? t("proxies.boundToRuleAdminTip")
                    : undefined;
                const iconTone = hasTestError
                  ? "danger"
                  : effectiveLatency != null || mihomoRunning
                    ? "accent"
                    : "neutral";
                return (
                  <SettingRow
                    key={p.id}
                    icon={<ServerIcon />}
                    iconTone={iconTone}
                    title={
                      <>
                        <span>{p.name}</span>
                        <Badge tone="info">{p.protocol.toUpperCase()}</Badge>
                        {p.tls && <Badge tone="info">{t("proxies.tlsBadge")}</Badge>}
                        {p.protocol === "socks5" && (
                          <Badge tone="neutral">
                            {p.udp_enabled ? t("proxies.udpOn") : t("proxies.tcpOnly")}
                          </Badge>
                        )}
                        {isRuleBound && (
                          <Badge tone="warn">{t("proxies.boundToRuleBadge")}</Badge>
                        )}
                      </>
                    }
                    description={
                      <span className="mono">
                        {p.host}:{p.port}
                        {p.protocol === "http" && p.tls && p.tls_server_name
                          ? ` · SNI: ${p.tls_server_name}`
                          : ""}
                        {p.username
                          ? p.username === "********"
                            ? ` · ${t("proxies.authConfigured")}`
                            : ` · user: ${p.username}`
                          : ""}
                      </span>
                    }
                    control={
                      <>
                        {hasTestError ? (
                          <span className="badge err selectable">
                            {t("proxies.offline", {
                              err: rowTest?.error ?? t("proxies.unreachable"),
                            })}
                          </span>
                        ) : effectiveLatency != null ? (
                          <span className="badge ok">
                            {t("proxies.online", { ms: effectiveLatency })}
                          </span>
                        ) : mihomoRunning ? (
                          <Badge tone="accent">{t("proxies.inCoreBadge")}</Badge>
                        ) : (
                          <Badge tone="neutral">{t("proxies.coreStoppedBadge")}</Badge>
                        )}
                        <Button
                          size="sm"
                          iconOnly
                          disabled={serviceOffline || isTestingRow}
                          title={t("proxies.rowTestTitle")}
                          onClick={() => void handleTestRowProxy(p)}
                        >
                          <ZapIcon />
                        </Button>
                        <Button
                          size="sm"
                          iconOnly
                          disabled={mutateLocked}
                          title={mutateLockTip ?? t("proxies.editTitle")}
                          onClick={() => handleEditProxy(p)}
                        >
                          <EditIcon />
                        </Button>
                        <Button
                          variant="danger"
                          size="sm"
                          iconOnly
                          disabled={mutateLocked}
                          title={mutateLockTip ?? t("proxies.deleteTitle")}
                          onClick={async () => {
                            onError(null);
                            try {
                              await api.deleteProxy(p.id);
                              onProxyMutated?.();
                              setRowTestResults((prev) => {
                                const next = { ...prev };
                                delete next[p.id];
                                return next;
                              });
                              if (editingProxy && proxyId === p.id) {
                                resetProxyForm();
                                setShowProxyForm(false);
                              }
                              await onRefreshStatus();
                              if (status?.mihomo?.running) {
                                await onRefreshMihomoProxies(true);
                              }
                            } catch (err) {
                              onError(String(err));
                            }
                          }}
                        >
                          <TrashIcon />
                        </Button>
                      </>
                    }
                  />
                );
              })
            )}
          </SettingGroup>
        </>
      )}
    </>
  );
}
