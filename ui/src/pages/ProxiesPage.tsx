import { useState, type FormEvent } from "react";
import { api } from "../api";
import type { TranslationKey } from "../i18n";
import type {
  EngineStatus,
  MihomoConfig,
  MihomoMode,
  MihomoProxiesSnapshot,
  ProxyHealthStatus,
  ProxyProtocol,
  ProxyServerConfig,
} from "../types";
import { EditIcon, PlusIcon, ServerIcon, TrashIcon } from "../components/Icons";
import { MihomoProxiesPanel } from "../components/MihomoProxiesPanel";
import {
  Badge,
  Button,
  CustomSelect,
  EmptyState,
  PageHeader,
  SettingGroup,
  SettingRow,
  SubTabBar,
  ToggleSwitch,
} from "../components/ui";

export type ProxySubTab = "mihomo" | "external";

interface ProxiesPageProps {
  status: EngineStatus | null;
  serviceOffline: boolean;
  proxySubTab: ProxySubTab;
  onSubTabChange: (tab: ProxySubTab) => void;
  mihomoProxiesSnap: MihomoProxiesSnapshot | null;
  mihomoProxiesLoading: boolean;
  t: (key: TranslationKey, params?: Record<string, string | number>) => string;
  onRefreshMihomoProxies: (silent?: boolean) => Promise<void>;
  onSaveMihomoPatch: (patch: Partial<MihomoConfig>) => Promise<boolean>;
  onSetMihomoMode: (mode: MihomoMode) => Promise<void>;
  onRefreshStatus: (force?: boolean) => Promise<void>;
  onGoProfiles: () => void;
  onScrollTop: () => void;
  onError: (msg: string | null) => void;
}

export function ProxiesPage({
  status,
  serviceOffline,
  proxySubTab,
  onSubTabChange,
  mihomoProxiesSnap,
  mihomoProxiesLoading,
  t,
  onRefreshMihomoProxies,
  onSaveMihomoPatch,
  onSetMihomoMode,
  onRefreshStatus,
  onGoProfiles,
  onScrollTop,
  onError,
}: ProxiesPageProps) {
  const [showProxyForm, setShowProxyForm] = useState(false);
  const [proxyId, setProxyId] = useState<string>(() => crypto.randomUUID());
  const [editingProxy, setEditingProxy] = useState(false);
  const [proxyName, setProxyName] = useState(() => t("proxies.defaultName"));
  const [proxyProto, setProxyProto] = useState<ProxyProtocol>("socks5");
  const [proxyHost, setProxyHost] = useState("127.0.0.1");
  const [proxyPort, setProxyPort] = useState("7890");
  const [proxyUser, setProxyUser] = useState("");
  const [proxyPass, setProxyPass] = useState("");
  const [proxyUdp, setProxyUdp] = useState(true);
  const [proxyProbeTarget, setProxyProbeTarget] = useState("");
  const [probeResult, setProbeResult] = useState<ProxyHealthStatus | null>(null);

  const proxies = status?.config.proxies ?? [];
  const proxyEditorOpen = showProxyForm || editingProxy;

  const resetProxyForm = () => {
    setProxyId(crypto.randomUUID());
    setEditingProxy(false);
    setProxyName(t("proxies.defaultName"));
    setProxyProto("socks5");
    setProxyHost("127.0.0.1");
    setProxyPort("7890");
    setProxyUser("");
    setProxyPass("");
    setProxyUdp(true);
    setProxyProbeTarget("");
    setProbeResult(null);
  };

  const clearMaskedPasswordOnIdentityChange = () => {
    if (editingProxy && proxyPass === "********") {
      setProxyPass("");
    }
  };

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
    const proxy: ProxyServerConfig = {
      id: proxyId,
      name: proxyName.trim() || `${proxyHost}:${portNum}`,
      protocol: proxyProto,
      host: proxyHost.trim(),
      port: portNum,
      username: proxyUser.trim() || null,
      password: proxyPass || null,
      udp_enabled: proxyProto === "socks5" ? proxyUdp : false,
      probe_target: proxyProto === "http" ? (proxyProbeTarget.trim() || null) : null,
    };
    try {
      await api.saveProxy(proxy);
      resetProxyForm();
      setShowProxyForm(false);
      await onRefreshStatus();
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
    const proxy: ProxyServerConfig = {
      id: proxyId,
      name: proxyName,
      protocol: proxyProto,
      host: proxyHost.trim(),
      port: portNum,
      username: proxyUser.trim() || null,
      password: proxyPass || null,
      udp_enabled: proxyUdp,
      probe_target: proxyProto === "http" ? (proxyProbeTarget.trim() || null) : null,
    };
    try {
      const res = await api.testProxy(proxy);
      setProbeResult(res);
    } catch (err) {
      onError(String(err));
    }
  };

  return (
    <>
      <PageHeader
        title={t("proxies.title")}
        subtitle={t("proxies.subtitle")}
        actions={
          proxySubTab === "external" ? (
            <Button
              variant="primary"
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
            value: "external",
            label: t("proxies.tabExternal", { count: proxies.length }),
          },
        ]}
      />

      {proxySubTab === "mihomo" && (
        <MihomoProxiesPanel
          mihomoStatus={status?.mihomo}
          snapshot={mihomoProxiesSnap}
          loading={mihomoProxiesLoading}
          serviceOffline={serviceOffline}
          t={t}
          onRefreshSnapshot={() => onRefreshMihomoProxies(false)}
          onEnableMihomo={async (patch) => {
            await onSaveMihomoPatch(patch);
          }}
          onSetMode={onSetMihomoMode}
          onGoProfiles={onGoProfiles}
          onError={onError}
        />
      )}

      {proxySubTab === "external" && (
        <>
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
                      clearMaskedPasswordOnIdentityChange();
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
                    value={proxyHost}
                    onChange={(e) => {
                      clearMaskedPasswordOnIdentityChange();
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
                      clearMaskedPasswordOnIdentityChange();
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

              {proxyProto === "socks5" && (
                <div className="form-toggles">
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
                </div>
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
                const h = status?.upstream_health[p.id];
                return (
                  <SettingRow
                    key={p.id}
                    icon={<ServerIcon />}
                    iconTone={h ? (h.healthy ? "accent" : "danger") : "neutral"}
                    title={
                      <>
                        <span>{p.name}</span>
                        <Badge tone="info">{p.protocol.toUpperCase()}</Badge>
                        {p.protocol === "socks5" && (
                          <Badge tone="neutral">
                            {p.udp_enabled ? t("proxies.udpOn") : t("proxies.tcpOnly")}
                          </Badge>
                        )}
                      </>
                    }
                    description={
                      <span className="mono">
                        {p.host}:{p.port}
                        {p.username ? ` · user: ${p.username}` : ""}
                      </span>
                    }
                    control={
                      <>
                        {h ? (
                          <span
                            className={`badge ${h.healthy ? "ok" : "err selectable"}`}
                          >
                            {h.healthy
                              ? t("proxies.online", { ms: h.latency_ms ?? 0 })
                              : t("proxies.offline", {
                                  err: h.last_error ?? t("proxies.unreachable"),
                                })}
                          </span>
                        ) : (
                          <Badge tone="neutral">
                            {t("proxies.pendingProbe")}
                          </Badge>
                        )}
                        <Button
                          size="sm"
                          iconOnly
                          title={t("proxies.editTitle")}
                          onClick={() => handleEditProxy(p)}
                        >
                          <EditIcon />
                        </Button>
                        <Button
                          variant="danger"
                          size="sm"
                          iconOnly
                          title={t("proxies.deleteTitle")}
                          onClick={async () => {
                            onError(null);
                            try {
                              await api.deleteProxy(p.id);
                              if (editingProxy && proxyId === p.id) {
                                resetProxyForm();
                                setShowProxyForm(false);
                              }
                              await onRefreshStatus();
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
