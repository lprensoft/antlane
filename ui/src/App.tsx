import { useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api } from "./api";
import type {
  AppRule,
  BackendStartupStatus,
  ConnectionEvent,
  EngineStatus,
  MatchMode,
  ProxyHealthStatus,
  ProxyProtocol,
  ProxyServerConfig,
  RuleAction,
} from "./types";

type Tab = "rules" | "proxies" | "connections";

const PRESETS: { label: string; name: string; mode: MatchMode; pattern: string }[] = [
  { label: "Cursor", name: "Cursor IDE", mode: "process_name", pattern: "cursor.exe" },
  { label: "Claude", name: "Claude Desktop", mode: "process_name", pattern: "claude.exe" },
  { label: "VS Code", name: "VS Code", mode: "process_name", pattern: "code.exe" },
  { label: "Curl", name: "curl CLI", mode: "process_name", pattern: "curl.exe" },
];

export default function App() {
  const [tab, setTab] = useState<Tab>("rules");
  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [serviceOffline, setServiceOffline] = useState(false);
  const [startupState, setStartupState] = useState<BackendStartupStatus | null>(null);
  const [events, setEvents] = useState<ConnectionEvent[]>([]);
  const [lastEventId, setLastEventId] = useState(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Rule form state
  const [ruleId, setRuleId] = useState<string>(() => crypto.randomUUID());
  const [editingRule, setEditingRule] = useState(false);
  const [ruleEnabled, setRuleEnabled] = useState(true);
  const [ruleName, setRuleName] = useState("");
  const [matchMode, setMatchMode] = useState<MatchMode>("executable_path");
  const [pattern, setPattern] = useState("");
  const [actionType, setActionType] = useState<"proxy" | "direct" | "block">("proxy");
  const [selectedProxyId, setSelectedProxyId] = useState("");
  const [includeChildren, setIncludeChildren] = useState(true);
  const [killSwitch, setKillSwitch] = useState(true);

  // Proxy form state
  const [proxyId, setProxyId] = useState<string>(() => crypto.randomUUID());
  const [editingProxy, setEditingProxy] = useState(false);
  const [proxyName, setProxyName] = useState("本地代理");
  const [proxyProto, setProxyProto] = useState<ProxyProtocol>("socks5");
  const [proxyHost, setProxyHost] = useState("127.0.0.1");
  const [proxyPort, setProxyPort] = useState(7890);
  const [proxyUser, setProxyUser] = useState("");
  const [proxyPass, setProxyPass] = useState("");
  const [proxyUdp, setProxyUdp] = useState(true);
  const [probeResult, setProbeResult] = useState<ProxyHealthStatus | null>(null);

  const resetRuleForm = () => {
    setRuleId(crypto.randomUUID());
    setEditingRule(false);
    setRuleEnabled(true);
    setRuleName("");
    setMatchMode("executable_path");
    setPattern("");
    setActionType("proxy");
    setIncludeChildren(true);
    setKillSwitch(true);
  };

  const resetProxyForm = () => {
    setProxyId(crypto.randomUUID());
    setEditingProxy(false);
    setProxyName("本地代理");
    setProxyProto("socks5");
    setProxyHost("127.0.0.1");
    setProxyPort(7890);
    setProxyUser("");
    setProxyPass("");
    setProxyUdp(true);
    setProbeResult(null);
  };

  const refreshStatus = async () => {
    try {
      const s = await api.getStatus();
      setStatus(s);
      setServiceOffline(false);
      setStartupState((prev) =>
        prev?.phase === "running"
          ? prev
          : { seq: prev?.seq ?? 0, phase: "running", message: null },
      );
      setErrorMsg(null);
      if (!selectedProxyId && s.config.proxies.length > 0) {
        setSelectedProxyId(s.config.default_proxy_id || s.config.proxies[0].id);
      }
    } catch {
      setServiceOffline(true);
    }
  };

  useEffect(() => {
    refreshStatus();
    const timer = setInterval(refreshStatus, 2000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;

    const applyStartupState = (next: BackendStartupStatus) => {
      setStartupState((prev) => (prev && next.seq < prev.seq ? prev : next));
      if (next.phase === "running") {
        refreshStatus();
      }
    };

    listen<BackendStartupStatus>("service-startup-state", (ev) => {
      if (!active) return;
      applyStartupState(ev.payload);
    })
      .then((fn) => {
        if (active) {
          unlisten = fn;
          api
            .getStartupState()
            .then((snap) => {
              if (active) applyStartupState(snap);
            })
            .catch(() => {});
        } else {
          fn();
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      unlisten?.();
    };
  }, []);

  useEffect(() => {
    if (serviceOffline) return;
    let active = true;
    const poll = async () => {
      try {
        const items = await api.getRecentEvents(lastEventId, 200);
        if (active && items.length > 0) {
          setEvents((prev) => [...prev, ...items].slice(-400));
          setLastEventId(items[items.length - 1].id);
        }
      } catch {
        // ignore transient errors
      }
    };
    const t = setInterval(poll, 1000);
    return () => {
      active = false;
      clearInterval(t);
    };
  }, [serviceOffline, lastEventId]);

  const proxiesMap = useMemo(() => {
    const map = new Map<string, ProxyServerConfig>();
    for (const p of status?.config.proxies ?? []) {
      map.set(p.id, p);
    }
    return map;
  }, [status]);

  const handleToggleEngine = async () => {
    if (!status) return;
    try {
      await api.setEngineEnabled(!status.config.engine_enabled);
      await refreshStatus();
    } catch (e) {
      setErrorMsg(String(e));
    }
  };

  const handlePickExe = async () => {
    const path = await api.pickExecutable();
    if (path) {
      setMatchMode("executable_path");
      setPattern(path);
      if (!ruleName) {
        const file = path.split(/[/\\]/).pop() || "";
        setRuleName(file.replace(/\.exe$/i, ""));
      }
    }
  };

  const handlePickDir = async () => {
    const dir = await api.pickDirectory();
    if (dir) {
      setMatchMode("directory_prefix");
      setPattern(dir);
      if (!ruleName) {
        setRuleName(dir.split(/[/\\]/).filter(Boolean).pop() || "AppDir");
      }
    }
  };

  const handleSaveRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    if (!pattern.trim()) {
      setErrorMsg("请填写或选择目标程序路径 / 进程名");
      return;
    }
    let action: RuleAction;
    if (actionType === "proxy") {
      const pid = selectedProxyId || status?.config.proxies[0]?.id;
      if (!pid) {
        setErrorMsg("请先在「代理服务器」页面添加一个上游代理");
        return;
      }
      action = { type: "proxy", proxy_id: pid };
    } else if (actionType === "direct") {
      action = { type: "direct" };
    } else {
      action = { type: "block" };
    }

    const rule: AppRule = {
      id: ruleId,
      name: ruleName.trim() || pattern.trim(),
      enabled: editingRule ? ruleEnabled : true,
      match_mode: matchMode,
      pattern: pattern.trim(),
      include_children: includeChildren,
      kill_switch: actionType === "direct" ? false : killSwitch,
      action,
    };
    try {
      await api.saveRule(rule);
      resetRuleForm();
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleEditRule = (rule: AppRule) => {
    setRuleId(rule.id);
    setEditingRule(true);
    setRuleEnabled(rule.enabled);
    setRuleName(rule.name);
    setMatchMode(rule.match_mode);
    setPattern(rule.pattern);
    setIncludeChildren(rule.include_children);
    setKillSwitch(rule.kill_switch);
    if (rule.action.type === "proxy") {
      setActionType("proxy");
      setSelectedProxyId(rule.action.proxy_id);
    } else {
      setActionType(rule.action.type);
    }
  };

  const handleToggleRule = async (rule: AppRule) => {
    setErrorMsg(null);
    try {
      await api.saveRule({ ...rule, enabled: !rule.enabled });
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleDeleteRule = async (id: string) => {
    setErrorMsg(null);
    try {
      await api.deleteRule(id);
      if (editingRule && ruleId === id) {
        resetRuleForm();
      }
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleSaveProxy = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const portNum = Number(proxyPort);
    if (!proxyHost.trim()) {
      setErrorMsg("请填写代理服务器地址");
      return;
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setErrorMsg("代理端口必须是 1 到 65535 之间的整数");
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
    };
    try {
      await api.saveProxy(proxy);
      resetProxyForm();
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleEditProxy = (proxy: ProxyServerConfig) => {
    setProxyId(proxy.id);
    setEditingProxy(true);
    setProxyName(proxy.name);
    setProxyProto(proxy.protocol);
    setProxyHost(proxy.host);
    setProxyPort(proxy.port);
    setProxyUser(proxy.username ?? "");
    setProxyPass(proxy.password ?? "");
    setProxyUdp(proxy.udp_enabled);
    setProbeResult(null);
  };

  const handleTestProxy = async () => {
    setErrorMsg(null);
    const proxy: ProxyServerConfig = {
      id: proxyId,
      name: proxyName,
      protocol: proxyProto,
      host: proxyHost.trim(),
      port: Number(proxyPort),
      username: proxyUser.trim() || null,
      password: proxyPass || null,
      udp_enabled: proxyUdp,
    };
    try {
      const res = await api.testProxy(proxy);
      setProbeResult(res);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleEmergencyUnlock = async () => {
    try {
      await api.emergencyUnlock();
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleStartDaemon = async () => {
    setErrorMsg(null);
    try {
      await api.startDaemonElevated();
      await refreshStatus();
    } catch (err) {
      if (!serviceOffline) {
        setErrorMsg(String(err));
      }
    }
  };

  const handleInstallService = async () => {
    setErrorMsg(null);
    try {
      await api.installServiceElevated();
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const isStartingService =
    startupState?.phase === "checking" || startupState?.phase === "starting";

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-logo">AW</div>
          <div>
            <h1>AgentWall</h1>
            <span>Windows 按应用透明代理 · 子进程继承 · WFP 内核网络锁</span>
          </div>
        </div>

        <div className="status-pills">
          <span className={`pill ${serviceOffline ? "err" : "ok"}`}>
            {serviceOffline ? "守护引擎未连接" : "守护引擎运行中"}
          </span>
          {status && (
            <>
              <span className={`pill ${status.windivert_loaded ? "ok" : "warn"}`}>
                WinDivert {status.windivert_loaded ? "已挂载" : "未挂载"}
              </span>
              <span className={`pill ${status.wfp_active ? "ok" : "warn"}`}>
                WFP 网络锁: {status.persistent_kill_switch_rules} 条持久规则
              </span>
            </>
          )}
        </div>

        <div className="topbar-actions">
          {serviceOffline ? (
            <button
              className="primary"
              disabled={isStartingService}
              onClick={handleStartDaemon}
            >
              {isStartingService ? "正在启动守护引擎..." : "提权启动守护引擎"}
            </button>
          ) : (
            <button
              className={status?.config.engine_enabled ? "primary" : ""}
              onClick={handleToggleEngine}
            >
              {status?.config.engine_enabled ? "代理引擎: 已开启" : "代理引擎: 已暂停 (锁生效中)"}
            </button>
          )}
          <button className="danger" onClick={handleEmergencyUnlock}>
            紧急解除所有网络锁
          </button>
        </div>
      </header>

      <nav className="tabs">
        <button
          className={`tab ${tab === "rules" ? "active" : ""}`}
          onClick={() => setTab("rules")}
        >
          应用规则 ({status?.config.rules.length ?? 0})
        </button>
        <button
          className={`tab ${tab === "proxies" ? "active" : ""}`}
          onClick={() => setTab("proxies")}
        >
          代理服务器 ({status?.config.proxies.length ?? 0})
        </button>
        <button
          className={`tab ${tab === "connections" ? "active" : ""}`}
          onClick={() => setTab("connections")}
        >
          实时连接与拦截日志 ({events.length})
        </button>
      </nav>

      <main className="content">
        {serviceOffline && (
          <div className="banner">
            <div>
              <strong>
                {isStartingService
                  ? "正在自动检测并提权启动后台核心引擎..."
                  : "后台核心引擎未运行（需要管理员/SYSTEM权限加载 WinDivert 与 WFP）。"}
              </strong>
              <div className="muted">
                {isStartingService
                  ? startupState?.message || "正在自动检测并提权启动后台引擎..."
                  : startupState?.phase === "failed" && startupState.message
                    ? `自动启动未完成：${startupState.message}。您可点击右侧按钮手动重试；即使之前开启过网络锁，底层 WFP 持久规则仍处于保护状态。`
                    : "点击「提权启动守护引擎」通过 UAC 启动后台服务；即使之前开启过网络锁，底层 WFP 持久规则仍处于保护状态。"}
              </div>
            </div>
            <div className="row-inline">
              <button
                className="primary"
                disabled={isStartingService}
                onClick={handleStartDaemon}
              >
                {isStartingService ? "启动中..." : "立即启动引擎"}
              </button>
              <button onClick={handleInstallService}>安装为开机自启服务</button>
            </div>
          </div>
        )}

        {status?.windivert_error && (
          <div className="banner">
            <div>
              <strong>WinDivert 加载告警：</strong>
              <span className="mono">{status.windivert_error}</span>
            </div>
          </div>
        )}

        {errorMsg && (
          <div className="banner">
            <span className="mono">{errorMsg}</span>
            <button onClick={() => setErrorMsg(null)}>关闭</button>
          </div>
        )}

        {tab === "rules" && (
          <div className="grid-2">
            <form className="card" onSubmit={handleSaveRule}>
              <div className="row-inline" style={{ justifyContent: "space-between", marginBottom: 10 }}>
                <h2 style={{ margin: 0 }}>{editingRule ? "编辑应用规则" : "新建应用规则"}</h2>
                {editingRule && (
                  <button type="button" onClick={resetRuleForm}>
                    取消编辑
                  </button>
                )}
              </div>
              <div className="presets">
                {PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    onClick={async () => {
                      setRuleName(p.name);
                      const resolved = await api.resolvePresetExecutable(p.label).catch(() => null);
                      if (resolved) {
                        setMatchMode("executable_path");
                        setPattern(resolved);
                      } else {
                        setMatchMode(p.mode);
                        setPattern(p.pattern);
                      }
                    }}
                  >
                    + {p.label}
                  </button>
                ))}
              </div>

              <div className="field">
                <label>规则名称</label>
                <input
                  type="text"
                  value={ruleName}
                  onChange={(e) => setRuleName(e.target.value)}
                  placeholder="例如：Cursor IDE"
                />
              </div>

              <div className="field">
                <label>匹配模式（支持完整路径加持久锁，或进程名动态匹配）</label>
                <select
                  value={matchMode}
                  onChange={(e) => setMatchMode(e.target.value as MatchMode)}
                >
                  <option value="executable_path">可执行文件路径 (.exe — 推荐，支持内核持久网络锁)</option>
                  <option value="directory_prefix">应用目录前缀 (覆盖目录下所有组件)</option>
                  <option value="process_name">进程名称 (例如 cursor.exe)</option>
                </select>
              </div>

              <div className="field">
                <label>目标路径 / 进程名</label>
                <div className="row-inline">
                  <input
                    type="text"
                    value={pattern}
                    onChange={(e) => setPattern(e.target.value)}
                    placeholder="C:\Users\...\Cursor.exe 或 cursor.exe"
                  />
                  <button type="button" onClick={handlePickExe}>
                    选程序
                  </button>
                  <button type="button" onClick={handlePickDir}>
                    选目录
                  </button>
                </div>
              </div>

              <div className="field">
                <label>流量动作</label>
                <select
                  value={actionType}
                  onChange={(e) => setActionType(e.target.value as "proxy" | "direct" | "block")}
                >
                  <option value="proxy">Proxy — 透明代理（防直连 + 远端 DNS 解析）</option>
                  <option value="block">Block — 彻底阻止联网</option>
                  <option value="direct">Direct — 允许直连</option>
                </select>
              </div>

              {actionType === "proxy" && (
                <div className="field">
                  <label>上游代理服务器</label>
                  <select
                    value={selectedProxyId}
                    onChange={(e) => setSelectedProxyId(e.target.value)}
                  >
                    {(status?.config.proxies ?? []).length === 0 && (
                      <option value="">请先添加代理服务器</option>
                    )}
                    {(status?.config.proxies ?? []).map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} ({p.protocol.toUpperCase()} {p.host}:{p.port})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <label className="check-row">
                <input
                  type="checkbox"
                  checked={includeChildren}
                  onChange={(e) => setIncludeChildren(e.target.checked)}
                />
                <span>覆盖该应用启动的所有子进程 / 衍生 CLI 工具 (Job Object + 进程树)</span>
              </label>

              {actionType !== "direct" && (
                <>
                  <label className="check-row">
                    <input
                      type="checkbox"
                      checked={killSwitch}
                      onChange={(e) => setKillSwitch(e.target.checked)}
                    />
                    <span>开启内核网络锁 (Kill Switch — 断代理/退出/崩溃强制断网)</span>
                  </label>
                  {killSwitch && matchMode === "process_name" && (
                    <div
                      className="muted"
                      style={{
                        fontSize: 11,
                        color: "#fbbf24",
                        marginBottom: 8,
                        lineHeight: 1.4,
                      }}
                    >
                      提示：当前为「进程名」匹配，仅在守护服务运行时生效（动态网络锁）。如需服务关闭或重启后仍由内核持久锁死，请点击「选程序」绑定具体 .exe 路径。
                    </div>
                  )}
                </>
              )}

              <button className="primary" type="submit" style={{ width: "100%", marginTop: 8 }}>
                保存并立即生效
              </button>
            </form>

            <div className="card">
              <h2>已配置规则</h2>
              <table>
                <thead>
                  <tr>
                    <th>状态</th>
                    <th>应用 / 模式</th>
                    <th>动作</th>
                    <th>特性</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {(status?.config.rules ?? []).length === 0 && (
                    <tr>
                      <td colSpan={5} className="muted">
                        暂无规则。建议点击左侧「选程序」添加 Cursor.exe 或 Claude.exe 并勾选子进程继承与网络锁。
                      </td>
                    </tr>
                  )}
                  {(status?.config.rules ?? []).map((r) => {
                    const actionLabel =
                      r.action.type === "proxy"
                        ? `PROXY -> ${proxiesMap.get(r.action.proxy_id)?.name ?? "未知代理"}`
                        : r.action.type.toUpperCase();
                    return (
                      <tr key={r.id}>
                        <td>
                          <input
                            type="checkbox"
                            checked={r.enabled}
                            onChange={() => handleToggleRule(r)}
                          />
                        </td>
                        <td>
                          <div>
                            <strong>{r.name}</strong>
                          </div>
                          <div className="mono muted">{r.pattern}</div>
                        </td>
                        <td>
                          <span className={`badge ${r.action.type}`}>{actionLabel}</span>
                        </td>
                        <td className="muted">
                          {r.include_children ? "含子进程 " : "仅自身 "}
                          {r.kill_switch
                            ? r.match_mode === "process_name"
                              ? "· 仅动态锁"
                              : "· 持久内核锁"
                            : ""}
                        </td>
                        <td>
                          <div className="row-inline">
                            <button type="button" onClick={() => handleEditRule(r)}>
                              编辑
                            </button>
                            <button className="danger" onClick={() => handleDeleteRule(r.id)}>
                              删除
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "proxies" && (
          <div className="grid-2">
            <form className="card" onSubmit={handleSaveProxy}>
              <div className="row-inline" style={{ justifyContent: "space-between", marginBottom: 10 }}>
                <h2 style={{ margin: 0 }}>{editingProxy ? "编辑代理服务器" : "添加上游代理服务器"}</h2>
                {editingProxy && (
                  <button type="button" onClick={resetProxyForm}>
                    取消编辑
                  </button>
                )}
              </div>
              <div className="field">
                <label>名称</label>
                <input
                  type="text"
                  value={proxyName}
                  onChange={(e) => setProxyName(e.target.value)}
                />
              </div>
              <div className="field">
                <label>协议</label>
                <select
                  value={proxyProto}
                  onChange={(e) => setProxyProto(e.target.value as ProxyProtocol)}
                >
                  <option value="socks5">SOCKS5 (支持 TCP + UDP + 账号认证)</option>
                  <option value="http">HTTP CONNECT (仅 TCP，自动拦截 QUIC 回退 TCP)</option>
                </select>
              </div>
              <div className="row-inline">
                <div className="field" style={{ flex: 2 }}>
                  <label>地址</label>
                  <input
                    type="text"
                    value={proxyHost}
                    onChange={(e) => setProxyHost(e.target.value)}
                  />
                </div>
                <div className="field" style={{ flex: 1 }}>
                  <label>端口 (1-65535)</label>
                  <input
                    type="number"
                    min={1}
                    max={65535}
                    value={proxyPort}
                    onChange={(e) => setProxyPort(Number(e.target.value))}
                  />
                </div>
              </div>
              <div className="row-inline">
                <div className="field" style={{ flex: 1 }}>
                  <label>用户名（可选，兼容后续 mihomo IN-USER 分流）</label>
                  <input
                    type="text"
                    value={proxyUser}
                    onChange={(e) => setProxyUser(e.target.value)}
                  />
                </div>
                <div className="field" style={{ flex: 1 }}>
                  <label>密码（可选）</label>
                  <input
                    type="password"
                    value={proxyPass}
                    onChange={(e) => setProxyPass(e.target.value)}
                  />
                </div>
              </div>
              {proxyProto === "socks5" && (
                <label className="check-row">
                  <input
                    type="checkbox"
                    checked={proxyUdp}
                    onChange={(e) => setProxyUdp(e.target.checked)}
                  />
                  <span>启用 SOCKS5 UDP ASSOCIATE 转发（关闭则自动拦截 UDP 迫使 QUIC 降级 TCP）</span>
                </label>
              )}

              <div className="row-inline" style={{ marginTop: 10 }}>
                <button type="button" onClick={handleTestProxy}>
                  测试连通性
                </button>
                <button className="primary" type="submit" style={{ flex: 1 }}>
                  保存代理
                </button>
              </div>

              {probeResult && (
                <div style={{ marginTop: 10 }} className="mono">
                  {probeResult.healthy
                    ? `连通成功 (${probeResult.latency_ms} ms)`
                    : `探测失败: ${probeResult.last_error}`}
                </div>
              )}
            </form>

            <div className="card">
              <h2>代理列表与健康探针</h2>
              <table>
                <thead>
                  <tr>
                    <th>名称</th>
                    <th>协议 / 地址</th>
                    <th>健康状态</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  {(status?.config.proxies ?? []).length === 0 && (
                    <tr>
                      <td colSpan={4} className="muted">
                        暂无代理配置。请先添加一个本地或远端 SOCKS5 / HTTP 代理（例如 127.0.0.1:7890）。
                      </td>
                    </tr>
                  )}
                  {(status?.config.proxies ?? []).map((p) => {
                    const h = status?.upstream_health[p.id];
                    return (
                      <tr key={p.id}>
                        <td>
                          <strong>{p.name}</strong>
                          {p.username && <div className="mono muted">user: {p.username}</div>}
                        </td>
                        <td className="mono">
                          {p.protocol.toUpperCase()} {p.host}:{p.port}
                        </td>
                        <td>
                          {h ? (
                            <span className={`pill ${h.healthy ? "ok" : "err"}`}>
                              {h.healthy ? `在线 ${h.latency_ms ?? 0}ms` : `离线 (${h.last_error ?? "不可达"})`}
                            </span>
                          ) : (
                            <span className="pill">待探测</span>
                          )}
                        </td>
                        <td>
                          <div className="row-inline">
                            <button type="button" onClick={() => handleEditProxy(p)}>
                              编辑
                            </button>
                            <button
                              className="danger"
                              onClick={async () => {
                                setErrorMsg(null);
                                try {
                                  await api.deleteProxy(p.id);
                                  if (editingProxy && proxyId === p.id) {
                                    resetProxyForm();
                                  }
                                  await refreshStatus();
                                } catch (err) {
                                  setErrorMsg(String(err));
                                }
                              }}
                            >
                              删除
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "connections" && (
          <div className="card">
            <div className="row-inline" style={{ justifyContent: "space-between", marginBottom: 10 }}>
              <h2 style={{ margin: 0 }}>实时连接与拦截流</h2>
              <div className="row-inline">
                {status?.diagnostics && (
                  <span className="muted mono">
                    NAT={status.diagnostics.nat_entries} | Jobs={status.diagnostics.active_jobs} |
                    Proxied={status.diagnostics.total_proxied} | Blocked={status.diagnostics.total_blocked}
                  </span>
                )}
                <button
                  onClick={async () => {
                    setErrorMsg(null);
                    try {
                      await api.clearEvents();
                      setEvents([]);
                    } catch (err) {
                      setErrorMsg(String(err));
                    }
                  }}
                >
                  清空日志
                </button>
              </div>
            </div>

            <table>
              <thead>
                <tr>
                  <th>时间</th>
                  <th>进程 (继承溯源)</th>
                  <th>目标域名 (SNI/Host) / IP</th>
                  <th>协议</th>
                  <th>裁决</th>
                  <th>命中规则</th>
                </tr>
              </thead>
              <tbody>
                {[...events].reverse().map((ev) => (
                  <tr key={ev.id}>
                    <td className="mono muted">
                      {new Date(ev.timestamp_ms).toLocaleTimeString()}
                    </td>
                    <td>
                      <span className="mono">{ev.process_name}</span>{" "}
                      <span className="muted">({ev.pid})</span>
                      {ev.root_process_name && (
                        <div className="muted" style={{ fontSize: 11 }}>
                          ↳ 继承自 {ev.root_process_name}
                        </div>
                      )}
                    </td>
                    <td className="mono">
                      {ev.domain_sni ? (
                        <>
                          <strong>{ev.domain_sni}</strong>:{ev.dst_port}{" "}
                          <span className="muted">({ev.dst_ip})</span>
                        </>
                      ) : (
                        `${ev.dst_ip}:${ev.dst_port}`
                      )}
                      {ev.error && <div style={{ color: "#f87171" }}>{ev.error}</div>}
                    </td>
                    <td className="mono">{ev.protocol}</td>
                    <td>
                      <span className={`badge ${ev.decision.toLowerCase()}`}>{ev.decision}</span>
                    </td>
                    <td className="muted">{ev.rule_name ?? "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </main>
    </div>
  );
}
