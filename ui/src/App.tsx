import { useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api } from "./api";
import { SettingGroup, SettingRow, ToggleSwitch } from "./components/Controls";
import {
  ActivityIcon,
  AlertIcon,
  CheckCircleIcon,
  ChevronDownIcon,
  CpuIcon,
  EditIcon,
  FileIcon,
  FolderIcon,
  MonitorIcon,
  MoonIcon,
  PlusIcon,
  PowerIcon,
  RefreshIcon,
  RulesIcon,
  SearchIcon,
  ServerIcon,
  SettingsIcon,
  ShieldIcon,
  SunIcon,
  TrashIcon,
  UnlockIcon,
} from "./components/Icons";
import { useTheme } from "./theme";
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
  ThemeMode,
} from "./types";

type NavPage = "rules" | "proxies" | "connections" | "settings";
type DecisionFilter = "all" | "proxy" | "block" | "direct";

const PRESETS: { label: string; name: string; mode: MatchMode; pattern: string }[] = [
  { label: "Cursor", name: "Cursor IDE", mode: "process_name", pattern: "cursor.exe" },
  { label: "Claude", name: "Claude Desktop", mode: "process_name", pattern: "claude.exe" },
  { label: "VS Code", name: "VS Code", mode: "process_name", pattern: "code.exe" },
  { label: "Curl", name: "curl CLI", mode: "process_name", pattern: "curl.exe" },
];

function matchModeLabel(mode: MatchMode): string {
  switch (mode) {
    case "executable_path":
      return "程序路径";
    case "directory_prefix":
      return "目录前缀";
    case "process_name":
      return "进程名称";
  }
}

export default function App() {
  const [page, setPage] = useState<NavPage>("rules");
  const { themeMode, setThemeMode, cycleThemeMode } = useTheme();

  const workspaceRef = useRef<HTMLElement | null>(null);
  const wasOfflineRef = useRef(false);

  const [status, setStatus] = useState<EngineStatus | null>(null);
  const [serviceOffline, setServiceOffline] = useState(false);
  const [startupState, setStartupState] = useState<BackendStartupStatus | null>(null);
  const [events, setEvents] = useState<ConnectionEvent[]>([]);
  const [lastEventId, setLastEventId] = useState(0);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Rule form state
  const [showRuleForm, setShowRuleForm] = useState(false);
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
  const [showProxyForm, setShowProxyForm] = useState(false);
  const [proxyId, setProxyId] = useState<string>(() => crypto.randomUUID());
  const [editingProxy, setEditingProxy] = useState(false);
  const [proxyName, setProxyName] = useState("本地代理");
  const [proxyProto, setProxyProto] = useState<ProxyProtocol>("socks5");
  const [proxyHost, setProxyHost] = useState("127.0.0.1");
  const [proxyPort, setProxyPort] = useState("7890");
  const [proxyUser, setProxyUser] = useState("");
  const [proxyPass, setProxyPass] = useState("");
  const [proxyUdp, setProxyUdp] = useState(true);
  const [probeResult, setProbeResult] = useState<ProxyHealthStatus | null>(null);

  // Connections filter state
  const [eventSearch, setEventSearch] = useState("");
  const [decisionFilter, setDecisionFilter] = useState<DecisionFilter>("all");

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

  const scrollWorkspaceTop = () => {
    workspaceRef.current?.scrollTo({ top: 0, behavior: "smooth" });
  };

  const resetProxyForm = () => {
    setProxyId(crypto.randomUUID());
    setEditingProxy(false);
    setProxyName("本地代理");
    setProxyProto("socks5");
    setProxyHost("127.0.0.1");
    setProxyPort("7890");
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
      if (wasOfflineRef.current) {
        wasOfflineRef.current = false;
        setErrorMsg(null);
        setLastEventId(0);
      }
      setStartupState((prev) =>
        prev?.phase === "running"
          ? prev
          : { seq: prev?.seq ?? 0, phase: "running", message: null },
      );
      setSelectedProxyId((prev) => {
        if (prev && s.config.proxies.some((p) => p.id === prev)) {
          return prev;
        }
        return s.config.default_proxy_id || s.config.proxies[0]?.id || "";
      });
    } catch {
      wasOfflineRef.current = true;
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
          setEvents((prev) => {
            if (prev.length === 0) return items.slice(-400);
            const lastPrevId = prev[prev.length - 1].id;
            if (items[0].id <= lastPrevId) {
              const byId = new Map<number, ConnectionEvent>();
              for (const ev of prev) byId.set(ev.id, ev);
              for (const ev of items) byId.set(ev.id, ev);
              return Array.from(byId.values())
                .sort((a, b) => a.timestamp_ms - b.timestamp_ms || a.id - b.id)
                .slice(-400);
            }
            return [...prev, ...items].slice(-400);
          });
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

  const filteredEvents = useMemo(() => {
    const q = eventSearch.trim().toLowerCase();
    return [...events].reverse().filter((ev) => {
      const dec = ev.decision.toLowerCase();
      if (decisionFilter === "proxy" && dec !== "proxy") return false;
      if (decisionFilter === "direct" && dec !== "direct") return false;
      if (
        decisionFilter === "block" &&
        !["block", "kill_switch_drop", "proxy_error", "quic_fallback_drop", "reset_stale_direct"].includes(dec)
      ) {
        return false;
      }
      if (!q) return true;
      return (
        ev.process_name.toLowerCase().includes(q) ||
        (ev.root_process_name?.toLowerCase().includes(q) ?? false) ||
        (ev.domain_sni?.toLowerCase().includes(q) ?? false) ||
        ev.dst_ip.toLowerCase().includes(q) ||
        (ev.rule_name?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [events, eventSearch, decisionFilter]);

  const handleToggleEngine = async () => {
    if (!status) return;
    setErrorMsg(null);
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
        setErrorMsg("请先在「代理节点」页面添加一个上游代理");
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
      setShowRuleForm(false);
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleEditRule = (rule: AppRule) => {
    setRuleId(rule.id);
    setEditingRule(true);
    setShowRuleForm(true);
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
    scrollWorkspaceTop();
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
        setShowRuleForm(false);
      }
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleSaveProxy = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const portNum = Number(proxyPort.trim());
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
      setShowProxyForm(false);
      await refreshStatus();
    } catch (err) {
      setErrorMsg(String(err));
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
    setProbeResult(null);
    scrollWorkspaceTop();
  };

  const handleTestProxy = async () => {
    setErrorMsg(null);
    const portNum = Number(proxyPort.trim());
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
      name: proxyName,
      protocol: proxyProto,
      host: proxyHost.trim(),
      port: portNum,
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
    setErrorMsg(null);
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

  const rules = status?.config.rules ?? [];
  const proxies = status?.config.proxies ?? [];
  const ruleEditorOpen = showRuleForm || editingRule;
  const proxyEditorOpen = showProxyForm || editingProxy;

  const themeLabel =
    themeMode === "system" ? "跟随系统" : themeMode === "dark" ? "深色" : "浅色";

  const statusDotClass = serviceOffline
    ? isStartingService
      ? "warn"
      : "err"
    : status?.config.engine_enabled
      ? "ok"
      : "warn";

  const statusSummaryText = serviceOffline
    ? isStartingService
      ? "正在启动引擎..."
      : "守护引擎未连接"
    : status?.config.engine_enabled
      ? "守护引擎运行中"
      : "引擎已暂停 (锁生效)";

  return (
    <div className="app-layout">
      {/* Left Navigation Sidebar */}
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-badge">
            <ShieldIcon />
          </div>
          <div className="brand-meta">
            <div className="brand-title">AgentWall</div>
            <div className="brand-subtitle">
              <span className={`status-dot ${statusDotClass}`} />
              <span>{statusSummaryText}</span>
            </div>
          </div>
        </div>

        <nav className="sidebar-nav" aria-label="主导航">
          <div>
            <div className="nav-section-label">工作区</div>
            <div className="nav-list">
              <button
                type="button"
                className={`nav-item ${page === "rules" ? "active" : ""}`}
                onClick={() => setPage("rules")}
              >
                <span className="nav-item-icon">
                  <RulesIcon />
                </span>
                <span className="nav-item-label">应用规则</span>
                <span className="nav-count">{rules.length}</span>
              </button>
              <button
                type="button"
                className={`nav-item ${page === "proxies" ? "active" : ""}`}
                onClick={() => setPage("proxies")}
              >
                <span className="nav-item-icon">
                  <ServerIcon />
                </span>
                <span className="nav-item-label">代理节点</span>
                <span className="nav-count">{proxies.length}</span>
              </button>
              <button
                type="button"
                className={`nav-item ${page === "connections" ? "active" : ""}`}
                onClick={() => setPage("connections")}
              >
                <span className="nav-item-icon">
                  <ActivityIcon />
                </span>
                <span className="nav-item-label">实时连接</span>
                <span className="nav-count">{events.length}</span>
              </button>
            </div>
          </div>

          <div>
            <div className="nav-section-label">系统</div>
            <div className="nav-list">
              <button
                type="button"
                className={`nav-item ${page === "settings" ? "active" : ""}`}
                onClick={() => setPage("settings")}
              >
                <span className="nav-item-icon">
                  <SettingsIcon />
                </span>
                <span className="nav-item-label">引擎与设置</span>
              </button>
            </div>
          </div>
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-engine-card">
            <div className="sidebar-engine-top">
              <div className="sidebar-engine-label">
                <span className={`status-dot ${statusDotClass}`} />
                <span>代理引擎</span>
              </div>
              {serviceOffline ? (
                <button
                  type="button"
                  className="btn is-primary is-sm"
                  disabled={isStartingService}
                  onClick={handleStartDaemon}
                >
                  {isStartingService ? "启动中" : "启动"}
                </button>
              ) : (
                <ToggleSwitch
                  checked={Boolean(status?.config.engine_enabled)}
                  onChange={() => handleToggleEngine()}
                  ariaLabel="切换代理引擎总开关"
                />
              )}
            </div>
            <div className="sidebar-engine-meta">
              <span>
                {status
                  ? `WFP 持久锁: ${status.persistent_kill_switch_rules}`
                  : "WinDivert + WFP"}
              </span>
              <span>
                {status ? (status.windivert_loaded ? "驱动已挂载" : "驱动未挂载") : "待连接"}
              </span>
            </div>
          </div>

          <button
            type="button"
            className="theme-cycle-btn"
            onClick={cycleThemeMode}
            title="点击切换主题：跟随系统 / 深色 / 浅色"
          >
            <span className="theme-cycle-left">
              {themeMode === "system" ? (
                <MonitorIcon />
              ) : themeMode === "dark" ? (
                <MoonIcon />
              ) : (
                <SunIcon />
              )}
              <span>外观主题</span>
            </span>
            <span className="theme-cycle-value">{themeLabel}</span>
          </button>
        </div>
      </aside>

      {/* Right Inset Functional Workspace */}
      <main className="workspace" ref={workspaceRef}>
        <div className={`workspace-inner ${page === "connections" ? "is-wide" : ""}`}>
          {serviceOffline && (
            <div className={`banner ${isStartingService ? "is-info" : ""}`}>
              <div className="banner-body">
                <span className="banner-icon">
                  {isStartingService ? <RefreshIcon /> : <AlertIcon />}
                </span>
                <div>
                  <div className="banner-title">
                    {isStartingService
                      ? "正在自动检测并提权启动后台核心引擎..."
                      : "后台核心引擎未运行（需要管理员/SYSTEM 权限加载 WinDivert 与 WFP）"}
                  </div>
                  <div className="banner-desc">
                    {isStartingService
                      ? startupState?.message || "正在自动检测并提权启动后台引擎..."
                      : startupState?.phase === "failed" && startupState.message
                        ? `自动启动未完成：${startupState.message}。您可点击右侧按钮手动重试；底层 WFP 持久规则仍处于保护状态。`
                        : "点击「立即启动引擎」通过 UAC 启动后台服务；即使之前开启过网络锁，底层 WFP 持久规则仍处于保护状态。"}
                  </div>
                </div>
              </div>
              <div className="banner-actions">
                <button
                  type="button"
                  className="btn is-primary is-sm"
                  disabled={isStartingService}
                  onClick={handleStartDaemon}
                >
                  {isStartingService ? "启动中..." : "立即启动引擎"}
                </button>
                <button
                  type="button"
                  className="btn is-sm"
                  onClick={handleInstallService}
                >
                  安装自启服务
                </button>
              </div>
            </div>
          )}

          {status?.windivert_error && (
            <div className="banner">
              <div className="banner-body">
                <span className="banner-icon">
                  <AlertIcon />
                </span>
                <div>
                  <div className="banner-title">WinDivert 加载告警</div>
                  <div className="banner-desc mono">{status.windivert_error}</div>
                </div>
              </div>
            </div>
          )}

          {errorMsg && (
            <div className="banner is-danger">
              <div className="banner-body">
                <span className="banner-icon">
                  <AlertIcon />
                </span>
                <div>
                  <div className="banner-title">操作提示</div>
                  <div className="banner-desc mono">{errorMsg}</div>
                </div>
              </div>
              <div className="banner-actions">
                <button
                  type="button"
                  className="btn is-sm"
                  onClick={() => setErrorMsg(null)}
                >
                  关闭
                </button>
              </div>
            </div>
          )}

          {/* PAGE 1: APP RULES */}
          {page === "rules" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">应用规则</h1>
                  <p className="page-subtitle">
                    按可执行文件路径、应用目录或进程名称配置透明代理、子进程继承与内核网络锁。
                  </p>
                </div>
                <div className="page-actions">
                  <button
                    type="button"
                    className="btn is-primary"
                    onClick={() => {
                      if (ruleEditorOpen && !editingRule) {
                        setShowRuleForm(false);
                      } else {
                        resetRuleForm();
                        setShowRuleForm(true);
                        scrollWorkspaceTop();
                      }
                    }}
                  >
                    <PlusIcon />
                    <span>{ruleEditorOpen && !editingRule ? "收起表单" : "新建规则"}</span>
                  </button>
                </div>
              </div>

              {ruleEditorOpen && (
                <form className="form-card" onSubmit={handleSaveRule}>
                  <div className="form-card-header">
                    <h2 className="form-card-title">
                      {editingRule ? "编辑应用规则" : "新建应用规则"}
                    </h2>
                    {(editingRule || rules.length > 0) && (
                      <button
                        type="button"
                        className="btn is-sm"
                        onClick={() => {
                          resetRuleForm();
                          setShowRuleForm(false);
                        }}
                      >
                        取消
                      </button>
                    )}
                  </div>

                  <div className="presets-row">
                    <span className="presets-label">快速填充:</span>
                    {PRESETS.map((p) => (
                      <button
                        key={p.label}
                        type="button"
                        className="btn is-sm"
                        onClick={async () => {
                          setRuleName(p.name);
                          const resolved = await api
                            .resolvePresetExecutable(p.label)
                            .catch(() => null);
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

                  <div className="form-grid">
                    <div className="field">
                      <label>规则名称</label>
                      <input
                        className="input"
                        type="text"
                        value={ruleName}
                        onChange={(e) => setRuleName(e.target.value)}
                        placeholder="例如：Cursor IDE"
                      />
                    </div>

                    <div className="field">
                      <label>匹配模式</label>
                      <select
                        value={matchMode}
                        onChange={(e) => setMatchMode(e.target.value as MatchMode)}
                      >
                        <option value="executable_path">
                          可执行文件路径 (.exe — 推荐，支持内核持久网络锁)
                        </option>
                        <option value="directory_prefix">应用目录前缀 (覆盖目录下所有组件)</option>
                        <option value="process_name">进程名称 (例如 cursor.exe)</option>
                      </select>
                    </div>

                    <div className="field span-2">
                      <label>目标程序路径 / 进程名</label>
                      <div className="input-row">
                        <input
                          className="input mono"
                          type="text"
                          value={pattern}
                          onChange={(e) => setPattern(e.target.value)}
                          placeholder="C:\Users\...\Cursor.exe 或 cursor.exe"
                        />
                        <button type="button" className="btn" onClick={handlePickExe}>
                          <FileIcon />
                          <span>选程序</span>
                        </button>
                        <button type="button" className="btn" onClick={handlePickDir}>
                          <FolderIcon />
                          <span>选目录</span>
                        </button>
                      </div>
                    </div>

                    <div className="field">
                      <label>流量动作</label>
                      <select
                        value={actionType}
                        onChange={(e) =>
                          setActionType(e.target.value as "proxy" | "direct" | "block")
                        }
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
                          {proxies.length === 0 && <option value="">请先添加代理服务器</option>}
                          {proxies.map((p) => (
                            <option key={p.id} value={p.id}>
                              {p.name} ({p.protocol.toUpperCase()} {p.host}:{p.port})
                            </option>
                          ))}
                        </select>
                      </div>
                    )}
                  </div>

                  <div className="form-toggles">
                    <SettingRow
                      icon={<CpuIcon />}
                      iconTone="info"
                      title="覆盖子进程与衍生工具"
                      description="通过 Windows Job Object 与进程树溯源自动继承到子 CLI / Helper 进程。"
                      control={
                        <ToggleSwitch
                          checked={includeChildren}
                          onChange={setIncludeChildren}
                          ariaLabel="覆盖子进程"
                        />
                      }
                    />
                    {actionType !== "direct" && (
                      <SettingRow
                        icon={<ShieldIcon />}
                        iconTone="accent"
                        title="开启内核网络锁 (Kill Switch)"
                        description="代理不可用、服务异常退出或崩溃时由 WFP 内核直接阻断直连流量。"
                        control={
                          <ToggleSwitch
                            checked={killSwitch}
                            onChange={setKillSwitch}
                            ariaLabel="开启内核网络锁"
                          />
                        }
                      />
                    )}
                  </div>

                  {actionType !== "direct" && killSwitch && matchMode === "process_name" && (
                    <div className="inline-hint warn">
                      提示：当前为「进程名」匹配，仅在守护服务运行时生效（动态网络锁）。如需服务关闭或重启后仍由内核持久锁死，请点击「选程序」绑定具体 .exe 路径。
                    </div>
                  )}

                  <div className="form-footer">
                    <button type="submit" className="btn is-primary">
                      保存并立即生效
                    </button>
                  </div>
                </form>
              )}

              <SettingGroup
                title={`已配置规则 (${rules.length})`}
                action={
                  status && (
                    <span className="badge neutral">
                      追踪进程: {status.active_tracked_pids}
                    </span>
                  )
                }
              >
                {rules.length === 0 ? (
                  <div className="empty-state">
                    <div>暂无应用规则。点击下方按钮或右上角「新建规则」添加 Cursor.exe、Claude.exe 等受控应用。</div>
                    {!ruleEditorOpen && (
                      <div className="empty-state-action">
                        <button
                          type="button"
                          className="btn is-primary is-sm"
                          onClick={() => {
                            resetRuleForm();
                            setShowRuleForm(true);
                            scrollWorkspaceTop();
                          }}
                        >
                          <PlusIcon />
                          <span>新建第一条规则</span>
                        </button>
                      </div>
                    )}
                  </div>
                ) : (
                  rules.map((r) => {
                    const actionLabel =
                      r.action.type === "proxy"
                        ? `PROXY → ${proxiesMap.get(r.action.proxy_id)?.name ?? "未知代理"}`
                        : r.action.type === "block"
                          ? "BLOCK"
                          : "DIRECT";
                    const iconTone =
                      r.action.type === "proxy"
                        ? "info"
                        : r.action.type === "block"
                          ? "danger"
                          : "accent";
                    return (
                      <SettingRow
                        key={r.id}
                        icon={<RulesIcon />}
                        iconTone={iconTone}
                        title={
                          <>
                            <span>{r.name}</span>
                            <span className={`badge ${r.action.type}`}>{actionLabel}</span>
                            <span className="badge neutral">{matchModeLabel(r.match_mode)}</span>
                          </>
                        }
                        description={
                          <div>
                            <div className="mono">{r.pattern}</div>
                            <div>
                              {r.include_children ? "含子进程" : "仅自身"}
                              {r.kill_switch
                                ? r.match_mode === "process_name"
                                  ? " · 动态网络锁"
                                  : " · 持久内核锁"
                                : ""}
                            </div>
                          </div>
                        }
                        control={
                          <>
                            <ToggleSwitch
                              checked={r.enabled}
                              onChange={() => handleToggleRule(r)}
                              ariaLabel={`启用规则 ${r.name}`}
                            />
                            <button
                              type="button"
                              className="btn is-sm is-icon"
                              title="编辑规则"
                              onClick={() => handleEditRule(r)}
                            >
                              <EditIcon />
                            </button>
                            <button
                              type="button"
                              className="btn is-sm is-icon is-danger"
                              title="删除规则"
                              onClick={() => handleDeleteRule(r.id)}
                            >
                              <TrashIcon />
                            </button>
                          </>
                        }
                      />
                    );
                  })
                )}
              </SettingGroup>
            </>
          )}

          {/* PAGE 2: PROXIES */}
          {page === "proxies" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">代理节点</h1>
                  <p className="page-subtitle">
                    配置上游 SOCKS5 / HTTP CONNECT 代理节点并持续监控延迟与可用性。
                  </p>
                </div>
                <div className="page-actions">
                  <button
                    type="button"
                    className="btn is-primary"
                    onClick={() => {
                      if (proxyEditorOpen && !editingProxy) {
                        setShowProxyForm(false);
                      } else {
                        resetProxyForm();
                        setShowProxyForm(true);
                        scrollWorkspaceTop();
                      }
                    }}
                  >
                    <PlusIcon />
                    <span>{proxyEditorOpen && !editingProxy ? "收起表单" : "添加代理"}</span>
                  </button>
                </div>
              </div>

              {proxyEditorOpen && (
                <form className="form-card" onSubmit={handleSaveProxy}>
                  <div className="form-card-header">
                    <h2 className="form-card-title">
                      {editingProxy ? "编辑代理服务器" : "添加上游代理服务器"}
                    </h2>
                    {(editingProxy || proxies.length > 0) && (
                      <button
                        type="button"
                        className="btn is-sm"
                        onClick={() => {
                          resetProxyForm();
                          setShowProxyForm(false);
                        }}
                      >
                        取消
                      </button>
                    )}
                  </div>

                  <div className="form-grid">
                    <div className="field">
                      <label>节点名称</label>
                      <input
                        className="input"
                        type="text"
                        value={proxyName}
                        onChange={(e) => setProxyName(e.target.value)}
                      />
                    </div>

                    <div className="field">
                      <label>协议类型</label>
                      <select
                        value={proxyProto}
                        onChange={(e) => setProxyProto(e.target.value as ProxyProtocol)}
                      >
                        <option value="socks5">SOCKS5 (支持 TCP + UDP + 账号认证)</option>
                        <option value="http">HTTP CONNECT (仅 TCP，自动拦截 QUIC 回退 TCP)</option>
                      </select>
                    </div>

                    <div className="field">
                      <label>服务器地址</label>
                      <input
                        className="input mono"
                        type="text"
                        value={proxyHost}
                        onChange={(e) => setProxyHost(e.target.value)}
                      />
                    </div>

                    <div className="field">
                      <label>端口 (1-65535)</label>
                      <input
                        className="input mono"
                        type="number"
                        min={1}
                        max={65535}
                        value={proxyPort}
                        onChange={(e) => setProxyPort(e.target.value)}
                      />
                    </div>

                    <div className="field">
                      <label>用户名（可选，兼容 mihomo IN-USER 分流）</label>
                      <input
                        className="input"
                        type="text"
                        value={proxyUser}
                        onChange={(e) => setProxyUser(e.target.value)}
                      />
                    </div>

                    <div className="field">
                      <label>密码（可选）</label>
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
                        title="启用 SOCKS5 UDP ASSOCIATE 转发"
                        description="关闭时将自动拦截 UDP 流量，迫使 QUIC 协议降级回退至 TCP。"
                        control={
                          <ToggleSwitch
                            checked={proxyUdp}
                            onChange={setProxyUdp}
                            ariaLabel="启用 SOCKS5 UDP 转发"
                          />
                        }
                      />
                    </div>
                  )}

                  {probeResult && (
                    <div
                      className={`inline-hint ${probeResult.healthy ? "" : "warn"} mono`}
                    >
                      {probeResult.healthy
                        ? `连通成功 (${probeResult.latency_ms} ms)`
                        : `探测失败: ${probeResult.last_error}`}
                    </div>
                  )}

                  <div className="form-footer">
                    <button type="button" className="btn" onClick={handleTestProxy}>
                      测试连通性
                    </button>
                    <button type="submit" className="btn is-primary">
                      保存代理
                    </button>
                  </div>
                </form>
              )}

              <SettingGroup title={`代理列表与健康探针 (${proxies.length})`}>
                {proxies.length === 0 ? (
                  <div className="empty-state">
                    <div>暂无代理节点。请先添加一个本地或远端 SOCKS5 / HTTP 代理（例如 127.0.0.1:7890）。</div>
                    {!proxyEditorOpen && (
                      <div className="empty-state-action">
                        <button
                          type="button"
                          className="btn is-primary is-sm"
                          onClick={() => {
                            resetProxyForm();
                            setShowProxyForm(true);
                            scrollWorkspaceTop();
                          }}
                        >
                          <PlusIcon />
                          <span>添加第一个代理节点</span>
                        </button>
                      </div>
                    )}
                  </div>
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
                            <span className="badge info">{p.protocol.toUpperCase()}</span>
                            {p.protocol === "socks5" && (
                              <span className="badge neutral">
                                {p.udp_enabled ? "UDP 开启" : "仅 TCP"}
                              </span>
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
                              <span className={`badge ${h.healthy ? "ok" : "err"}`}>
                                {h.healthy
                                  ? `在线 ${h.latency_ms ?? 0}ms`
                                  : `离线 (${h.last_error ?? "不可达"})`}
                              </span>
                            ) : (
                              <span className="badge neutral">待探测</span>
                            )}
                            <button
                              type="button"
                              className="btn is-sm is-icon"
                              title="编辑代理"
                              onClick={() => handleEditProxy(p)}
                            >
                              <EditIcon />
                            </button>
                            <button
                              type="button"
                              className="btn is-sm is-icon is-danger"
                              title="删除代理"
                              onClick={async () => {
                                setErrorMsg(null);
                                try {
                                  await api.deleteProxy(p.id);
                                  if (editingProxy && proxyId === p.id) {
                                    resetProxyForm();
                                    setShowProxyForm(false);
                                  }
                                  await refreshStatus();
                                } catch (err) {
                                  setErrorMsg(String(err));
                                }
                              }}
                            >
                              <TrashIcon />
                            </button>
                          </>
                        }
                      />
                    );
                  })
                )}
              </SettingGroup>
            </>
          )}

          {/* PAGE 3: CONNECTIONS */}
          {page === "connections" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">实时连接</h1>
                  <p className="page-subtitle">
                    监控受控进程网络流向、子进程溯源继承、SNI/Host 嗅探结果与网络锁拦截记录。
                  </p>
                </div>
                <div className="page-actions">
                  <button
                    type="button"
                    className="btn"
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
                    <TrashIcon />
                    <span>清空日志</span>
                  </button>
                </div>
              </div>

              {status?.diagnostics && (
                <div className="diag-strip">
                  <span className="badge neutral mono">
                    Relay :{status.diagnostics.relay_port}
                  </span>
                  <span className="badge neutral mono">
                    NAT={status.diagnostics.nat_entries}
                  </span>
                  <span className="badge neutral mono">
                    Jobs={status.diagnostics.active_jobs}
                  </span>
                  <span className="badge info mono">
                    Proxied={status.diagnostics.total_proxied}
                  </span>
                  <span className="badge err mono">
                    Blocked={status.diagnostics.total_blocked}
                  </span>
                </div>
              )}

              <div className="toolbar">
                <div className="search-box">
                  <span className="search-box-icon">
                    <SearchIcon />
                  </span>
                  <input
                    className="search-input"
                    type="text"
                    value={eventSearch}
                    onChange={(e) => setEventSearch(e.target.value)}
                    placeholder="过滤进程名、域名/SNI、目标 IP 或规则..."
                  />
                </div>

                <div className="filter-pills" role="group" aria-label="按裁决过滤">
                  {(
                    [
                      ["all", "全部"],
                      ["proxy", "代理"],
                      ["block", "拦截"],
                      ["direct", "直连"],
                    ] as [DecisionFilter, string][]
                  ).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      className={`filter-pill ${decisionFilter === val ? "active" : ""}`}
                      onClick={() => setDecisionFilter(val)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              <div className="table-card">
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
                    {filteredEvents.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="empty-state">
                          暂无匹配的连接记录。
                        </td>
                      </tr>
                    ) : (
                      filteredEvents.map((ev) => (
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
                            {ev.error && <div className="text-danger">{ev.error}</div>}
                          </td>
                          <td className="mono">{ev.protocol}</td>
                          <td>
                            <span className={`badge ${ev.decision.toLowerCase()}`}>
                              {ev.decision}
                            </span>
                          </td>
                          <td className="muted">{ev.rule_name ?? "-"}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {/* PAGE 4: ENGINE & SETTINGS */}
          {page === "settings" && (
            <>
              <div className="page-header">
                <div>
                  <h1 className="page-title">引擎与设置</h1>
                  <p className="page-subtitle">
                    配置界面主题外观、控制代理引擎与后台系统服务，并查看底层驱动与网络锁状态。
                  </p>
                </div>
              </div>

              <SettingGroup title="外观">
                <SettingRow
                  icon={
                    themeMode === "system" ? (
                      <MonitorIcon />
                    ) : themeMode === "dark" ? (
                      <MoonIcon />
                    ) : (
                      <SunIcon />
                    )
                  }
                  iconTone="accent"
                  title="主题配色方案"
                  description="支持明亮与暗黑两套 Windows 桌面配色，默认自动适配系统明暗模式。"
                  control={
                    <div className="select-wrap">
                      <select
                        className="select-control"
                        aria-label="选择主题模式"
                        value={themeMode}
                        onChange={(e) => setThemeMode(e.target.value as ThemeMode)}
                      >
                        <option value="system">跟随系统 (默认)</option>
                        <option value="light">明亮模式</option>
                        <option value="dark">暗黑模式</option>
                      </select>
                      <span className="select-chevron">
                        <ChevronDownIcon />
                      </span>
                    </div>
                  }
                />
              </SettingGroup>

              <SettingGroup title="核心引擎与服务">
                <SettingRow
                  icon={<PowerIcon />}
                  iconTone={status?.config.engine_enabled ? "accent" : "warn"}
                  title="透明代理总开关"
                  description="开启后按规则透明代理或拦截受控应用流量；暂停期间已配置的 WFP 网络锁仍保持阻断直连。"
                  control={
                    <ToggleSwitch
                      checked={Boolean(status?.config.engine_enabled)}
                      disabled={serviceOffline || !status}
                      onChange={() => handleToggleEngine()}
                      ariaLabel="透明代理总开关"
                    />
                  }
                />
                <SettingRow
                  icon={<ShieldIcon />}
                  iconTone={serviceOffline ? "warn" : "accent"}
                  title="后台守护引擎"
                  description={
                    serviceOffline
                      ? "当前未连接到后台服务，需管理员或 LocalSystem 权限加载内核驱动。"
                      : "后台服务已通过 Named Pipe IPC 正常连接并持续运行。"
                  }
                  control={
                    <>
                      {serviceOffline && (
                        <button
                          type="button"
                          className="btn is-primary is-sm"
                          disabled={isStartingService}
                          onClick={handleStartDaemon}
                        >
                          {isStartingService ? "正在启动..." : "提权启动守护引擎"}
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn is-sm"
                        onClick={handleInstallService}
                      >
                        安装为开机自启服务
                      </button>
                    </>
                  }
                />
                <SettingRow
                  icon={<UnlockIcon />}
                  iconTone="danger"
                  title="紧急解除所有网络锁"
                  description="立即清除全部 AgentWall WFP 持久拦截规则，用于异常情况快速恢复受控应用联网。"
                  control={
                    <button
                      type="button"
                      className="btn is-danger is-sm"
                      onClick={handleEmergencyUnlock}
                    >
                      紧急解除网络锁
                    </button>
                  }
                />
              </SettingGroup>

              <SettingGroup title="内核驱动与诊断状态">
                <SettingRow
                  icon={<CheckCircleIcon />}
                  iconTone={status?.windivert_loaded ? "accent" : "warn"}
                  title="WinDivert 驱动状态"
                  description={
                    status?.windivert_error
                      ? status.windivert_error
                      : "用于 Socket 同步门控与网络层透明重定向。"
                  }
                  control={
                    <span
                      className={`badge ${
                        status?.windivert_loaded ? "ok" : "warn"
                      }`}
                    >
                      {status ? (status.windivert_loaded ? "已挂载" : "未挂载") : "未知"}
                    </span>
                  }
                />
                <SettingRow
                  icon={<ShieldIcon />}
                  iconTone={status?.wfp_active ? "accent" : "neutral"}
                  title="WFP 内核网络锁"
                  description="服务崩溃、强制结束或上游代理断线时由内核强制执行断网保护。"
                  control={
                    <span className={`badge ${status?.wfp_active ? "ok" : "neutral"}`}>
                      {status ? `${status.persistent_kill_switch_rules} 条持久规则` : "未连接"}
                    </span>
                  }
                />
                <SettingRow
                  icon={<CpuIcon />}
                  iconTone="info"
                  title="实时追踪与转发统计"
                  description={
                    status?.diagnostics
                      ? `活跃 PID ${status.active_tracked_pids} · Jobs ${status.diagnostics.active_jobs} · NAT ${status.diagnostics.nat_entries} · 已代理 ${status.diagnostics.total_proxied} / 已拦截 ${status.diagnostics.total_blocked}`
                      : "等待连接后台服务以获取实时内核统计数据。"
                  }
                  control={
                    <span className="badge neutral mono">
                      {status?.diagnostics ? `Port ${status.diagnostics.relay_port}` : "-"}
                    </span>
                  }
                />
              </SettingGroup>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
