pub mod args;
pub mod ipc;
pub mod shim;
pub mod spawn;

use antlane_common::{
    custom_listener_runtime_matches_config, DefaultAppPolicy, InboundListenScope,
    InboundListenerProtocol, IpcRequest, IpcResponse, MihomoMode, PresetRegistrySnapshot,
    PresetSummary, RunSessionPolicy, UserEngineStatus, WslProxyMode,
};
use args::{
    inbound_help_text, parse_top_level, preset_help_text, run_help_text, top_level_help_text,
    InboundAction, PresetAction, RunOptions, TopLevelAction,
};
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;
use uuid::Uuid;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::Console::{
    AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
};

pub use args::should_dispatch_gui_args_to_cli;

fn ensure_console_for_gui_cli() {
    unsafe {
        let stdout_h = GetStdHandle(STD_OUTPUT_HANDLE);
        let stderr_h = GetStdHandle(STD_ERROR_HANDLE);
        let has_stdout = !stdout_h.is_null() && stdout_h != INVALID_HANDLE_VALUE;
        let has_stderr = !stderr_h.is_null() && stderr_h != INVALID_HANDLE_VALUE;
        if !has_stdout && !has_stderr {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

pub fn run_from_console_exe() -> i32 {
    if let Some(code) = shim::try_dispatch_self_shim() {
        return code;
    }
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    dispatch_cli(args, true)
}

pub fn run_from_gui_exe() -> i32 {
    ensure_console_for_gui_cli();
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    dispatch_cli(args, false)
}

fn dispatch_cli(args: Vec<OsString>, allow_launch_gui: bool) -> i32 {
    match parse_top_level(&args) {
        Ok(TopLevelAction::LaunchGui(gui_args)) => {
            if allow_launch_gui {
                launch_sibling_gui(&gui_args)
            } else {
                0
            }
        }
        Ok(TopLevelAction::Help { run_subcommand }) => {
            if run_subcommand {
                println!("{}", run_help_text());
            } else {
                println!("{}", top_level_help_text());
            }
            0
        }
        Ok(TopLevelAction::Version) => {
            println!("Antlane {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Ok(TopLevelAction::Run(opts)) => execute_run(opts),
        Ok(TopLevelAction::Shim(action)) => shim::execute_shim_action(action),
        Ok(TopLevelAction::Preset(action)) => match action {
            PresetAction::Help => {
                println!("{}", preset_help_text());
                0
            }
            PresetAction::List => execute_preset_list(),
            PresetAction::Use { target } => execute_preset_use(&target),
        },
        Ok(TopLevelAction::Inbound(action)) => match action {
            InboundAction::Help => {
                println!("{}", inbound_help_text());
                0
            }
            InboundAction::List { json } => execute_inbound_list(json),
            InboundAction::Url { target } => execute_inbound_url(&target),
        },
        Err(err) => {
            eprintln!("antlane: {err}");
            2
        }
    }
}

fn launch_sibling_gui(gui_args: &[OsString]) -> i32 {
    let Ok(cur_exe) = std::env::current_exe() else {
        eprintln!("antlane: 无法定位当前可执行文件目录以启动桌面端界面");
        return 1;
    };
    let Some(dir) = cur_exe.parent() else {
        eprintln!("antlane: 无法解析安装目录以启动桌面端界面");
        return 1;
    };
    let gui_exe = dir.join("antlane.exe");
    if !gui_exe.is_file() {
        eprintln!(
            "antlane: 未找到桌面端程序 '{}'（可使用 `antlane run <命令>` 直接以命令行模式运行）",
            gui_exe.display()
        );
        return 1;
    }
    match std::process::Command::new(&gui_exe).args(gui_args).spawn() {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("antlane: 启动 '{}' 失败: {e}", gui_exe.display());
            1
        }
    }
}

fn format_mihomo_mode(mode: MihomoMode) -> &'static str {
    match mode {
        MihomoMode::Rule => "rule",
        MihomoMode::Global => "global",
        MihomoMode::Direct => "direct",
    }
}

fn format_args_preview(args: &[OsString], show_args: bool) -> String {
    if args.is_empty() {
        "(none)".to_string()
    } else if !show_args {
        format!("<{} arg(s) redacted; pass --show-args to display>", args.len())
    } else {
        args.iter()
            .map(|a| format!("{:?}", a.to_string_lossy()))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn execute_dry_run(
    opts: &RunOptions,
    resolved: &spawn::ResolvedCommand,
    policy: RunSessionPolicy,
) -> i32 {
    match ipc::send_request_with_timeout(
        &IpcRequest::ValidateRunPolicy { policy },
        ipc::DEFAULT_IPC_TIMEOUT,
    ) {
        Ok(IpcResponse::RunPolicyValidated {
            effective_target,
            mihomo_mode,
            warning,
        }) => {
            if let Some(w) = warning {
                if !opts.quiet {
                    eprintln!("antlane run: 警告：{w}");
                }
            }
            let cwd_display = opts
                .cwd
                .as_deref()
                .map(|p| p.display().to_string())
                .or_else(|| {
                    std::env::current_dir()
                        .ok()
                        .map(|p| p.display().to_string())
                })
                .unwrap_or_else(|| ".".to_string());
            println!("[antlane run --dry-run]");
            println!(
                "  command:      {}{}",
                resolved.display_path().display(),
                if resolved.is_batch() {
                    " (via cmd.exe /d /v:off /s /c)"
                } else {
                    ""
                }
            );
            println!(
                "  args:         {}",
                format_args_preview(&opts.command_args, opts.show_args)
            );
            println!("  cwd:          {cwd_display}");
            println!("  mihomo_mode:  {}", format_mihomo_mode(mihomo_mode));
            println!(
                "  target:       {}",
                effective_target
                    .as_deref()
                    .unwrap_or("(default routing rules)")
            );
            println!(
                "  children:     {}",
                if opts.include_children {
                    "inherit"
                } else {
                    "root-only"
                }
            );
            println!("  fail_closed:  {}", opts.fail_closed);
            println!("  allow_quic:   {}", opts.allow_quic);
            println!("  bypass_ts:    {}", opts.bypass_tailscale);
            println!("  bypass_lan:   {}", opts.bypass_lan);
            println!("  detach:       {}", opts.detach);
            println!("  wait_child:   {}", opts.wait_children);
            0
        }
        Ok(IpcResponse::Error { message }) => {
            eprintln!("antlane run: {message}");
            125
        }
        Ok(other) => {
            eprintln!("antlane run: 服务返回了意外的响应: {other:?}");
            125
        }
        Err(e) => {
            eprintln!("antlane run: {e}");
            125
        }
    }
}

fn validate_cwd(cwd: Option<&Path>) -> Result<(), i32> {
    if let Some(dir) = cwd {
        if !dir.is_dir() {
            eprintln!("antlane run: 工作目录 '{}' 不存在或不是目录", dir.display());
            return Err(126);
        }
    }
    Ok(())
}

pub fn execute_run(opts: RunOptions) -> i32 {
    if let Err(code) = validate_cwd(opts.cwd.as_deref()) {
        return code;
    }

    let resolved = if opts.shim_name.is_some() {
        spawn::resolve_command_excluding_dirs(
            &opts.command,
            opts.cwd.as_deref(),
            &[shim::default_shims_dir()],
        )
    } else {
        spawn::resolve_command(&opts.command, opts.cwd.as_deref())
    };
    let resolved = match resolved {
        Ok(r) => r,
        Err(e) => {
            eprintln!("antlane run: {}", e.message());
            return e.exit_code();
        }
    };

    if let Err(e) = spawn::validate_launch_args(&resolved, &opts.command_args) {
        eprintln!("antlane run: {}", e.message());
        return e.exit_code();
    }

    let policy = RunSessionPolicy {
        mihomo_target: opts.target.clone(),
        proxy_selector: opts.proxy.clone(),
        include_children: opts.include_children,
        fail_closed: opts.fail_closed,
        allow_quic: opts.allow_quic,
        bypass_tailscale: opts.bypass_tailscale,
        bypass_lan_direct: opts.bypass_lan,
        shim_name: opts.shim_name.clone(),
    };

    if opts.dry_run {
        return execute_dry_run(&opts, &resolved, policy);
    }

    if resolved.is_batch() && !opts.include_children && !opts.quiet {
        eprintln!(
            "antlane run: 警告：批处理脚本 (.bat/.cmd) 会通过 cmd.exe 启动具体命令；与 --no-children 同用时脚本内部调用的子命令不会继承代理。"
        );
    }

    let mut child = match spawn::spawn_suspended(
        &resolved,
        &opts.command_args,
        opts.cwd.as_deref(),
        opts.detach,
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("antlane run: {}", e.message());
            return e.exit_code();
        }
    };

    let wait_job = if opts.wait_children {
        match spawn::ChildTreeWaitJob::create_and_assign(child.process_handle()) {
            Ok(job) => Some(job),
            Err(e) => {
                child.terminate_and_wait();
                drop(child);
                eprintln!(
                    "antlane run: --wait-children 无法可靠跟踪子进程树，已中止启动目标进程: {e}"
                );
                return 125;
            }
        }
    } else {
        None
    };

    let reg_req = IpcRequest::RegisterRunSession {
        pid: child.pid,
        creation_time: child.creation_time,
        policy,
        detached: opts.detach,
    };
    let (session_id, effective_target, shadowed_by_rule, warning) =
        match ipc::send_request_with_timeout(&reg_req, ipc::DEFAULT_IPC_TIMEOUT) {
            Ok(IpcResponse::RunSessionRegistered {
                session_id,
                effective_target,
                shadowed_by_rule,
                warning,
            }) => (session_id, effective_target, shadowed_by_rule, warning),
            Ok(IpcResponse::Error { message }) => {
                child.terminate_and_wait();
                drop(wait_job);
                drop(child);
                eprintln!("antlane run: {message}");
                return 125;
            }
            Ok(other) => {
                child.terminate_and_wait();
                drop(wait_job);
                drop(child);
                eprintln!("antlane run: 服务返回了意外的响应: {other:?}");
                return 125;
            }
            Err(e) => {
                child.terminate_and_wait();
                drop(wait_job);
                drop(child);
                eprintln!("antlane run: {e}");
                return 125;
            }
        };

    if let Some(w) = warning {
        if !opts.quiet {
            eprintln!("antlane run: 警告：{w}");
        }
    }
    if opts.verbose {
        eprintln!(
            "[antlane run] session={session_id} pid={} exe='{}' target={} children={} fail_closed={}",
            child.pid,
            resolved.display_path().display(),
            effective_target.as_deref().unwrap_or("<default>"),
            opts.include_children,
            opts.fail_closed
        );
        if let Some(rule_name) = shadowed_by_rule {
            eprintln!("[antlane run] shadowed_by_rule={rule_name}");
        }
    }

    let ctrl_guard = if !opts.detach {
        Some(spawn::ConsoleCtrlGuard::install())
    } else {
        None
    };

    if let Err(e) = child.resume() {
        child.terminate_and_wait();
        drop(ctrl_guard);
        drop(wait_job);
        drop(child);
        let _ = ipc::send_request_with_timeout(
            &IpcRequest::UnregisterRunSession { session_id },
            Duration::from_secs(5),
        );
        eprintln!("antlane run: 恢复目标进程运行失败: {e}");
        return 126;
    }

    if opts.detach {
        if opts.verbose {
            eprintln!(
                "[antlane run] detached pid={} session={session_id}",
                child.pid
            );
        }
        return 0;
    }

    let exit_code = match child.wait_for_exit() {
        Ok(code) => code as i32,
        Err(e) => {
            eprintln!("antlane run: {e}");
            1
        }
    };

    if let Some(job) = wait_job {
        if opts.verbose {
            eprintln!("[antlane run] waiting for child process tree to exit...");
        }
        if let Err(e) = job.wait_all_exited() {
            if !opts.quiet {
                eprintln!("antlane run: 等待子进程树退出失败: {e}");
            }
        }
    }

    drop(ctrl_guard);

    if let Err(e) = ipc::send_request_with_timeout(
        &IpcRequest::UnregisterRunSession { session_id },
        Duration::from_secs(5),
    ) {
        if opts.fail_closed && !opts.quiet {
            eprintln!(
                "antlane run: 警告：会话结束时无法连接 Antlane 后台服务（{e}）；若服务已退出或引擎已关闭，严格模式进程树已由服务退出保护中止以防直连泄漏。"
            );
        } else if opts.verbose {
            eprintln!("[antlane run] unregister session warning: {e}");
        }
    }

    if opts.verbose {
        eprintln!("[antlane run] session={session_id} exited with code {exit_code}");
    }
    exit_code
}

pub fn format_default_app_policy(policy: &DefaultAppPolicy) -> String {
    match policy {
        DefaultAppPolicy::Direct => "直连 (direct)".to_string(),
        DefaultAppPolicy::Block => "阻止 (block)".to_string(),
        DefaultAppPolicy::Proxy {
            mihomo_target,
            allow_quic,
        } => {
            let target = mihomo_target.as_deref().unwrap_or("自动分流");
            if *allow_quic {
                format!("代理 ({target}, 允许 QUIC)")
            } else {
                format!("代理 ({target})")
            }
        }
    }
}

pub fn format_preset_list(snapshot: &PresetRegistrySnapshot) -> String {
    if snapshot.presets.is_empty() {
        return "当前没有配置方案。".to_string();
    }
    let active_name = snapshot
        .presets
        .iter()
        .find(|p| p.id == snapshot.active_preset_id || p.is_active)
        .map(|p| p.name.as_str())
        .unwrap_or("未知");

    let mut lines = Vec::with_capacity(snapshot.presets.len() + 1);
    lines.push(format!(
        "配置方案列表 (当前激活: {}, revision={}, 共 {} 个):",
        active_name,
        snapshot.revision,
        snapshot.presets.len()
    ));

    for p in &snapshot.presets {
        let active = p.is_active || p.id == snapshot.active_preset_id;
        let marker = if active { "*" } else { " " };
        let builtin_tag = if p.is_builtin { " [内置]" } else { "" };
        let user_switch = if p.allow_standard_user_switch {
            "普通用户可切换"
        } else {
            "仅管理员"
        };
        let policy = format_default_app_policy(&p.default_app_policy);
        let mode = format_mihomo_mode(p.mihomo_mode);

        let mut warnings = Vec::new();
        if !p.profile_valid {
            warnings.push("订阅缺失");
        }
        if !p.template_valid {
            warnings.push("模板缺失");
        }
        if !p.proxies_valid {
            warnings.push("独立代理缺失");
        }
        let mut status_suffix = String::new();
        if !warnings.is_empty() || !p.reference_errors.is_empty() {
            let mut details = warnings
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>();
            for err in &p.reference_errors {
                if !details.iter().any(|d| d == err) {
                    details.push(err.clone());
                }
            }
            status_suffix = format!(" | 告警: {}", details.join("; "));
        }

        lines.push(format!(
            "{marker} {}{} ({}) | 默认策略: {} | 规则: {}/{} 启用 | 模式: {} | {}{}",
            p.name,
            builtin_tag,
            p.id,
            policy,
            p.enabled_rules_count,
            p.rules_count,
            mode,
            user_switch,
            status_suffix
        ));
    }

    lines.join("\n")
}

pub fn resolve_preset_target<'a>(
    presets: &'a [PresetSummary],
    query: &str,
) -> Result<&'a PresetSummary, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err("配置方案名称或 UUID 不能为空。".to_string());
    }

    if let Ok(target_id) = Uuid::parse_str(trimmed) {
        if let Some(found) = presets.iter().find(|p| p.id == target_id) {
            return Ok(found);
        }
        return Err(format!(
            "未找到 ID 为 {target_id} 的配置方案；可运行 `antlane preset list` 查看可用方案。"
        ));
    }

    let exact_matches: Vec<&PresetSummary> = presets
        .iter()
        .filter(|p| p.name == trimmed || p.name.trim() == trimmed)
        .collect();
    if exact_matches.len() == 1 {
        return Ok(exact_matches[0]);
    }
    if exact_matches.len() > 1 {
        let ids = exact_matches
            .iter()
            .map(|p| p.id.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "存在多个名为「{trimmed}」的配置方案（{ids}），请改用 UUID 切换。"
        ));
    }

    let query_lower = trimmed.to_lowercase();
    let ci_matches: Vec<&PresetSummary> = presets
        .iter()
        .filter(|p| p.name.trim().to_lowercase() == query_lower)
        .collect();
    if ci_matches.len() == 1 {
        return Ok(ci_matches[0]);
    }
    if ci_matches.len() > 1 {
        let candidates = ci_matches
            .iter()
            .map(|p| format!("{} ({})", p.name, p.id))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(format!(
            "名称「{trimmed}」不区分大小写匹配到多个配置方案（{candidates}），请使用精确名称或 UUID。"
        ));
    }

    Err(format!(
        "未找到名为「{trimmed}」的配置方案；可运行 `antlane preset list` 查看可用方案。"
    ))
}

pub fn handle_preset_switch_response(
    preset_name: &str,
    resp: IpcResponse,
) -> (i32, Vec<String>, Vec<String>) {
    let mut stdout_lines = Vec::new();
    let mut stderr_lines = Vec::new();
    match resp {
        IpcResponse::PresetSwitched { result } => {
            for w in &result.warnings {
                stderr_lines.push(format!("antlane preset: 警告：{w}"));
            }
            if let Some(err) = result.apply_error {
                stderr_lines.push(format!(
                    "antlane preset: 配置方案「{preset_name}」({}) 已提交切换 (committed={})，但应用失败: {err}",
                    result.active_preset_id, result.committed
                ));
                (1, stdout_lines, stderr_lines)
            } else if result.committed {
                stdout_lines.push(format!(
                    "已切换到配置方案「{preset_name}」({})",
                    result.active_preset_id
                ));
                (0, stdout_lines, stderr_lines)
            } else {
                stdout_lines.push(format!(
                    "当前已处于配置方案「{preset_name}」({})，无需切换",
                    result.active_preset_id
                ));
                (0, stdout_lines, stderr_lines)
            }
        }
        IpcResponse::Error { message } => {
            stderr_lines.push(format!("antlane preset: 切换失败: {message}"));
            (1, stdout_lines, stderr_lines)
        }
        other => {
            stderr_lines.push(format!("antlane preset: 服务返回了意外的响应: {other:?}"));
            (1, stdout_lines, stderr_lines)
        }
    }
}

fn execute_preset_list() -> i32 {
    match ipc::send_request_with_timeout(&IpcRequest::ListPresets, ipc::DEFAULT_IPC_TIMEOUT) {
        Ok(IpcResponse::Presets { data }) => {
            println!("{}", format_preset_list(&data));
            0
        }
        Ok(IpcResponse::Error { message }) => {
            eprintln!("antlane preset list: {message}");
            1
        }
        Ok(other) => {
            eprintln!("antlane preset list: 服务返回了意外的响应: {other:?}");
            1
        }
        Err(e) => {
            eprintln!("antlane preset list: {e}");
            1
        }
    }
}

fn execute_preset_use(target: &str) -> i32 {
    let snapshot =
        match ipc::send_request_with_timeout(&IpcRequest::ListPresets, ipc::DEFAULT_IPC_TIMEOUT) {
            Ok(IpcResponse::Presets { data }) => data,
            Ok(IpcResponse::Error { message }) => {
                eprintln!("antlane preset use: {message}");
                return 1;
            }
            Ok(other) => {
                eprintln!("antlane preset use: 服务返回了意外的响应: {other:?}");
                return 1;
            }
            Err(e) => {
                eprintln!("antlane preset use: {e}");
                return 1;
            }
        };

    let matched = match resolve_preset_target(&snapshot.presets, target) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("antlane preset use: {msg}");
            return 1;
        }
    };

    let switch_timeout = Duration::from_secs(90);
    let resp = match ipc::send_request_with_timeout(
        &IpcRequest::SwitchPreset {
            preset_id: matched.id,
        },
        switch_timeout,
    ) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("antlane preset use: {e}");
            return 1;
        }
    };

    let (code, stdout_lines, stderr_lines) = handle_preset_switch_response(&matched.name, resp);
    for line in stdout_lines {
        println!("{line}");
    }
    for line in stderr_lines {
        eprintln!("{line}");
    }
    code
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliMixedInboundSummary {
    pub enabled: bool,
    pub listening: bool,
    pub runtime_listening: bool,
    pub port: u16,
    pub listen_scope: String,
    pub listen_addr: Option<String>,
    pub url: Option<String>,
    pub config_syncing: bool,
    pub firewall_rule_synced: bool,
    pub firewall_error: Option<String>,
    pub lan_guarded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliWslInboundSummary {
    pub enabled: bool,
    pub listening: bool,
    pub port: u16,
    pub mode: String,
    pub listen_addr: Option<String>,
    pub url: Option<String>,
    pub target_override: Option<String>,
    pub target_stale: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliCustomListenerSummary {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub listening: bool,
    pub protocol: String,
    pub port: u16,
    pub listen_scope: String,
    pub listen_addr: Option<String>,
    pub url: Option<String>,
    pub has_auth: bool,
    pub target_override: Option<String>,
    pub target_stale: bool,
    pub bypass_lan: bool,
    pub fail_closed: bool,
    pub blocked_by_fail_closed: bool,
    pub config_syncing: bool,
    pub firewall_rule_synced: bool,
    pub last_error: Option<String>,
    pub lan_guarded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliInboundListSnapshot {
    pub mihomo_running: bool,
    pub mihomo_mode: String,
    pub mixed: CliMixedInboundSummary,
    pub wsl: CliWslInboundSummary,
    pub custom_listeners: Vec<CliCustomListenerSummary>,
}

fn format_listener_protocol(protocol: InboundListenerProtocol) -> &'static str {
    match protocol {
        InboundListenerProtocol::Mixed => "mixed",
        InboundListenerProtocol::Socks5 => "socks5",
        InboundListenerProtocol::Http => "http",
    }
}

fn format_listen_scope(scope: InboundListenScope) -> &'static str {
    match scope {
        InboundListenScope::Loopback => "loopback",
        InboundListenScope::Lan => "lan",
    }
}

fn format_wsl_mode(mode: WslProxyMode) -> &'static str {
    match mode {
        WslProxyMode::Auto => "auto",
        WslProxyMode::Transparent => "transparent",
        WslProxyMode::Port => "port",
    }
}

pub fn format_proxy_url(protocol: InboundListenerProtocol, port: u16) -> String {
    match protocol {
        InboundListenerProtocol::Socks5 => format!("socks5h://127.0.0.1:{port}"),
        InboundListenerProtocol::Mixed | InboundListenerProtocol::Http => {
            format!("http://127.0.0.1:{port}")
        }
    }
}

impl CliInboundListSnapshot {
    pub fn from_user_status(status: &UserEngineStatus) -> Self {
        let mihomo_running = status.mihomo.running;
        let mihomo_mode = format_mihomo_mode(status.mihomo.mode).to_string();

        let lan_guard_active = status.automation.lan_guard_active;
        let mixed_active_port = status.mihomo.mixed_port.filter(|&p| p > 0);
        let mixed_enabled = status.mihomo.mixed_port_enabled;
        let mixed_allow_lan = status.mihomo.mixed_allow_lan;
        let effective_mixed_lan = mixed_allow_lan && !lan_guard_active;
        let mixed_lan_guarded = mixed_allow_lan && lan_guard_active;
        let mixed_listen_scope = if mixed_allow_lan { "lan" } else { "loopback" };
        let configured_mixed_port = status.mihomo.configured_mixed_port;
        let mixed_port = mixed_active_port.unwrap_or(configured_mixed_port);
        let expected_mixed_addr = format!(
            "{}:{configured_mixed_port}",
            if effective_mixed_lan {
                "0.0.0.0"
            } else {
                "127.0.0.1"
            }
        );
        let runtime_listening = mihomo_running && mixed_active_port.is_some();
        let actual_mixed_addr = runtime_listening.then(|| {
            status
                .mihomo
                .mixed_listen_addr
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    format!(
                        "{}:{mixed_port}",
                        if effective_mixed_lan {
                            "0.0.0.0"
                        } else {
                            "127.0.0.1"
                        }
                    )
                })
        });
        let mixed_runtime_matches = if mixed_enabled {
            runtime_listening && actual_mixed_addr.as_deref() == Some(expected_mixed_addr.as_str())
        } else {
            !runtime_listening
        };
        let mixed_config_syncing = runtime_listening && !mixed_runtime_matches;
        let mixed_listening = runtime_listening && mixed_enabled && mixed_runtime_matches;
        let mixed_fw_synced =
            mixed_listening && effective_mixed_lan && status.mihomo.mixed_firewall_rule_synced;
        let mixed_fw_error =
            if mixed_config_syncing || !effective_mixed_lan || !mixed_listening {
                None
            } else {
                status.mihomo.mixed_firewall_error.clone()
            };
        let mixed = CliMixedInboundSummary {
            enabled: mixed_enabled,
            listening: mixed_listening,
            runtime_listening,
            port: mixed_port,
            listen_scope: mixed_listen_scope.to_string(),
            listen_addr: actual_mixed_addr,
            url: mixed_listening
                .then(|| format_proxy_url(InboundListenerProtocol::Mixed, mixed_port)),
            config_syncing: mixed_config_syncing,
            firewall_rule_synced: mixed_fw_synced,
            firewall_error: mixed_fw_error,
            lan_guarded: mixed_lan_guarded,
        };

        let wsl_active_port = status.wsl_status.active_port.filter(|&p| p > 0);
        let wsl_enabled = status.wsl_proxy_enabled && status.wsl_proxy_port_enabled;
        let wsl_listening = mihomo_running && wsl_enabled && wsl_active_port.is_some();
        let wsl_port = wsl_active_port.unwrap_or(status.wsl_proxy_port);
        let wsl_listen_addr = if wsl_listening {
            if status.wsl_status.active_listen_ips.is_empty() {
                Some(format!("127.0.0.1:{wsl_port}"))
            } else {
                Some(
                    status
                        .wsl_status
                        .active_listen_ips
                        .iter()
                        .map(|ip| format!("{ip}:{wsl_port}"))
                        .collect::<Vec<_>>()
                        .join(", "),
                )
            }
        } else {
            None
        };
        let wsl = CliWslInboundSummary {
            enabled: wsl_enabled,
            listening: wsl_listening,
            port: wsl_port,
            mode: format_wsl_mode(status.wsl_proxy_mode).to_string(),
            listen_addr: wsl_listen_addr,
            url: wsl_listening.then(|| format_proxy_url(InboundListenerProtocol::Mixed, wsl_port)),
            target_override: None,
            target_stale: status.wsl_status.target_stale,
        };

        let custom_listeners = status
            .custom_listeners
            .iter()
            .map(|listener| {
                let rt = status
                    .mihomo
                    .custom_listeners_runtime
                    .iter()
                    .find(|r| r.id == listener.id);
                let fp = listener.runtime_fingerprint();
                let runtime_matches = rt.is_some_and(|r| {
                    custom_listener_runtime_matches_config(
                        listener.protocol,
                        listener.listen_scope,
                        listener.port,
                        Some(&fp),
                        r,
                    )
                });
                let config_syncing =
                    mihomo_running && listener.enabled && rt.is_some_and(|r| r.listening) && !runtime_matches;
                let listening = mihomo_running && listener.enabled && runtime_matches;
                let blocked_by_fail_closed = listening && rt.is_some_and(|r| r.blocked_by_fail_closed);
                let target_stale = listening && rt.is_some_and(|r| r.target_stale);
                let lan_guarded = listener.listen_scope == InboundListenScope::Lan
                    && rt.is_some_and(|r| r.lan_suppressed_by_guard);
                let url = (listening && !blocked_by_fail_closed && listener.port > 0)
                    .then(|| format_proxy_url(listener.protocol, listener.port));
                CliCustomListenerSummary {
                    id: listener.id,
                    name: listener.name.clone(),
                    enabled: listener.enabled,
                    listening,
                    protocol: format_listener_protocol(listener.protocol).to_string(),
                    port: listener.port,
                    listen_scope: format_listen_scope(listener.listen_scope).to_string(),
                    listen_addr: rt.and_then(|r| r.listen_addr.clone()),
                    url,
                    has_auth: listener.has_auth,
                    target_override: listener.target_override.clone(),
                    target_stale,
                    bypass_lan: listener.bypass_lan,
                    fail_closed: listener.fail_closed,
                    blocked_by_fail_closed,
                    config_syncing,
                    firewall_rule_synced: !lan_guarded
                        && listening
                        && rt.is_some_and(|r| r.firewall_rule_synced),
                    last_error: if config_syncing || lan_guarded {
                        None
                    } else {
                        rt.and_then(|r| r.last_error.clone())
                    },
                    lan_guarded,
                }
            })
            .collect();

        Self {
            mihomo_running,
            mihomo_mode,
            mixed,
            wsl,
            custom_listeners,
        }
    }

    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "mihomo_running": self.mihomo_running,
            "mihomo_mode": self.mihomo_mode,
            "mixed": {
                "enabled": self.mixed.enabled,
                "listening": self.mixed.listening,
                "runtime_listening": self.mixed.runtime_listening,
                "port": self.mixed.port,
                "listen_scope": self.mixed.listen_scope,
                "listen_addr": self.mixed.listen_addr,
                "url": self.mixed.url,
                "config_syncing": self.mixed.config_syncing,
                "firewall_rule_synced": self.mixed.firewall_rule_synced,
                "firewall_error": self.mixed.firewall_error,
                "lan_guarded": self.mixed.lan_guarded,
            },
            "wsl": {
                "enabled": self.wsl.enabled,
                "listening": self.wsl.listening,
                "port": self.wsl.port,
                "mode": self.wsl.mode,
                "listen_addr": self.wsl.listen_addr,
                "url": self.wsl.url,
                "target_override": self.wsl.target_override,
                "target_stale": self.wsl.target_stale,
            },
            "custom_listeners": self.custom_listeners.iter().map(|l| {
                serde_json::json!({
                    "id": l.id,
                    "name": l.name,
                    "enabled": l.enabled,
                    "listening": l.listening,
                    "protocol": l.protocol,
                    "port": l.port,
                    "listen_scope": l.listen_scope,
                    "listen_addr": l.listen_addr,
                    "url": l.url,
                    "has_auth": l.has_auth,
                    "target_override": l.target_override,
                    "target_stale": l.target_stale,
                    "bypass_lan": l.bypass_lan,
                    "fail_closed": l.fail_closed,
                    "blocked_by_fail_closed": l.blocked_by_fail_closed,
                    "config_syncing": l.config_syncing,
                    "firewall_rule_synced": l.firewall_rule_synced,
                    "last_error": l.last_error,
                    "lan_guarded": l.lan_guarded,
                })
            }).collect::<Vec<_>>(),
        })
    }
}

fn inbound_state_label(
    mihomo_running: bool,
    enabled: bool,
    listening: bool,
    blocked_by_fail_closed: bool,
    config_syncing: bool,
) -> &'static str {
    if !enabled {
        "已禁用"
    } else if !mihomo_running {
        "内核未运行"
    } else if config_syncing {
        "重载中"
    } else if blocked_by_fail_closed {
        "已阻断 (fail-closed)"
    } else if listening {
        "监听中"
    } else {
        "未监听"
    }
}

pub fn format_inbound_list(snapshot: &CliInboundListSnapshot) -> String {
    let core_state = if snapshot.mihomo_running {
        "运行中"
    } else {
        "未运行"
    };
    let mut lines = Vec::with_capacity(snapshot.custom_listeners.len() + 3);
    lines.push(format!(
        "入站监听列表 (内置内核: {}, 模式: {}, 自定义监听: {} 个):",
        core_state,
        snapshot.mihomo_mode,
        snapshot.custom_listeners.len()
    ));

    let mixed_drift_disabled = !snapshot.mixed.enabled && snapshot.mixed.runtime_listening;
    let mixed_stale_lan_exposure = snapshot.mixed.runtime_listening
        && snapshot.mixed.config_syncing
        && snapshot
            .mixed
            .listen_addr
            .as_deref()
            .is_some_and(|a| a.starts_with("0.0.0.0:"))
        && (!snapshot.mixed.enabled || snapshot.mixed.listen_scope != "lan");
    let mixed_marker = if mixed_drift_disabled || mixed_stale_lan_exposure {
        "!"
    } else if snapshot.mixed.listening {
        "*"
    } else {
        " "
    };
    let mixed_state = if mixed_drift_disabled {
        "配置已禁用（仍在监听）"
    } else {
        inbound_state_label(
            snapshot.mihomo_running,
            snapshot.mixed.enabled,
            snapshot.mixed.listening,
            false,
            snapshot.mixed.config_syncing,
        )
    };
    let mut mixed_parts = vec![
        format!("{mixed_marker} mixed (主 Mixed 端口) | {mixed_state}"),
        format!("mixed / {}", snapshot.mixed.listen_scope),
    ];
    if let Some(addr) = &snapshot.mixed.listen_addr {
        mixed_parts.push(addr.clone());
    } else if snapshot.mixed.port > 0 {
        mixed_parts.push(format!("端口: {}", snapshot.mixed.port));
    }
    if let Some(url) = &snapshot.mixed.url {
        mixed_parts.push(url.clone());
    }
    if mixed_stale_lan_exposure {
        mixed_parts.push("警告: 旧 LAN 监听仍对外开放".to_string());
    }
    if snapshot.mixed.lan_guarded {
        mixed_parts.push("LAN Guard 保护中".to_string());
    } else if snapshot.mixed.listen_scope == "lan"
        && snapshot.mixed.listening
        && !snapshot.mixed.config_syncing
    {
        mixed_parts.push(if snapshot.mixed.firewall_rule_synced {
            "防火墙已同步".to_string()
        } else {
            "防火墙未同步".to_string()
        });
    }
    if let Some(err) = &snapshot.mixed.firewall_error {
        mixed_parts.push(format!("错误: {err}"));
    }
    lines.push(mixed_parts.join(" | "));

    let wsl_marker = if snapshot.wsl.listening { "*" } else { " " };
    let wsl_state = inbound_state_label(
        snapshot.mihomo_running,
        snapshot.wsl.enabled,
        snapshot.wsl.listening,
        false,
        false,
    );
    let mut wsl_parts = vec![
        format!("{wsl_marker} wsl (WSL 2 端口) | {wsl_state}"),
        format!("模式: {}", snapshot.wsl.mode),
    ];
    if let Some(addr) = &snapshot.wsl.listen_addr {
        wsl_parts.push(addr.clone());
    } else if snapshot.wsl.port > 0 {
        wsl_parts.push(format!("端口: {}", snapshot.wsl.port));
    }
    if let Some(url) = &snapshot.wsl.url {
        wsl_parts.push(url.clone());
    }
    if let Some(target) = &snapshot.wsl.target_override {
        wsl_parts.push(format!("分流: {target}"));
    }
    if snapshot.wsl.target_stale {
        wsl_parts.push("目标失效".to_string());
    }
    lines.push(wsl_parts.join(" | "));

    for l in &snapshot.custom_listeners {
        let marker = if l.listening && !l.blocked_by_fail_closed {
            "*"
        } else {
            " "
        };
        let state = inbound_state_label(
            snapshot.mihomo_running,
            l.enabled,
            l.listening,
            l.blocked_by_fail_closed,
            l.config_syncing,
        );
        let mut parts = vec![
            format!("{marker} {} ({}) | {state}", l.name, l.id),
            format!("{} / {}", l.protocol, l.listen_scope),
        ];
        if let Some(addr) = &l.listen_addr {
            parts.push(addr.clone());
        } else if l.port > 0 {
            parts.push(format!("端口: {}", l.port));
        }
        if let Some(url) = &l.url {
            parts.push(url.clone());
        }
        if l.has_auth {
            parts.push("认证".to_string());
        }
        if let Some(target) = &l.target_override {
            parts.push(format!("分流: {target}"));
        }
        if l.target_stale {
            parts.push("目标失效".to_string());
        }
        if l.fail_closed {
            parts.push("防泄漏".to_string());
        }
        if l.lan_guarded {
            parts.push("LAN Guard 保护中".to_string());
        } else if l.listen_scope == "lan" && !l.config_syncing {
            parts.push(if l.firewall_rule_synced {
                "防火墙已同步".to_string()
            } else {
                "防火墙未同步".to_string()
            });
        }
        if let Some(err) = &l.last_error {
            parts.push(format!("错误: {err}"));
        }
        lines.push(parts.join(" | "));
    }

    lines.join("\n")
}

fn resolve_builtin_mixed_url(snapshot: &CliInboundListSnapshot) -> Result<String, String> {
    if !snapshot.mihomo_running {
        return Err("内置内核未运行，主 Mixed 端口当前不可用。".to_string());
    }
    if !snapshot.mixed.enabled {
        return Err("主 Mixed 端口未启用。".to_string());
    }
    if !snapshot.mixed.listening {
        return Err("主 Mixed 端口当前未在监听。".to_string());
    }
    snapshot
        .mixed
        .url
        .clone()
        .ok_or_else(|| "主 Mixed 端口未分配有效监听端口。".to_string())
}

fn resolve_builtin_wsl_url(
    status: &UserEngineStatus,
    snapshot: &CliInboundListSnapshot,
) -> Result<String, String> {
    if !snapshot.mihomo_running {
        return Err("内置内核未运行，WSL 2 代理端口当前不可用。".to_string());
    }
    if !status.wsl_proxy_enabled {
        return Err("WSL 2 代理未启用。".to_string());
    }
    if !status.wsl_proxy_port_enabled {
        return Err("WSL 2 代理端口模式未启用。".to_string());
    }
    if !snapshot.wsl.listening {
        return Err("WSL 2 代理端口当前未在监听。".to_string());
    }
    snapshot
        .wsl
        .url
        .clone()
        .ok_or_else(|| "WSL 2 代理端口未分配有效监听端口。".to_string())
}

pub fn resolve_inbound_url(status: &UserEngineStatus, target: &str) -> Result<String, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("入站监听名称、UUID 或别名不能为空。".to_string());
    }

    let snapshot = CliInboundListSnapshot::from_user_status(status);
    let query_lower = trimmed.to_lowercase();

    if query_lower == "builtin:mixed" {
        return resolve_builtin_mixed_url(&snapshot);
    }
    if query_lower == "builtin:wsl" {
        return resolve_builtin_wsl_url(status, &snapshot);
    }

    if query_lower == "mixed" || query_lower == "wsl" {
        let conflicts: Vec<&CliCustomListenerSummary> = snapshot
            .custom_listeners
            .iter()
            .filter(|l| l.name.trim().to_lowercase() == query_lower)
            .collect();
        if !conflicts.is_empty() {
            let conflict_list = conflicts
                .iter()
                .map(|l| format!("{} ({})", l.name, l.id))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "名称「{trimmed}」同时匹配内置入站别名与自定义入站监听（{conflict_list}）。请使用 `builtin:{query_lower}` 查询内置端口，或直接传入自定义监听 UUID。"
            ));
        }
        return if query_lower == "mixed" {
            resolve_builtin_mixed_url(&snapshot)
        } else {
            resolve_builtin_wsl_url(status, &snapshot)
        };
    }

    let matched = if let Ok(target_id) = Uuid::parse_str(trimmed) {
        snapshot
            .custom_listeners
            .iter()
            .find(|l| l.id == target_id)
            .ok_or_else(|| {
                format!(
                    "未找到 ID 为 {target_id} 的自定义入站监听；可运行 `antlane inbound list` 查看可用监听。"
                )
            })?
    } else {
        let exact_matches: Vec<&CliCustomListenerSummary> = snapshot
            .custom_listeners
            .iter()
            .filter(|l| l.name == trimmed || l.name.trim() == trimmed)
            .collect();
        if exact_matches.len() == 1 {
            exact_matches[0]
        } else if exact_matches.len() > 1 {
            let ids = exact_matches
                .iter()
                .map(|l| l.id.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(format!(
                "存在多个名为「{trimmed}」的自定义入站监听（{ids}），请改用 UUID 查询。"
            ));
        } else {
            let ci_matches: Vec<&CliCustomListenerSummary> = snapshot
                .custom_listeners
                .iter()
                .filter(|l| l.name.trim().to_lowercase() == query_lower)
                .collect();
            if ci_matches.len() == 1 {
                ci_matches[0]
            } else if ci_matches.len() > 1 {
                let candidates = ci_matches
                    .iter()
                    .map(|l| format!("{} ({})", l.name, l.id))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "名称「{trimmed}」不区分大小写匹配到多个自定义入站监听（{candidates}），请使用精确名称或 UUID。"
                ));
            } else {
                return Err(format!(
                    "未找到名为「{trimmed}」的入站监听；可运行 `antlane inbound list` 查看可用监听。"
                ));
            }
        }
    };

    if !snapshot.mihomo_running {
        return Err(format!(
            "内置内核未运行，入站监听「{}」当前不可用。",
            matched.name
        ));
    }
    if !matched.enabled {
        return Err(format!("入站监听「{}」已禁用。", matched.name));
    }
    if matched.config_syncing {
        return Err(format!(
            "入站监听「{}」配置正在重载同步中（当前监听 {}，目标 {}:{}），请稍后重试。",
            matched.name,
            matched.listen_addr.as_deref().unwrap_or("未知"),
            matched.protocol,
            matched.port
        ));
    }
    if matched.blocked_by_fail_closed {
        if status.mihomo.mode == MihomoMode::Direct {
            if matched.target_stale {
                return Err(format!(
                    "入站监听「{}」当前处于直连模式且指定出口目标已失效，已被 fail-closed 阻断。",
                    matched.name
                ));
            }
            return Err(format!(
                "入站监听「{}」当前处于直连模式（Direct），因已启用 fail-closed 且绑定非直连出口已被阻断。",
                matched.name
            ));
        }
        if matched.target_stale {
            return Err(format!(
                "入站监听「{}」因指定出口目标已失效已被 fail-closed 阻断。",
                matched.name
            ));
        }
        return Err(format!(
            "入站监听「{}」已被 fail-closed 策略阻断。",
            matched.name
        ));
    }
    if !matched.listening {
        if let Some(err) = &matched.last_error {
            return Err(format!(
                "入站监听「{}」当前未在监听（{err}）。",
                matched.name
            ));
        }
        return Err(format!("入站监听「{}」当前未在监听。", matched.name));
    }

    matched
        .url
        .clone()
        .ok_or_else(|| format!("入站监听「{}」未分配有效监听端口。", matched.name))
}

fn fetch_user_status(subcmd: &str) -> Result<Box<UserEngineStatus>, i32> {
    match ipc::send_request_with_timeout(&IpcRequest::GetUserStatus, ipc::DEFAULT_IPC_TIMEOUT) {
        Ok(IpcResponse::UserStatus { data }) => Ok(data),
        Ok(IpcResponse::Error { message }) => {
            eprintln!("antlane inbound {subcmd}: {message}");
            Err(1)
        }
        Ok(other) => {
            eprintln!("antlane inbound {subcmd}: 服务返回了意外的响应: {other:?}");
            Err(1)
        }
        Err(e) => {
            eprintln!("antlane inbound {subcmd}: {e}");
            Err(1)
        }
    }
}

fn execute_inbound_list(json: bool) -> i32 {
    let status = match fetch_user_status("list") {
        Ok(s) => s,
        Err(code) => return code,
    };
    let snapshot = CliInboundListSnapshot::from_user_status(&status);
    if json {
        match serde_json::to_string_pretty(&snapshot.to_json_value()) {
            Ok(out) => {
                println!("{out}");
                0
            }
            Err(e) => {
                eprintln!("antlane inbound list: 序列化 JSON 失败: {e}");
                1
            }
        }
    } else {
        println!("{}", format_inbound_list(&snapshot));
        0
    }
}

fn execute_inbound_url(target: &str) -> i32 {
    let status = match fetch_user_status("url") {
        Ok(s) => s,
        Err(code) => return code,
    };
    match resolve_inbound_url(&status, target) {
        Ok(url) => {
            println!("{url}");
            0
        }
        Err(msg) => {
            eprintln!("antlane inbound url: {msg}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_args_preview_redacts_secrets_by_default_and_shows_only_when_requested() {
        assert_eq!(format_args_preview(&[], false), "(none)");
        assert_eq!(format_args_preview(&[], true), "(none)");

        let sensitive = vec![
            OsString::from("-H"),
            OsString::from("Authorization: Bearer sk-secret-12345"),
            OsString::from("https://user:dbpass@api.example.com/v1?api_key=xyz"),
        ];
        let redacted = format_args_preview(&sensitive, false);
        assert!(!redacted.contains("sk-secret-12345"));
        assert!(!redacted.contains("dbpass"));
        assert!(!redacted.contains("api_key"));
        assert!(redacted.contains("3 arg(s) redacted"));
        assert!(redacted.contains("--show-args"));

        let explicit = format_args_preview(&sensitive, true);
        assert!(explicit.contains("Authorization: Bearer sk-secret-12345"));
        assert!(explicit.contains("https://user:dbpass@api.example.com/v1?api_key=xyz"));
    }

    fn make_summary(id: Uuid, name: &str, is_active: bool) -> PresetSummary {
        PresetSummary {
            id,
            name: name.to_string(),
            is_builtin: id == antlane_common::DEFAULT_PRESET_ID,
            is_active,
            default_app_policy: DefaultAppPolicy::Direct,
            rules_count: 2,
            enabled_rules_count: 1,
            active_profile_id: None,
            active_profile_name: None,
            active_routing_template_id: None,
            active_routing_template_name: None,
            mihomo_mode: MihomoMode::Rule,
            group_selections_count: 0,
            group_selections_state: antlane_common::GroupSelectionsState::FreshBlank,
            allow_standard_user_switch: false,
            profile_valid: true,
            template_valid: true,
            proxies_valid: true,
            reference_errors: Vec::new(),
            created_at_ms: 0,
            updated_at_ms: 0,
        }
    }

    #[test]
    fn resolve_preset_target_supports_uuid_exact_and_case_insensitive_unique_names() {
        let work_id = Uuid::new_v4();
        let home_lower_id = Uuid::new_v4();
        let home_upper_id = Uuid::new_v4();
        let presets = vec![
            make_summary(antlane_common::DEFAULT_PRESET_ID, "Default", true),
            make_summary(work_id, "Work US", false),
            make_summary(home_lower_id, "home", false),
            make_summary(home_upper_id, "Home", false),
        ];

        // UUID match
        let by_uuid = resolve_preset_target(&presets, &work_id.to_string()).unwrap();
        assert_eq!(by_uuid.id, work_id);

        // Missing UUID fails
        assert!(resolve_preset_target(&presets, &Uuid::new_v4().to_string()).is_err());

        // Case-insensitive unique match
        let ci_unique = resolve_preset_target(&presets, "work us").unwrap();
        assert_eq!(ci_unique.id, work_id);

        let ci_default = resolve_preset_target(&presets, "DEFAULT").unwrap();
        assert_eq!(ci_default.id, antlane_common::DEFAULT_PRESET_ID);

        // Exact case-sensitive match breaks ambiguity
        let exact_lower = resolve_preset_target(&presets, "home").unwrap();
        assert_eq!(exact_lower.id, home_lower_id);
        let exact_upper = resolve_preset_target(&presets, "Home").unwrap();
        assert_eq!(exact_upper.id, home_upper_id);

        // Case-insensitive ambiguity ("HOME") must error and suggest UUID
        let ambig_err = resolve_preset_target(&presets, "HOME").unwrap_err();
        assert!(ambig_err.contains("UUID"));

        // Missing / empty errors
        assert!(resolve_preset_target(&presets, "NonExistent").is_err());
        assert!(resolve_preset_target(&presets, "   ").is_err());
    }

    #[test]
    fn format_preset_list_and_switch_response_include_markers_warnings_and_exit_codes() {
        let work_id = Uuid::new_v4();
        let mut default_p = make_summary(antlane_common::DEFAULT_PRESET_ID, "Default", true);
        default_p.allow_standard_user_switch = true;
        let mut work_p = make_summary(work_id, "Work", false);
        work_p.default_app_policy = DefaultAppPolicy::Proxy {
            mihomo_target: Some("US".into()),
            allow_quic: true,
        };
        work_p.mihomo_mode = MihomoMode::Global;
        work_p.profile_valid = false;
        work_p.reference_errors.push("订阅文件缺失".into());

        let snap = PresetRegistrySnapshot {
            active_preset_id: antlane_common::DEFAULT_PRESET_ID,
            revision: 7,
            started_at_ms: 0,
            presets: vec![default_p, work_p],
        };
        let formatted = format_preset_list(&snap);
        assert!(formatted.contains("* Default [内置]"));
        assert!(formatted.contains("普通用户可切换"));
        assert!(formatted.contains("代理 (US, 允许 QUIC)"));
        assert!(formatted.contains("订阅缺失"));
        assert!(formatted.contains("订阅文件缺失"));
        assert!(formatted.contains("revision=7"));

        let (code_ok, out_ok, err_ok) = handle_preset_switch_response(
            "Work",
            IpcResponse::PresetSwitched {
                result: antlane_common::PresetSwitchResult {
                    committed: true,
                    active_preset_id: work_id,
                    apply_error: None,
                    warnings: vec!["节点已回退".into()],
                },
            },
        );
        assert_eq!(code_ok, 0);
        assert_eq!(out_ok.len(), 1);
        assert!(err_ok[0].contains("节点已回退"));

        let (code_apply_err, _out_err, err_lines) = handle_preset_switch_response(
            "Work",
            IpcResponse::PresetSwitched {
                result: antlane_common::PresetSwitchResult {
                    committed: true,
                    active_preset_id: work_id,
                    apply_error: Some("WFP failed".into()),
                    warnings: vec![],
                },
            },
        );
        assert_ne!(code_apply_err, 0);
        assert!(err_lines.iter().any(|l| l.contains("WFP failed")));

        let (code_ipc_err, _, err_ipc) = handle_preset_switch_response(
            "Work",
            IpcResponse::Error {
                message: "denied".into(),
            },
        );
        assert_ne!(code_ipc_err, 0);
        assert!(err_ipc[0].contains("denied"));
    }

    fn make_inbound_status() -> (UserEngineStatus, Uuid, Uuid, Uuid, Uuid) {
        use antlane_common::{CustomListenerRuntimeStatus, RedactedCustomListenerInfo, WslRuntimeStatus};

        let dev_http_id = Uuid::new_v4();
        let socks_lower_id = Uuid::new_v4();
        let socks_upper_id = Uuid::new_v4();
        let disabled_id = Uuid::new_v4();

        let mut status = UserEngineStatus::default();
        status.mihomo.running = true;
        status.mihomo.mode = MihomoMode::Rule;
        status.mihomo.mixed_port_enabled = true;
        status.mihomo.mixed_port = Some(7890);
        status.mihomo.configured_mixed_port = 7890;

        status.wsl_proxy_enabled = true;
        status.wsl_proxy_port_enabled = true;
        status.wsl_proxy_mode = WslProxyMode::Port;
        status.wsl_proxy_port = 7898;
        status.wsl_status = WslRuntimeStatus {
            active_port: Some(7898),
            active_listen_ips: vec!["172.24.0.1".to_string(), "127.0.0.1".to_string()],
            target_stale: true,
            ..WslRuntimeStatus::default()
        };

        status.custom_listeners = vec![
            RedactedCustomListenerInfo {
                id: dev_http_id,
                name: "Dev HTTP".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Http,
                port: 17890,
                listen_scope: InboundListenScope::Loopback,
                udp: false,
                has_auth: true,
                target_override: Some("HK Auto".to_string()),
                bypass_lan: true,
                fail_closed: true,
            },
            RedactedCustomListenerInfo {
                id: socks_lower_id,
                name: "socks".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Socks5,
                port: 17891,
                listen_scope: InboundListenScope::Lan,
                udp: true,
                has_auth: false,
                target_override: None,
                bypass_lan: false,
                fail_closed: false,
            },
            RedactedCustomListenerInfo {
                id: socks_upper_id,
                name: "Socks".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Socks5,
                port: 17892,
                listen_scope: InboundListenScope::Loopback,
                udp: true,
                has_auth: false,
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
            RedactedCustomListenerInfo {
                id: disabled_id,
                name: "Disabled Mixed".to_string(),
                enabled: false,
                protocol: InboundListenerProtocol::Mixed,
                port: 17893,
                listen_scope: InboundListenScope::Loopback,
                udp: true,
                has_auth: false,
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
        ];

        status.mihomo.custom_listeners_runtime = vec![
            CustomListenerRuntimeStatus {
                id: dev_http_id,
                listening: true,
                listen_addr: Some("127.0.0.1:17890".to_string()),
                protocol: Some(InboundListenerProtocol::Http),
                config_fingerprint: Some(status.custom_listeners[0].runtime_fingerprint()),
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: false,
                last_error: None,
            },
            CustomListenerRuntimeStatus {
                id: socks_lower_id,
                listening: true,
                listen_addr: Some("0.0.0.0:17891".to_string()),
                protocol: Some(InboundListenerProtocol::Socks5),
                config_fingerprint: Some(status.custom_listeners[1].runtime_fingerprint()),
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: true,
                lan_suppressed_by_guard: false,
                last_error: None,
            },
            CustomListenerRuntimeStatus {
                id: socks_upper_id,
                listening: true,
                listen_addr: Some("127.0.0.1:17892".to_string()),
                protocol: Some(InboundListenerProtocol::Socks5),
                config_fingerprint: Some(status.custom_listeners[2].runtime_fingerprint()),
                target_stale: true,
                blocked_by_fail_closed: true,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: false,
                last_error: Some("目标节点不存在".to_string()),
            },
        ];

        (status, dev_http_id, socks_lower_id, socks_upper_id, disabled_id)
    }

    #[test]
    fn format_inbound_list_displays_all_sections_and_flags() {
        let (status, dev_http_id, _, _, _) = make_inbound_status();
        let snapshot = CliInboundListSnapshot::from_user_status(&status);
        let text = format_inbound_list(&snapshot);

        assert!(text.contains("内置内核: 运行中"));
        assert!(text.contains("模式: rule"));
        assert!(text.contains("自定义监听: 4 个"));
        assert!(text.contains("* mixed (主 Mixed 端口) | 监听中 | mixed / loopback | 127.0.0.1:7890 | http://127.0.0.1:7890"));
        assert!(text.contains("* wsl (WSL 2 端口) | 监听中 | 模式: port | 172.24.0.1:7898, 127.0.0.1:7898 | http://127.0.0.1:7898 | 目标失效"));
        assert!(text.contains(&format!("* Dev HTTP ({dev_http_id}) | 监听中 | http / loopback | 127.0.0.1:17890 | http://127.0.0.1:17890 | 认证 | 分流: HK Auto | 防泄漏")));
        assert!(text.contains("socks5h://127.0.0.1:17891"));
        assert!(text.contains("防火墙已同步"));
        assert!(text.contains("已阻断 (fail-closed)"));
        assert!(text.contains("目标节点不存在"));
        assert!(text.contains("Disabled Mixed"));
        assert!(text.contains("已禁用"));
    }

    #[test]
    fn inbound_list_json_is_strictly_redacted() {
        let (status, _, _, _, _) = make_inbound_status();
        let snapshot = CliInboundListSnapshot::from_user_status(&status);
        let json = serde_json::to_string_pretty(&snapshot.to_json_value()).unwrap();

        assert!(!json.contains("\"password\""));
        assert!(!json.contains("\"username\""));
        assert!(json.contains("\"has_auth\": true"));
        assert!(json.contains("\"mihomo_running\": true"));
        assert!(json.contains("\"mihomo_mode\": \"rule\""));
        assert!(json.contains("\"http://127.0.0.1:7890\""));
        assert!(json.contains("\"http://127.0.0.1:7898\""));
        assert!(json.contains("\"socks5h://127.0.0.1:17891\""));
        assert!(json.contains("\"blocked_by_fail_closed\": true"));
        assert!(json.contains("\"firewall_rule_synced\": true"));
        assert!(json.contains("\"target_override\": \"HK Auto\""));
        assert!(json.contains("\"target_stale\": true"));
    }

    #[test]
    fn resolve_inbound_url_handles_aliases_uuid_exact_ci_ambiguity_and_inactive_states() {
        let (mut status, dev_http_id, socks_lower_id, socks_upper_id, disabled_id) =
            make_inbound_status();

        // Built-in aliases (case-insensitive)
        assert_eq!(
            resolve_inbound_url(&status, "mixed").unwrap(),
            "http://127.0.0.1:7890"
        );
        assert_eq!(
            resolve_inbound_url(&status, "MIXED").unwrap(),
            "http://127.0.0.1:7890"
        );
        assert_eq!(
            resolve_inbound_url(&status, "wsl").unwrap(),
            "http://127.0.0.1:7898"
        );
        assert_eq!(
            resolve_inbound_url(&status, "WSL").unwrap(),
            "http://127.0.0.1:7898"
        );

        // UUID match
        assert_eq!(
            resolve_inbound_url(&status, &dev_http_id.to_string()).unwrap(),
            "http://127.0.0.1:17890"
        );
        assert_eq!(
            resolve_inbound_url(&status, &socks_lower_id.to_string()).unwrap(),
            "socks5h://127.0.0.1:17891"
        );
        // Missing UUID
        assert!(resolve_inbound_url(&status, &Uuid::new_v4().to_string()).is_err());

        // Case-insensitive unique name
        assert_eq!(
            resolve_inbound_url(&status, "dev http").unwrap(),
            "http://127.0.0.1:17890"
        );

        // Exact case-sensitive match breaks ambiguity
        assert_eq!(
            resolve_inbound_url(&status, "socks").unwrap(),
            "socks5h://127.0.0.1:17891"
        );
        let upper_err = resolve_inbound_url(&status, "Socks").unwrap_err();
        assert!(upper_err.contains("fail-closed"));
        assert!(resolve_inbound_url(&status, &socks_upper_id.to_string())
            .unwrap_err()
            .contains("fail-closed"));

        // Case-insensitive ambiguity must error and suggest UUID
        let ambig_err = resolve_inbound_url(&status, "SOCKS").unwrap_err();
        assert!(ambig_err.contains("UUID"));

        // Disabled custom listener
        let disabled_err = resolve_inbound_url(&status, &disabled_id.to_string()).unwrap_err();
        assert!(disabled_err.contains("已禁用"));

        // Missing / empty
        assert!(resolve_inbound_url(&status, "nonexistent").is_err());
        assert!(resolve_inbound_url(&status, "   ").is_err());

        // Disabled mixed / wsl
        status.mihomo.mixed_port_enabled = false;
        assert!(resolve_inbound_url(&status, "mixed")
            .unwrap_err()
            .contains("未启用"));
        status.wsl_proxy_port_enabled = false;
        assert!(resolve_inbound_url(&status, "wsl")
            .unwrap_err()
            .contains("未启用"));

        // Core stopped
        status.mihomo.running = false;
        status.mihomo.mixed_port_enabled = true;
        status.wsl_proxy_port_enabled = true;
        assert!(resolve_inbound_url(&status, "mixed")
            .unwrap_err()
            .contains("内核未运行"));
        assert!(resolve_inbound_url(&status, "wsl")
            .unwrap_err()
            .contains("内核未运行"));
        assert!(resolve_inbound_url(&status, "Dev HTTP")
            .unwrap_err()
            .contains("内核未运行"));
    }

    #[test]
    fn inbound_review_fixes_fail_closed_priority_sync_mismatch_alias_collision_and_direct_mode() {
        use antlane_common::{CustomListenerRuntimeStatus, RedactedCustomListenerInfo};

        let blocked_id = Uuid::new_v4();
        let syncing_id = Uuid::new_v4();
        let alias_mixed_id = Uuid::new_v4();
        let alias_wsl_id = Uuid::new_v4();

        let mut status = UserEngineStatus::default();
        status.mihomo.running = true;
        status.mihomo.mode = MihomoMode::Direct;
        status.mihomo.mixed_port_enabled = true;
        status.mihomo.mixed_port = Some(7890);
        status.mihomo.configured_mixed_port = 7890;
        status.wsl_proxy_enabled = true;
        status.wsl_proxy_port_enabled = true;
        status.wsl_proxy_port = 7898;
        status.wsl_status.active_port = Some(7898);

        status.custom_listeners = vec![
            RedactedCustomListenerInfo {
                id: blocked_id,
                name: "Strict Proxy".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Http,
                port: 18080,
                listen_scope: InboundListenScope::Loopback,
                udp: false,
                has_auth: false,
                target_override: Some("US Node".to_string()),
                bypass_lan: true,
                fail_closed: true,
            },
            RedactedCustomListenerInfo {
                id: syncing_id,
                name: "Reloading".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Mixed,
                port: 28080,
                listen_scope: InboundListenScope::Loopback,
                udp: true,
                has_auth: false,
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
            RedactedCustomListenerInfo {
                id: alias_mixed_id,
                name: "Mixed".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Socks5,
                port: 19001,
                listen_scope: InboundListenScope::Loopback,
                udp: true,
                has_auth: false,
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
            RedactedCustomListenerInfo {
                id: alias_wsl_id,
                name: "WSL".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Http,
                port: 19002,
                listen_scope: InboundListenScope::Loopback,
                udp: false,
                has_auth: false,
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
        ];

        status.mihomo.custom_listeners_runtime = vec![
            // P2-1 & P3-4: listening: true + blocked_by_fail_closed: true + Direct mode + target_stale: false
            CustomListenerRuntimeStatus {
                id: blocked_id,
                listening: true,
                listen_addr: Some("127.0.0.1:18080".to_string()),
                protocol: Some(InboundListenerProtocol::Http),
                config_fingerprint: Some(status.custom_listeners[0].runtime_fingerprint()),
                target_stale: false,
                blocked_by_fail_closed: true,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: false,
                last_error: None,
            },
            // P2-2: hot-reload port mismatch
            CustomListenerRuntimeStatus {
                id: syncing_id,
                listening: true,
                listen_addr: Some("127.0.0.1:18080".to_string()),
                protocol: Some(InboundListenerProtocol::Mixed),
                config_fingerprint: None,
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: false,
                last_error: None,
            },
            // P2-3: alias collisions
            CustomListenerRuntimeStatus {
                id: alias_mixed_id,
                listening: true,
                listen_addr: Some("127.0.0.1:19001".to_string()),
                protocol: Some(InboundListenerProtocol::Socks5),
                config_fingerprint: Some(status.custom_listeners[2].runtime_fingerprint()),
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: false,
                last_error: None,
            },
            CustomListenerRuntimeStatus {
                id: alias_wsl_id,
                listening: true,
                listen_addr: Some("127.0.0.1:19002".to_string()),
                protocol: Some(InboundListenerProtocol::Http),
                config_fingerprint: Some(status.custom_listeners[3].runtime_fingerprint()),
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: false,
                last_error: None,
            },
        ];

        let snapshot = CliInboundListSnapshot::from_user_status(&status);
        let text = format_inbound_list(&snapshot);
        let json = snapshot.to_json_value();

        // P2-1: blocked takes priority over listening, marker is " ", url is None
        let blocked_summary = snapshot
            .custom_listeners
            .iter()
            .find(|l| l.id == blocked_id)
            .unwrap();
        assert!(blocked_summary.blocked_by_fail_closed);
        assert_eq!(blocked_summary.url, None);
        assert!(text.contains(&format!("  Strict Proxy ({blocked_id}) | 已阻断 (fail-closed)")));
        let blocked_json = json["custom_listeners"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == blocked_id.to_string())
            .unwrap();
        assert!(blocked_json["url"].is_null());

        // P3-4: Direct mode + target_stale: false message
        let blocked_err = resolve_inbound_url(&status, &blocked_id.to_string()).unwrap_err();
        assert!(blocked_err.contains("Direct"));
        assert!(!blocked_err.contains("目标已失效"));
        assert!(!blocked_err.contains("因目标失效"));

        // P2-2: hot-reload mismatch yields config_syncing, listening == false, url == None, never returns 28080
        let syncing_summary = snapshot
            .custom_listeners
            .iter()
            .find(|l| l.id == syncing_id)
            .unwrap();
        assert!(!syncing_summary.listening);
        assert!(syncing_summary.config_syncing);
        assert_eq!(syncing_summary.url, None);
        assert!(text.contains(&format!("  Reloading ({syncing_id}) | 重载中")));
        let syncing_err = resolve_inbound_url(&status, "Reloading").unwrap_err();
        assert!(syncing_err.contains("重载同步中"));
        assert!(syncing_err.contains("127.0.0.1:18080"));
        assert!(syncing_err.contains("28080"));
        assert!(!syncing_err.starts_with("http://"));
        assert!(json["custom_listeners"][1]["config_syncing"] == true);

        // P2-3: alias collisions require builtin:<alias> or UUID
        let mixed_err = resolve_inbound_url(&status, "Mixed").unwrap_err();
        assert!(mixed_err.contains("builtin:mixed"));
        assert!(mixed_err.contains(&alias_mixed_id.to_string()));
        let wsl_err = resolve_inbound_url(&status, "WSL").unwrap_err();
        assert!(wsl_err.contains("builtin:wsl"));
        assert!(wsl_err.contains(&alias_wsl_id.to_string()));
        assert_eq!(
            resolve_inbound_url(&status, "builtin:mixed").unwrap(),
            "http://127.0.0.1:7890"
        );
        assert_eq!(
            resolve_inbound_url(&status, "BUILTIN:WSL").unwrap(),
            "http://127.0.0.1:7898"
        );
        assert_eq!(
            resolve_inbound_url(&status, &alias_mixed_id.to_string()).unwrap(),
            "socks5h://127.0.0.1:19001"
        );
        assert_eq!(
            resolve_inbound_url(&status, &alias_wsl_id.to_string()).unwrap(),
            "http://127.0.0.1:19002"
        );
    }

    #[test]
    fn inbound_second_review_protocol_change_and_stale_fail_closed_suppression() {
        use antlane_common::{CustomListenerRuntimeStatus, RedactedCustomListenerInfo};

        let proto_change_id = Uuid::new_v4();
        let edited_blocked_id = Uuid::new_v4();

        let mut status = UserEngineStatus::default();
        status.mihomo.running = true;
        status.mihomo.mode = MihomoMode::Rule;

        let old_blocked_cfg = RedactedCustomListenerInfo {
            id: edited_blocked_id,
            name: "WasBlocked".to_string(),
            enabled: true,
            protocol: InboundListenerProtocol::Http,
            port: 18081,
            listen_scope: InboundListenScope::Loopback,
            udp: false,
            has_auth: false,
            target_override: Some("Dead Node".to_string()),
            bypass_lan: true,
            fail_closed: true,
        };
        let new_edited_cfg = RedactedCustomListenerInfo {
            id: edited_blocked_id,
            name: "WasBlocked".to_string(),
            enabled: true,
            protocol: InboundListenerProtocol::Http,
            port: 28081,
            listen_scope: InboundListenScope::Loopback,
            udp: false,
            has_auth: false,
            target_override: None,
            bypass_lan: true,
            fail_closed: false,
        };

        status.custom_listeners = vec![
            RedactedCustomListenerInfo {
                id: proto_change_id,
                name: "ProtoFlip".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Socks5,
                port: 18080,
                listen_scope: InboundListenScope::Loopback,
                udp: true,
                has_auth: false,
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
            new_edited_cfg,
        ];

        status.mihomo.custom_listeners_runtime = vec![
            // Same-port protocol change: config is Socks5:18080, runtime is still Http:18080
            CustomListenerRuntimeStatus {
                id: proto_change_id,
                listening: true,
                listen_addr: Some("127.0.0.1:18080".to_string()),
                protocol: Some(InboundListenerProtocol::Http),
                config_fingerprint: None,
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: false,
                last_error: None,
            },
            // Previously fail-closed blocked entry edited (port + target + fail_closed changed)
            CustomListenerRuntimeStatus {
                id: edited_blocked_id,
                listening: true,
                listen_addr: Some("127.0.0.1:18081".to_string()),
                protocol: Some(InboundListenerProtocol::Http),
                config_fingerprint: Some(old_blocked_cfg.runtime_fingerprint()),
                target_stale: true,
                blocked_by_fail_closed: true,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: false,
                last_error: None,
            },
        ];

        let snapshot = CliInboundListSnapshot::from_user_status(&status);
        let text = format_inbound_list(&snapshot);

        // Same-port protocol change -> config_syncing, listening == false, url == None, "重载中"
        let proto_summary = snapshot
            .custom_listeners
            .iter()
            .find(|l| l.id == proto_change_id)
            .unwrap();
        assert!(proto_summary.config_syncing);
        assert!(!proto_summary.listening);
        assert_eq!(proto_summary.url, None);
        assert!(text.contains(&format!("  ProtoFlip ({proto_change_id}) | 重载中")));
        let proto_err = resolve_inbound_url(&status, "ProtoFlip").unwrap_err();
        assert!(proto_err.contains("重载同步中"));
        assert!(proto_err.contains("127.0.0.1:18080"));
        assert!(proto_err.contains("socks5:18080"));
        assert!(!proto_err.contains("socks5h://127.0.0.1:18080"));

        // Edited blocked entry -> config_syncing takes precedence, clears stale blocked/target_stale
        let edited_summary = snapshot
            .custom_listeners
            .iter()
            .find(|l| l.id == edited_blocked_id)
            .unwrap();
        assert!(edited_summary.config_syncing);
        assert!(!edited_summary.listening);
        assert!(!edited_summary.blocked_by_fail_closed);
        assert!(!edited_summary.target_stale);
        assert_eq!(edited_summary.url, None);
        assert!(text.contains(&format!("  WasBlocked ({edited_blocked_id}) | 重载中")));
        assert!(!text.contains("目标失效"));
        let edited_err = resolve_inbound_url(&status, "WasBlocked").unwrap_err();
        assert!(edited_err.contains("重载同步中"));
        assert!(!edited_err.contains("因指定出口目标已失效"));
    }

    #[test]
    fn inbound_third_review_clears_stale_firewall_and_error_while_syncing_only() {
        use antlane_common::{CustomListenerRuntimeStatus, RedactedCustomListenerInfo};

        let lan_sync_id = Uuid::new_v4();
        let stopped_err_id = Uuid::new_v4();

        let mut status = UserEngineStatus::default();
        status.mihomo.running = true;
        status.mihomo.mode = MihomoMode::Rule;

        status.custom_listeners = vec![
            RedactedCustomListenerInfo {
                id: lan_sync_id,
                name: "LanReload".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Mixed,
                port: 28080,
                listen_scope: InboundListenScope::Lan,
                udp: true,
                has_auth: false,
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
            RedactedCustomListenerInfo {
                id: stopped_err_id,
                name: "StartFail".to_string(),
                enabled: true,
                protocol: InboundListenerProtocol::Http,
                port: 18082,
                listen_scope: InboundListenScope::Loopback,
                udp: false,
                has_auth: false,
                target_override: None,
                bypass_lan: true,
                fail_closed: false,
            },
        ];

        status.mihomo.custom_listeners_runtime = vec![
            // Old runtime still bound on 18080 while config moved to 28080
            CustomListenerRuntimeStatus {
                id: lan_sync_id,
                listening: true,
                listen_addr: Some("0.0.0.0:18080".to_string()),
                protocol: Some(InboundListenerProtocol::Mixed),
                config_fingerprint: None,
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: true,
                lan_suppressed_by_guard: false,
                last_error: Some("stale error".to_string()),
            },
            // Non-syncing stopped listener with startup failure
            CustomListenerRuntimeStatus {
                id: stopped_err_id,
                listening: false,
                listen_addr: None,
                protocol: None,
                config_fingerprint: None,
                target_stale: false,
                blocked_by_fail_closed: false,
                firewall_rule_synced: false,
                lan_suppressed_by_guard: false,
                last_error: Some("startup failed".to_string()),
            },
        ];

        let snapshot = CliInboundListSnapshot::from_user_status(&status);
        let text = format_inbound_list(&snapshot);

        let lan_summary = snapshot
            .custom_listeners
            .iter()
            .find(|l| l.id == lan_sync_id)
            .unwrap();
        assert!(lan_summary.config_syncing);
        assert!(!lan_summary.listening);
        assert!(!lan_summary.firewall_rule_synced);
        assert_eq!(lan_summary.last_error, None);
        assert!(text.contains(&format!("  LanReload ({lan_sync_id}) | 重载中")));
        assert!(!text.contains("防火墙已同步"));
        assert!(!text.contains("防火墙未同步"));
        assert!(!text.contains("stale error"));

        let stopped_summary = snapshot
            .custom_listeners
            .iter()
            .find(|l| l.id == stopped_err_id)
            .unwrap();
        assert!(!stopped_summary.config_syncing);
        assert!(!stopped_summary.listening);
        assert_eq!(stopped_summary.last_error.as_deref(), Some("startup failed"));
        assert!(text.contains("startup failed"));
    }

    #[test]
    fn inbound_list_reports_mixed_lan_addr_firewall_and_hides_stale_state_while_syncing() {
        let mut status = UserEngineStatus::default();
        status.mihomo.running = true;
        status.mihomo.mode = MihomoMode::Rule;
        status.mihomo.mixed_port_enabled = true;
        status.mihomo.configured_mixed_port = 7897;
        status.mihomo.mixed_port = Some(7897);
        status.mihomo.mixed_allow_lan = true;
        status.mihomo.mixed_listen_addr = Some("0.0.0.0:7897".to_string());
        status.mihomo.mixed_firewall_rule_synced = true;

        let snap = CliInboundListSnapshot::from_user_status(&status);
        assert_eq!(snap.mixed.listen_scope, "lan");
        assert_eq!(snap.mixed.listen_addr.as_deref(), Some("0.0.0.0:7897"));
        assert_eq!(snap.mixed.url.as_deref(), Some("http://127.0.0.1:7897"));
        assert!(!snap.mixed.config_syncing);
        assert!(snap.mixed.firewall_rule_synced);
        let text = format_inbound_list(&snap);
        assert!(text.contains("mixed / lan"));
        assert!(text.contains("0.0.0.0:7897"));
        assert!(text.contains("防火墙已同步"));

        // While runtime is still bound to old loopback addr after enabling LAN, hide stale fw status.
        status.mihomo.mixed_listen_addr = Some("127.0.0.1:7897".to_string());
        status.mihomo.mixed_firewall_rule_synced = false;
        status.mihomo.mixed_firewall_error = Some("stale fw err".to_string());
        let syncing_snap = CliInboundListSnapshot::from_user_status(&status);
        assert!(syncing_snap.mixed.config_syncing);
        assert!(!syncing_snap.mixed.listening);
        assert!(!syncing_snap.mixed.firewall_rule_synced);
        assert_eq!(syncing_snap.mixed.firewall_error, None);
        let syncing_text = format_inbound_list(&syncing_snap);
        assert!(syncing_text.contains("重载中"));
        assert!(!syncing_text.contains("stale fw err"));
    }

    #[test]
    fn inbound_list_surfaces_stale_lan_listener_when_hot_reload_fails() {
        // Case 1: Config disabled mixed port, but runtime still listens on 0.0.0.0:7897.
        let mut status = UserEngineStatus::default();
        status.mihomo.running = true;
        status.mihomo.mode = MihomoMode::Rule;
        status.mihomo.mixed_port_enabled = false;
        status.mihomo.mixed_allow_lan = false;
        status.mihomo.configured_mixed_port = 7897;
        status.mihomo.mixed_port = Some(7897);
        status.mihomo.mixed_listen_addr = Some("0.0.0.0:7897".to_string());

        let snap = CliInboundListSnapshot::from_user_status(&status);
        assert!(snap.mixed.runtime_listening);
        assert!(!snap.mixed.listening);
        assert!(snap.mixed.config_syncing);
        assert_eq!(snap.mixed.listen_addr.as_deref(), Some("0.0.0.0:7897"));
        let text = format_inbound_list(&snap);
        assert!(text.contains("配置已禁用（仍在监听）"));
        assert!(text.contains("0.0.0.0:7897"));
        assert!(text.contains("旧 LAN 监听仍对外开放"));

        // Case 2: Config switched to loopback, but runtime still listens on 0.0.0.0:7897.
        status.mihomo.mixed_port_enabled = true;
        status.mihomo.mixed_allow_lan = false;
        let snap2 = CliInboundListSnapshot::from_user_status(&status);
        assert!(snap2.mixed.runtime_listening);
        assert!(!snap2.mixed.listening);
        assert!(snap2.mixed.config_syncing);
        assert_eq!(snap2.mixed.listen_addr.as_deref(), Some("0.0.0.0:7897"));
        let text2 = format_inbound_list(&snap2);
        assert!(text2.contains("重载中"));
        assert!(text2.contains("旧 LAN 监听仍对外开放"));
    }

    #[test]
    fn inbound_list_respects_lan_guard_without_syncing_or_firewall_error() {
        let lan_id = Uuid::new_v4();
        let mut status = UserEngineStatus::default();
        status.mihomo.running = true;
        status.mihomo.mode = MihomoMode::Rule;
        status.mihomo.mixed_port_enabled = true;
        status.mihomo.configured_mixed_port = 7897;
        status.mihomo.mixed_port = Some(7897);
        status.mihomo.mixed_allow_lan = true;
        status.mihomo.mixed_listen_addr = Some("127.0.0.1:7897".to_string());
        status.mihomo.mixed_firewall_rule_synced = false;
        status.mihomo.mixed_firewall_error = Some("stale fw error".to_string());
        status.automation.lan_guard_active = true;
        status.automation.lan_guard_reason = Some(antlane_common::LanGuardReason::PublicNetwork);

        let lan_listener = antlane_common::RedactedCustomListenerInfo {
            id: lan_id,
            name: "LAN Socks".to_string(),
            enabled: true,
            protocol: InboundListenerProtocol::Socks5,
            port: 17897,
            listen_scope: InboundListenScope::Lan,
            udp: true,
            has_auth: false,
            target_override: None,
            bypass_lan: true,
            fail_closed: false,
        };
        let fp = lan_listener.runtime_fingerprint();
        status.custom_listeners = vec![lan_listener];
        status.mihomo.custom_listeners_runtime = vec![antlane_common::CustomListenerRuntimeStatus {
            id: lan_id,
            listening: true,
            listen_addr: Some("127.0.0.1:17897".to_string()),
            protocol: Some(InboundListenerProtocol::Socks5),
            config_fingerprint: Some(fp),
            target_stale: false,
            blocked_by_fail_closed: false,
            firewall_rule_synced: false,
            lan_suppressed_by_guard: true,
            last_error: Some("stale listener fw error".to_string()),
        }];

        let snap = CliInboundListSnapshot::from_user_status(&status);
        assert!(snap.mixed.listening);
        assert!(!snap.mixed.config_syncing);
        assert!(snap.mixed.lan_guarded);
        assert!(!snap.mixed.firewall_rule_synced);
        assert_eq!(snap.mixed.firewall_error, None);
        assert_eq!(snap.mixed.listen_addr.as_deref(), Some("127.0.0.1:7897"));

        let custom = &snap.custom_listeners[0];
        assert!(custom.listening);
        assert!(!custom.config_syncing);
        assert!(custom.lan_guarded);
        assert!(!custom.firewall_rule_synced);
        assert_eq!(custom.last_error, None);
        assert_eq!(custom.listen_addr.as_deref(), Some("127.0.0.1:17897"));

        let text = format_inbound_list(&snap);
        assert!(text.contains("LAN Guard 保护中"));
        assert!(!text.contains("stale fw error"));
        assert!(!text.contains("stale listener fw error"));
        assert!(!text.contains("重载中"));
        assert!(!text.contains("防火墙未同步"));

        let json = snap.to_json_value();
        assert_eq!(json["mixed"]["lan_guarded"], serde_json::json!(true));
        assert_eq!(
            json["custom_listeners"][0]["lan_guarded"],
            serde_json::json!(true)
        );
    }
}
