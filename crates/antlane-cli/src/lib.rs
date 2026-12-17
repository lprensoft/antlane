pub mod args;
pub mod ipc;
pub mod spawn;

use antlane_common::{
    DefaultAppPolicy, IpcRequest, IpcResponse, MihomoMode, PresetRegistrySnapshot, PresetSummary,
    RunSessionPolicy,
};
use args::{
    parse_top_level, preset_help_text, run_help_text, top_level_help_text, PresetAction,
    RunOptions, TopLevelAction,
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
        Ok(TopLevelAction::Preset(action)) => match action {
            PresetAction::Help => {
                println!("{}", preset_help_text());
                0
            }
            PresetAction::List => execute_preset_list(),
            PresetAction::Use { target } => execute_preset_use(&target),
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

    let resolved = match spawn::resolve_command(&opts.command, opts.cwd.as_deref()) {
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

    let switch_timeout = Duration::from_secs(30);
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
}
