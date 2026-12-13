pub mod args;
pub mod ipc;
pub mod spawn;

use antlane_common::{IpcRequest, IpcResponse, MihomoMode, RunSessionPolicy};
use args::{parse_top_level, run_help_text, top_level_help_text, RunOptions, TopLevelAction};
use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;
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
}
