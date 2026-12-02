use anyhow::{anyhow, bail, Context, Result};
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tracing::debug;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

pub const RELAY_FIREWALL_RULE_NAME: &str = "Antlane Service Transparent Relay";

const RELAY_FIREWALL_RULE_DESCRIPTION: &str =
    "Allows reflected local transparent proxy traffic for AntlaneService";
const NETSH_TIMEOUT: Duration = Duration::from_secs(5);
const CP_OEMCP: u32 = 1;

#[link(name = "kernel32")]
extern "system" {
    fn MultiByteToWideChar(
        code_page: u32,
        dw_flags: u32,
        lp_multi_byte_str: *const u8,
        cb_multi_byte: i32,
        lp_wide_char_str: *mut u16,
        cch_wide_char: i32,
    ) -> i32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NetshOutcome {
    success: bool,
    exit_code: Option<i32>,
    detail: String,
}

/// Strips Windows `\\?\` and `\\?\UNC\` verbatim prefixes while preserving original casing.
pub fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw
        .strip_prefix(r"\\?\UNC\")
        .or_else(|| raw.strip_prefix(r"\\?\unc\"))
    {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn validate_firewall_program_path(exe_path: &Path) -> Result<String> {
    let clean = strip_verbatim_prefix(exe_path);
    let raw = clean.to_string_lossy();
    if raw.chars().any(|c| c.is_control()) {
        bail!("Firewall program path contains invalid control characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Firewall program path cannot be empty");
    }
    if crate::wfp::has_parent_traversal(&clean) {
        bail!("Firewall program path cannot contain '..' traversal");
    }
    let normalized = trimmed.replace('/', "\\");
    if normalized.starts_with(r"\\") {
        bail!("Firewall program path cannot be a UNC path");
    }
    let bytes = normalized.as_bytes();
    if !(bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes[2] == b'\\')
    {
        bail!("Firewall program path must be a local drive absolute path: {trimmed}");
    }
    if !normalized.to_ascii_lowercase().ends_with(".exe") {
        bail!("Firewall program path must point to an .exe executable: {trimmed}");
    }
    Ok(normalized)
}

fn build_delete_relay_rule_args() -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={RELAY_FIREWALL_RULE_NAME}"),
    ]
}

fn build_add_relay_rule_args(exe_path: &Path, relay_port: u16) -> Result<Vec<String>> {
    if relay_port == 0 {
        bail!("Firewall relay port must be non-zero");
    }
    let clean_exe = validate_firewall_program_path(exe_path)?;
    Ok(vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={RELAY_FIREWALL_RULE_NAME}"),
        "dir=in".into(),
        "action=allow".into(),
        format!("program={clean_exe}"),
        "protocol=TCP".into(),
        format!("localport={relay_port}"),
        "profile=any".into(),
        "enable=yes".into(),
        format!("description={RELAY_FIREWALL_RULE_DESCRIPTION}"),
    ])
}

fn netsh_exe_path() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("netsh.exe")
}

fn decode_console_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.trim().to_string();
    }
    if let Ok(len) = i32::try_from(bytes.len()) {
        unsafe {
            let needed = MultiByteToWideChar(
                CP_OEMCP,
                0,
                bytes.as_ptr(),
                len,
                std::ptr::null_mut(),
                0,
            );
            if needed > 0 {
                let mut wide = vec![0u16; needed as usize];
                let written = MultiByteToWideChar(
                    CP_OEMCP,
                    0,
                    bytes.as_ptr(),
                    len,
                    wide.as_mut_ptr(),
                    needed,
                );
                if written > 0 {
                    return String::from_utf16_lossy(&wide[..written as usize])
                        .trim()
                        .to_string();
                }
            }
        }
    }
    String::from_utf8_lossy(bytes).trim().to_string()
}

fn format_netsh_output(stdout: &[u8], stderr: &[u8]) -> String {
    let out = decode_console_bytes(stdout);
    let err = decode_console_bytes(stderr);
    match (out.is_empty(), err.is_empty()) {
        (true, true) => String::new(),
        (false, true) => out,
        (true, false) => err,
        (false, false) => format!("{out} | {err}"),
    }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut r) = pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    })
}

fn run_command_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<NetshOutcome> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().context("Failed spawning command")?;
    let stdout_thread = spawn_pipe_reader(child.stdout.take());
    let stderr_thread = spawn_pipe_reader(child.stderr.take());

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    bail!("Command timed out after {}ms", timeout.as_millis());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(err.into());
            }
        }
    };

    let stdout_bytes = stdout_thread.join().unwrap_or_default();
    let stderr_bytes = stderr_thread.join().unwrap_or_default();
    Ok(NetshOutcome {
        success: status.success(),
        exit_code: status.code(),
        detail: format_netsh_output(&stdout_bytes, &stderr_bytes),
    })
}

fn run_netsh(args: &[String]) -> Result<NetshOutcome> {
    let netsh = netsh_exe_path();
    let mut cmd = Command::new(&netsh);
    cmd.args(args).creation_flags(CREATE_NO_WINDOW);
    run_command_with_timeout(&mut cmd, NETSH_TIMEOUT)
        .with_context(|| format!("Failed executing {}", netsh.display()))
}

fn ensure_relay_inbound_rule_with<F>(
    exe_path: &Path,
    relay_port: u16,
    mut runner: F,
) -> Result<()>
where
    F: FnMut(&[String]) -> Result<NetshOutcome>,
{
    let add_args = build_add_relay_rule_args(exe_path, relay_port)?;
    let delete_args = build_delete_relay_rule_args();

    // Remove any previous rule (e.g. stale portable path or old dynamic port) before adding.
    // Abort immediately if spawning netsh fails or times out so we do not double-wait on add.
    let del_outcome = runner(&delete_args)?;
    if !del_outcome.success {
        debug!(
            "Pre-cleanup delete of firewall rule '{}' returned {:?}: {}",
            RELAY_FIREWALL_RULE_NAME, del_outcome.exit_code, del_outcome.detail
        );
    }

    let add_outcome = runner(&add_args)?;
    if !add_outcome.success {
        let code = add_outcome
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".into());
        let detail = if add_outcome.detail.is_empty() {
            "no output".to_string()
        } else {
            add_outcome.detail
        };
        return Err(anyhow!(
            "netsh advfirewall add rule failed (exit={code}): {detail}"
        ));
    }
    Ok(())
}

fn remove_relay_inbound_rule_with<F>(mut runner: F) -> Result<bool>
where
    F: FnMut(&[String]) -> Result<NetshOutcome>,
{
    let delete_args = build_delete_relay_rule_args();
    let outcome = runner(&delete_args)?;
    if outcome.success {
        return Ok(true);
    }
    debug!(
        "netsh advfirewall delete rule '{}' returned {:?}: {}",
        RELAY_FIREWALL_RULE_NAME, outcome.exit_code, outcome.detail
    );
    Ok(false)
}

/// Ensures Windows Defender Firewall allows inbound TCP traffic on `relay_port` for `exe_path`
/// across all network profiles so Session 0 WinDivert packet reflection is never silently dropped.
pub fn ensure_relay_inbound_rule(exe_path: &Path, relay_port: u16) -> Result<()> {
    ensure_relay_inbound_rule_with(exe_path, relay_port, run_netsh)
}

/// Removes the managed Windows Defender Firewall relay rule if present.
/// Returns `Ok(true)` if deleted, `Ok(false)` if no matching rule existed or firewall returned non-zero.
pub fn remove_relay_inbound_rule() -> Result<bool> {
    remove_relay_inbound_rule_with(run_netsh)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_verbatim_prefix_preserves_casing_and_spaces() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(
                r"\\?\C:\Program Files\Antlane\antlane-service.exe"
            )),
            PathBuf::from(r"C:\Program Files\Antlane\antlane-service.exe")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\UNC\server\share\antlane-service.exe")),
            PathBuf::from(r"\\server\share\antlane-service.exe")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"D:\Portable\Antlane\antlane-service.exe")),
            PathBuf::from(r"D:\Portable\Antlane\antlane-service.exe")
        );
    }

    #[test]
    fn build_add_relay_rule_args_validates_inputs_and_builds_expected_flags() {
        let args = build_add_relay_rule_args(
            Path::new(r"\\?\C:\Program Files\Antlane\antlane-service.exe"),
            19081,
        )
        .expect("valid path and port should build netsh args");

        assert_eq!(
            args,
            vec![
                "advfirewall",
                "firewall",
                "add",
                "rule",
                "name=Antlane Service Transparent Relay",
                "dir=in",
                "action=allow",
                r"program=C:\Program Files\Antlane\antlane-service.exe",
                "protocol=TCP",
                "localport=19081",
                "profile=any",
                "enable=yes",
                "description=Allows reflected local transparent proxy traffic for AntlaneService",
            ]
        );

        for (bad_path, bad_port) in [
            (r"C:\Program Files\Antlane\antlane-service.exe", 0),
            (r"antlane-service.exe", 19081),
            (r"\\server\share\antlane-service.exe", 19081),
            (r"C:\Program Files\..\Antlane\antlane-service.exe", 19081),
            (r"C:\Program Files\Antlane\antlane-service.dll", 19081),
            ("C:\\Program Files\\Antlane\\antlane-service.exe\n", 19081),
        ] {
            assert!(
                build_add_relay_rule_args(Path::new(bad_path), bad_port).is_err(),
                "expected rejection for path={bad_path:?}, port={bad_port}"
            );
        }
    }

    #[test]
    fn ensure_relay_inbound_rule_with_deletes_then_adds_and_tolerates_missing_prior_rule() {
        let mut recorded_calls: Vec<Vec<String>> = Vec::new();
        ensure_relay_inbound_rule_with(
            Path::new(r"\\?\C:\Program Files\Antlane\antlane-service.exe"),
            19081,
            |args| {
                recorded_calls.push(args.to_vec());
                if args.get(2).map(String::as_str) == Some("delete") {
                    Ok(NetshOutcome {
                        success: false,
                        exit_code: Some(1),
                        detail: "No rules match the specified criteria.".into(),
                    })
                } else {
                    Ok(NetshOutcome {
                        success: true,
                        exit_code: Some(0),
                        detail: "Ok.".into(),
                    })
                }
            },
        )
        .expect("missing prior rule on delete should not fail ensure");

        assert_eq!(recorded_calls.len(), 2);
        assert_eq!(recorded_calls[0], build_delete_relay_rule_args());
        assert_eq!(recorded_calls[1][2], "add");
    }

    #[test]
    fn ensure_relay_inbound_rule_with_validates_before_deleting_and_propagates_add_error() {
        let mut called = false;
        let validation_err =
            ensure_relay_inbound_rule_with(Path::new(r"relative\antlane-service.exe"), 19081, |_| {
                called = true;
                Ok(NetshOutcome {
                    success: true,
                    exit_code: Some(0),
                    detail: String::new(),
                })
            })
            .unwrap_err();
        assert!(!called, "invalid input must fail before invoking netsh delete");
        assert!(validation_err.to_string().contains("absolute path"));

        let add_err = ensure_relay_inbound_rule_with(
            Path::new(r"C:\Program Files\Antlane\antlane-service.exe"),
            19081,
            |args| {
                if args.get(2).map(String::as_str) == Some("delete") {
                    Ok(NetshOutcome {
                        success: true,
                        exit_code: Some(0),
                        detail: String::new(),
                    })
                } else {
                    Ok(NetshOutcome {
                        success: false,
                        exit_code: Some(1),
                        detail: "The Windows Defender Firewall service is not running.".into(),
                    })
                }
            },
        )
        .unwrap_err();
        assert!(add_err.to_string().contains("exit=1"));
        assert!(add_err
            .to_string()
            .contains("Windows Defender Firewall service is not running"));
    }

    #[test]
    fn remove_relay_inbound_rule_with_maps_success_and_missing() {
        let mut seen_args = Vec::new();
        let removed = remove_relay_inbound_rule_with(|args| {
            seen_args = args.to_vec();
            Ok(NetshOutcome {
                success: true,
                exit_code: Some(0),
                detail: "Deleted 1 rule(s).".into(),
            })
        })
        .unwrap();
        assert!(removed);
        assert_eq!(seen_args, build_delete_relay_rule_args());

        let missing = remove_relay_inbound_rule_with(|_| {
            Ok(NetshOutcome {
                success: false,
                exit_code: Some(1),
                detail: "No rules match".into(),
            })
        })
        .unwrap();
        assert!(!missing);
    }

    #[test]
    fn ensure_relay_inbound_rule_with_aborts_when_delete_runner_errors() {
        let mut calls = 0usize;
        let err = ensure_relay_inbound_rule_with(
            Path::new(r"C:\Program Files\Antlane\antlane-service.exe"),
            19081,
            |_| {
                calls += 1;
                Err(anyhow!("Command timed out after 5000ms"))
            },
        )
        .unwrap_err();

        assert_eq!(calls, 1, "must abort immediately without calling add");
        assert!(err.to_string().contains("timed out"));
    }

    #[test]
    fn run_command_with_timeout_completes_fast_and_kills_slow_process() {
        let mut fast_cmd = Command::new("cmd");
        fast_cmd
            .args(["/C", "echo ok"])
            .creation_flags(CREATE_NO_WINDOW);
        let fast = run_command_with_timeout(&mut fast_cmd, Duration::from_secs(5))
            .expect("fast command should succeed");
        assert!(fast.success);
        assert_eq!(fast.detail, "ok");

        let mut slow_cmd = Command::new("powershell");
        slow_cmd
            .args(["-NoProfile", "-Command", "Start-Sleep -Seconds 5"])
            .creation_flags(CREATE_NO_WINDOW);
        let started = Instant::now();
        let err = run_command_with_timeout(&mut slow_cmd, Duration::from_millis(150))
            .expect_err("slow command should time out");
        let elapsed = started.elapsed();

        assert!(err.to_string().contains("timed out"), "unexpected err: {err}");
        assert!(
            elapsed < Duration::from_secs(2),
            "timeout enforcement took too long: {elapsed:?}"
        );
    }
}
