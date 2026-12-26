use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOptions {
    pub target: Option<String>,
    pub proxy: Option<String>,
    pub include_children: bool,
    pub detach: bool,
    pub wait_children: bool,
    pub fail_closed: bool,
    pub allow_quic: bool,
    pub bypass_tailscale: bool,
    pub bypass_lan: bool,
    pub cwd: Option<PathBuf>,
    pub verbose: bool,
    pub quiet: bool,
    pub dry_run: bool,
    pub show_args: bool,
    pub shim_name: Option<String>,
    pub command: OsString,
    pub command_args: Vec<OsString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimAddOptions {
    pub name: String,
    pub command: Option<String>,
    pub target: Option<String>,
    pub proxy: Option<String>,
    pub fail_closed: bool,
    pub include_children: bool,
    pub allow_quic: bool,
    pub bypass_tailscale: bool,
    pub bypass_lan: bool,
    pub cwd: Option<PathBuf>,
    pub extra_args: Vec<String>,
    pub force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimEditOptions {
    pub name: String,
    pub command: Option<String>,
    pub target: Option<String>,
    pub proxy: Option<String>,
    pub clear_route: bool,
    pub fail_closed: Option<bool>,
    pub include_children: Option<bool>,
    pub allow_quic: Option<bool>,
    pub bypass_tailscale: Option<bool>,
    pub bypass_lan: Option<bool>,
    pub cwd: Option<PathBuf>,
    pub clear_cwd: bool,
    pub extra_args: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShimPathSubAction {
    Status,
    Enable,
    Disable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShimAction {
    Add(ShimAddOptions),
    Edit(ShimEditOptions),
    Enable { name: String },
    Disable { name: String },
    Remove { name: String },
    List { json: bool },
    Path { action: ShimPathSubAction },
    Sync,
    Doctor { json: bool },
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresetAction {
    List,
    Use { target: String },
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InboundAction {
    List { json: bool },
    Url { target: String },
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopLevelAction {
    LaunchGui(Vec<OsString>),
    Run(RunOptions),
    Shim(ShimAction),
    Preset(PresetAction),
    Inbound(InboundAction),
    Help { run_subcommand: bool },
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunParseOutcome {
    Run(RunOptions),
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParseError {}

/// Returns whether argv (without argv[0]) passed to `antlane.exe` should be handled
/// by the CLI runner instead of launching the GUI.
pub fn should_dispatch_gui_args_to_cli(args: &[OsString]) -> bool {
    let Some(first) = args.first().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        first,
        "run" | "shim" | "preset" | "inbound" | "help" | "version" | "-h" | "--help" | "-V" | "--version"
    )
}

pub fn parse_top_level(args: &[OsString]) -> Result<TopLevelAction, ParseError> {
    if args.is_empty() {
        return Ok(TopLevelAction::LaunchGui(Vec::new()));
    }

    let first_os = &args[0];
    let Some(first) = first_os.to_str() else {
        return Err(ParseError(
            "未知参数。要透明代理运行程序，请使用 `antlane run <命令> [参数...]`；运行 `antlane --help` 查看用法。"
                .to_string(),
        ));
    };

    match first {
        "run" => match parse_run_args(&args[1..])? {
            RunParseOutcome::Run(opts) => Ok(TopLevelAction::Run(opts)),
            RunParseOutcome::Help => Ok(TopLevelAction::Help {
                run_subcommand: true,
            }),
        },
        "shim" => Ok(TopLevelAction::Shim(parse_shim_args(&args[1..])?)),
        "preset" => Ok(TopLevelAction::Preset(parse_preset_args(&args[1..])?)),
        "inbound" => Ok(TopLevelAction::Inbound(parse_inbound_args(&args[1..])?)),
        "-h" | "--help" => Ok(TopLevelAction::Help {
            run_subcommand: false,
        }),
        "help" => match args.get(1).and_then(|s| s.to_str()) {
            None => Ok(TopLevelAction::Help {
                run_subcommand: false,
            }),
            Some("run") if args.len() == 2 => Ok(TopLevelAction::Help {
                run_subcommand: true,
            }),
            Some("shim") if args.len() == 2 => Ok(TopLevelAction::Shim(ShimAction::Help)),
            Some("preset") if args.len() == 2 => Ok(TopLevelAction::Preset(PresetAction::Help)),
            Some("inbound") if args.len() == 2 => Ok(TopLevelAction::Inbound(InboundAction::Help)),
            Some(other) => Err(ParseError(format!(
                "未知帮助主题 '{other}'。用法: `antlane --help`、`antlane run --help`、`antlane shim --help`、`antlane preset --help` 或 `antlane inbound --help`。"
            ))),
        },
        "version" | "-V" | "--version" => Ok(TopLevelAction::Version),
        "--autostart" | "--takeover-instance" => Ok(TopLevelAction::LaunchGui(args.to_vec())),
        s if s.starts_with('-') => Err(ParseError(format!(
            "未知参数 '{s}'。运行 `antlane --help` 或 `antlane run --help` 查看可用选项。"
        ))),
        other => Err(ParseError(format!(
            "未知子命令 '{other}'。要通过代理运行命令，请使用 `antlane run {other} ...`；运行 `antlane --help` 查看用法。"
        ))),
    }
}

fn next_os_value<'a>(
    args: &'a [OsString],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a OsString, ParseError> {
    *idx += 1;
    args.get(*idx)
        .ok_or_else(|| ParseError(format!("参数 {flag} 缺少值")))
}

fn next_str_value(args: &[OsString], idx: &mut usize, flag: &str) -> Result<String, ParseError> {
    let os_val = next_os_value(args, idx, flag)?;
    let s = os_val
        .to_str()
        .ok_or_else(|| ParseError(format!("参数 {flag} 的值包含无效字符")))?;
    if s.trim().is_empty() {
        return Err(ParseError(format!("参数 {flag} 的值不能为空")));
    }
    Ok(s.to_string())
}

pub fn parse_run_args(args: &[OsString]) -> Result<RunParseOutcome, ParseError> {
    let mut target: Option<String> = None;
    let mut proxy: Option<String> = None;
    let mut include_children = true;
    let mut detach = false;
    let mut wait_children = false;
    let mut fail_closed = false;
    let mut allow_quic = false;
    let mut bypass_tailscale = false;
    let mut bypass_lan = false;
    let mut cwd: Option<PathBuf> = None;
    let mut verbose = false;
    let mut quiet = false;
    let mut dry_run = false;
    let mut show_args = false;

    let mut command: Option<OsString> = None;
    let mut command_args: Vec<OsString> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        let raw = &args[i];
        let Some(s) = raw.to_str() else {
            command = Some(raw.clone());
            command_args = args[i + 1..].to_vec();
            break;
        };

        if s == "--" {
            let cmd = args.get(i + 1).ok_or_else(|| {
                ParseError("`--` 之后缺少要运行的目标程序或命令".to_string())
            })?;
            command = Some(cmd.clone());
            command_args = args[i + 2..].to_vec();
            break;
        }

        if !s.starts_with('-') || s == "-" {
            command = Some(raw.clone());
            command_args = args[i + 1..].to_vec();
            break;
        }

        if s.starts_with("--") {
            let (flag, inline_val) = match s.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (s, None),
            };
            match flag {
                "--help" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --help 不接受值".to_string()));
                    }
                    return Ok(RunParseOutcome::Help);
                }
                "--target" => {
                    let val = match inline_val {
                        Some(v) => {
                            if v.trim().is_empty() {
                                return Err(ParseError("参数 --target 的值不能为空".to_string()));
                            }
                            v.to_string()
                        }
                        None => next_str_value(args, &mut i, "--target")?,
                    };
                    target = Some(val);
                }
                "--proxy" => {
                    let val = match inline_val {
                        Some(v) => {
                            if v.trim().is_empty() {
                                return Err(ParseError("参数 --proxy 的值不能为空".to_string()));
                            }
                            v.to_string()
                        }
                        None => next_str_value(args, &mut i, "--proxy")?,
                    };
                    proxy = Some(val);
                }
                "--cwd" => {
                    let val = match inline_val {
                        Some(v) => {
                            if v.trim().is_empty() {
                                return Err(ParseError("参数 --cwd 的路径不能为空".to_string()));
                            }
                            PathBuf::from(v)
                        }
                        None => {
                            let os_v = next_os_value(args, &mut i, "--cwd")?;
                            if os_v.is_empty() || os_v.to_str().is_some_and(|x| x.trim().is_empty())
                            {
                                return Err(ParseError("参数 --cwd 的路径不能为空".to_string()));
                            }
                            PathBuf::from(os_v)
                        }
                    };
                    cwd = Some(val);
                }
                "--no-children" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --no-children 不接受值".to_string()));
                    }
                    include_children = false;
                }
                "--detach" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --detach 不接受值".to_string()));
                    }
                    detach = true;
                }
                "--wait-children" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --wait-children 不接受值".to_string()));
                    }
                    wait_children = true;
                }
                "--fail-closed" | "--strict" => {
                    if inline_val.is_some() {
                        return Err(ParseError(format!("参数 {flag} 不接受值")));
                    }
                    fail_closed = true;
                }
                "--allow-quic" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --allow-quic 不接受值".to_string()));
                    }
                    allow_quic = true;
                }
                "--bypass-tailscale" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --bypass-tailscale 不接受值".to_string()));
                    }
                    bypass_tailscale = true;
                }
                "--bypass-lan" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --bypass-lan 不接受值".to_string()));
                    }
                    bypass_lan = true;
                }
                "--verbose" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --verbose 不接受值".to_string()));
                    }
                    verbose = true;
                }
                "--quiet" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --quiet 不接受值".to_string()));
                    }
                    quiet = true;
                }
                "--dry-run" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --dry-run 不接受值".to_string()));
                    }
                    dry_run = true;
                }
                "--show-args" => {
                    if inline_val.is_some() {
                        return Err(ParseError("参数 --show-args 不接受值".to_string()));
                    }
                    show_args = true;
                }
                other => {
                    return Err(ParseError(format!(
                        "未知选项 '{other}'。如果这是要传给目标程序的参数，请放在目标命令之后或使用 `--` 分隔；运行 `antlane run --help` 查看支持的参数。"
                    )));
                }
            }
            i += 1;
            continue;
        }

        // Short flags (`-t`, `-dt`, `-t=Japan`, `-tJapan`, ...)
        let rest = &s[1..];
        let mut char_iter = rest.char_indices().peekable();
        while let Some((idx, ch)) = char_iter.next() {
            match ch {
                'h' => {
                    if rest[idx + 1..].starts_with('=') {
                        return Err(ParseError("参数 -h 不接受值".to_string()));
                    }
                    return Ok(RunParseOutcome::Help);
                }
                'd' => detach = true,
                'v' => verbose = true,
                'q' => quiet = true,
                't' | 'p' | 'C' => {
                    let flag_str = match ch {
                        't' => "-t",
                        'p' => "-p",
                        _ => "-C",
                    };
                    let tail = &rest[idx + ch.len_utf8()..];
                    if ch == 'C' {
                        let path_val = if let Some(eq_rest) = tail.strip_prefix('=') {
                            if eq_rest.trim().is_empty() {
                                return Err(ParseError("参数 -C 的路径不能为空".to_string()));
                            }
                            PathBuf::from(eq_rest)
                        } else if !tail.is_empty() {
                            PathBuf::from(tail)
                        } else {
                            let os_v = next_os_value(args, &mut i, flag_str)?;
                            if os_v.is_empty() || os_v.to_str().is_some_and(|x| x.trim().is_empty())
                            {
                                return Err(ParseError("参数 -C 的路径不能为空".to_string()));
                            }
                            PathBuf::from(os_v)
                        };
                        cwd = Some(path_val);
                    } else {
                        let str_val = if let Some(eq_rest) = tail.strip_prefix('=') {
                            if eq_rest.trim().is_empty() {
                                return Err(ParseError(format!(
                                    "参数 {flag_str} 的值不能为空"
                                )));
                            }
                            eq_rest.to_string()
                        } else if !tail.is_empty() {
                            tail.to_string()
                        } else {
                            next_str_value(args, &mut i, flag_str)?
                        };
                        if ch == 't' {
                            target = Some(str_val);
                        } else {
                            proxy = Some(str_val);
                        }
                    }
                    break;
                }
                other => {
                    return Err(ParseError(format!(
                        "未知短选项 '-{other}'（位于 '{s}'）。如果这是要传给目标程序的参数，请放在目标命令之后或使用 `--` 分隔；运行 `antlane run --help` 查看支持的参数。"
                    )));
                }
            }
        }
        i += 1;
    }

    let Some(cmd) = command else {
        return Err(ParseError(
            "缺少要运行的目标程序或命令。用法: `antlane run [选项] [--] <命令> [参数...]`"
                .to_string(),
        ));
    };

    if target.is_some() && proxy.is_some() {
        return Err(ParseError("-t/--target 与 -p/--proxy 不能同时使用".to_string()));
    }
    if detach && wait_children {
        return Err(ParseError("-d/--detach 与 --wait-children 不能同时使用".to_string()));
    }
    if !include_children && wait_children {
        return Err(ParseError(
            "--no-children 与 --wait-children 不能同时使用".to_string(),
        ));
    }
    if verbose && quiet {
        return Err(ParseError("-v/--verbose 与 -q/--quiet 不能同时使用".to_string()));
    }
    if show_args && !dry_run {
        return Err(ParseError("--show-args 仅可与 --dry-run 一起使用".to_string()));
    }

    Ok(RunParseOutcome::Run(RunOptions {
        target,
        proxy,
        include_children,
        detach,
        wait_children,
        fail_closed,
        allow_quic,
        bypass_tailscale,
        bypass_lan,
        cwd,
        verbose,
        quiet,
        dry_run,
        show_args,
        shim_name: None,
        command: cmd,
        command_args,
    }))
}

pub fn parse_shim_args(args: &[OsString]) -> Result<ShimAction, ParseError> {
    let Some(first_os) = args.first() else {
        return Ok(ShimAction::Help);
    };
    let Some(sub) = first_os.to_str() else {
        return Err(ParseError(
            "无效的 shim 子命令参数。运行 `antlane shim --help` 查看用法。".to_string(),
        ));
    };
    match sub {
        "-h" | "--help" | "help" => Ok(ShimAction::Help),
        "list" | "ls" => {
            let mut json = false;
            for arg in &args[1..] {
                match arg.to_str() {
                    Some("--json") => json = true,
                    Some("-h" | "--help") => return Ok(ShimAction::Help),
                    _ => {
                        return Err(ParseError(format!(
                            "`antlane shim list` 不支持参数 '{}'。",
                            arg.to_string_lossy()
                        )));
                    }
                }
            }
            Ok(ShimAction::List { json })
        }
        "sync" => {
            if args.len() > 1 {
                if matches!(args[1].to_str(), Some("-h" | "--help")) && args.len() == 2 {
                    return Ok(ShimAction::Help);
                }
                return Err(ParseError(format!(
                    "`antlane shim sync` 不接受额外参数 '{}'。",
                    args[1].to_string_lossy()
                )));
            }
            Ok(ShimAction::Sync)
        }
        "doctor" => {
            let mut json = false;
            for arg in &args[1..] {
                match arg.to_str() {
                    Some("--json") => json = true,
                    Some("-h" | "--help") => return Ok(ShimAction::Help),
                    _ => {
                        return Err(ParseError(format!(
                            "`antlane shim doctor` 不支持参数 '{}'。",
                            arg.to_string_lossy()
                        )));
                    }
                }
            }
            Ok(ShimAction::Doctor { json })
        }
        "path" => {
            let action = match args.get(1).and_then(|s| s.to_str()) {
                None | Some("status") => ShimPathSubAction::Status,
                Some("enable") => ShimPathSubAction::Enable,
                Some("disable") => ShimPathSubAction::Disable,
                Some("-h" | "--help") => return Ok(ShimAction::Help),
                Some(other) => {
                    return Err(ParseError(format!(
                        "未知 `shim path` 子命令 '{other}'。可用: status, enable, disable。"
                    )));
                }
            };
            if args.len() > 2 {
                return Err(ParseError(format!(
                    "`antlane shim path` 不接受多余参数 '{}'。",
                    args[2].to_string_lossy()
                )));
            }
            Ok(ShimAction::Path { action })
        }
        "enable" | "disable" | "remove" | "rm" | "delete" => {
            let Some(name_os) = args.get(1) else {
                return Err(ParseError(format!(
                    "缺少垫片名称。用法: `antlane shim {sub} <名称>`"
                )));
            };
            if matches!(name_os.to_str(), Some("-h" | "--help")) {
                return Ok(ShimAction::Help);
            }
            if args.len() > 2 {
                return Err(ParseError(format!(
                    "`antlane shim {sub}` 只接受单个垫片名称。"
                )));
            }
            let name = name_os
                .to_str()
                .ok_or_else(|| ParseError("垫片名称包含无效字符".to_string()))?
                .to_string();
            match sub {
                "enable" => Ok(ShimAction::Enable { name }),
                "disable" => Ok(ShimAction::Disable { name }),
                _ => Ok(ShimAction::Remove { name }),
            }
        }
        "add" => parse_shim_add_args(&args[1..]),
        "edit" => parse_shim_edit_args(&args[1..]),
        other => Err(ParseError(format!(
            "未知 shim 子命令 '{other}'。可用: add, edit, enable, disable, remove, list, path, sync, doctor。"
        ))),
    }
}

fn parse_shim_add_args(args: &[OsString]) -> Result<ShimAction, ParseError> {
    if args.is_empty() {
        return Err(ParseError(
            "缺少垫片名称。用法: `antlane shim add <名称> [选项]`".to_string(),
        ));
    }
    let mut name: Option<String> = None;
    let mut command: Option<String> = None;
    let mut target: Option<String> = None;
    let mut proxy: Option<String> = None;
    let mut fail_closed = false;
    let mut include_children = true;
    let mut allow_quic = false;
    let mut bypass_tailscale = false;
    let mut bypass_lan = false;
    let mut cwd: Option<PathBuf> = None;
    let mut extra_args: Vec<String> = Vec::new();
    let mut force = false;

    let mut i = 0usize;
    while i < args.len() {
        let Some(s) = args[i].to_str() else {
            return Err(ParseError("垫片参数包含无效字符".to_string()));
        };
        if s == "-h" || s == "--help" {
            return Ok(ShimAction::Help);
        }
        if !s.starts_with('-') {
            if name.is_none() {
                name = Some(s.to_string());
                i += 1;
                continue;
            }
            return Err(ParseError(format!(
                "`antlane shim add` 遇到多余的位置参数 '{s}'。"
            )));
        }
        let (flag, inline_val) = match s.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (s, None),
        };
        let take_val = |idx: &mut usize, fl: &str, inline: Option<&str>| -> Result<String, ParseError> {
            match inline {
                Some(v) if !v.trim().is_empty() => Ok(v.to_string()),
                Some(_) => Err(ParseError(format!("参数 {fl} 的值不能为空"))),
                None => next_str_value(args, idx, fl),
            }
        };
        match flag {
            "--command" => command = Some(take_val(&mut i, flag, inline_val)?),
            "-t" | "--target" => target = Some(take_val(&mut i, flag, inline_val)?),
            "-p" | "--proxy" => proxy = Some(take_val(&mut i, flag, inline_val)?),
            "--cwd" | "-C" => cwd = Some(PathBuf::from(take_val(&mut i, flag, inline_val)?)),
            "--extra-arg" => extra_args.push(take_val(&mut i, flag, inline_val)?),
            "--strict" | "--fail-closed" => fail_closed = true,
            "--no-children" => include_children = false,
            "--allow-quic" => allow_quic = true,
            "--bypass-tailscale" => bypass_tailscale = true,
            "--bypass-lan" => bypass_lan = true,
            "--force" => force = true,
            other => {
                return Err(ParseError(format!(
                    "未知 `shim add` 选项 '{other}'。运行 `antlane shim --help` 查看支持的参数。"
                )));
            }
        }
        i += 1;
    }

    let Some(name) = name else {
        return Err(ParseError(
            "缺少垫片名称。用法: `antlane shim add <名称> [选项]`".to_string(),
        ));
    };
    if target.is_some() && proxy.is_some() {
        return Err(ParseError("-t/--target 与 -p/--proxy 不能同时使用".to_string()));
    }
    Ok(ShimAction::Add(ShimAddOptions {
        name,
        command,
        target,
        proxy,
        fail_closed,
        include_children,
        allow_quic,
        bypass_tailscale,
        bypass_lan,
        cwd,
        extra_args,
        force,
    }))
}

fn parse_shim_edit_args(args: &[OsString]) -> Result<ShimAction, ParseError> {
    if args.is_empty() {
        return Err(ParseError(
            "缺少垫片名称。用法: `antlane shim edit <名称> [选项]`".to_string(),
        ));
    }
    let mut name: Option<String> = None;
    let mut command: Option<String> = None;
    let mut target: Option<String> = None;
    let mut proxy: Option<String> = None;
    let mut clear_route = false;
    let mut fail_closed: Option<bool> = None;
    let mut include_children: Option<bool> = None;
    let mut allow_quic: Option<bool> = None;
    let mut bypass_tailscale: Option<bool> = None;
    let mut bypass_lan: Option<bool> = None;
    let mut cwd: Option<PathBuf> = None;
    let mut clear_cwd = false;
    let mut extra_args: Option<Vec<String>> = None;

    let mut i = 0usize;
    while i < args.len() {
        let Some(s) = args[i].to_str() else {
            return Err(ParseError("垫片参数包含无效字符".to_string()));
        };
        if s == "-h" || s == "--help" {
            return Ok(ShimAction::Help);
        }
        if !s.starts_with('-') {
            if name.is_none() {
                name = Some(s.to_string());
                i += 1;
                continue;
            }
            return Err(ParseError(format!(
                "`antlane shim edit` 遇到多余的位置参数 '{s}'。"
            )));
        }
        let (flag, inline_val) = match s.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (s, None),
        };
        let take_val = |idx: &mut usize, fl: &str, inline: Option<&str>| -> Result<String, ParseError> {
            match inline {
                Some(v) if !v.trim().is_empty() => Ok(v.to_string()),
                Some(_) => Err(ParseError(format!("参数 {fl} 的值不能为空"))),
                None => next_str_value(args, idx, fl),
            }
        };
        match flag {
            "--command" => command = Some(take_val(&mut i, flag, inline_val)?),
            "-t" | "--target" => target = Some(take_val(&mut i, flag, inline_val)?),
            "-p" | "--proxy" => proxy = Some(take_val(&mut i, flag, inline_val)?),
            "--clear-route" => clear_route = true,
            "--cwd" | "-C" => cwd = Some(PathBuf::from(take_val(&mut i, flag, inline_val)?)),
            "--clear-cwd" => clear_cwd = true,
            "--strict" | "--fail-closed" => fail_closed = Some(true),
            "--no-strict" | "--no-fail-closed" => fail_closed = Some(false),
            "--children" => include_children = Some(true),
            "--no-children" => include_children = Some(false),
            "--allow-quic" => allow_quic = Some(true),
            "--no-allow-quic" => allow_quic = Some(false),
            "--bypass-tailscale" => bypass_tailscale = Some(true),
            "--no-bypass-tailscale" => bypass_tailscale = Some(false),
            "--bypass-lan" => bypass_lan = Some(true),
            "--no-bypass-lan" => bypass_lan = Some(false),
            "--extra-arg" => {
                let v = take_val(&mut i, flag, inline_val)?;
                extra_args.get_or_insert_with(Vec::new).push(v);
            }
            "--clear-extra-args" => extra_args = Some(Vec::new()),
            other => {
                return Err(ParseError(format!(
                    "未知 `shim edit` 选项 '{other}'。运行 `antlane shim --help` 查看支持的参数。"
                )));
            }
        }
        i += 1;
    }

    let Some(name) = name else {
        return Err(ParseError(
            "缺少垫片名称。用法: `antlane shim edit <名称> [选项]`".to_string(),
        ));
    };
    if target.is_some() && proxy.is_some() {
        return Err(ParseError("-t/--target 与 -p/--proxy 不能同时使用".to_string()));
    }
    Ok(ShimAction::Edit(ShimEditOptions {
        name,
        command,
        target,
        proxy,
        clear_route,
        fail_closed,
        include_children,
        allow_quic,
        bypass_tailscale,
        bypass_lan,
        cwd,
        clear_cwd,
        extra_args,
    }))
}

pub fn parse_preset_args(args: &[OsString]) -> Result<PresetAction, ParseError> {
    let Some(first_os) = args.first() else {
        return Err(ParseError(
            "缺少 preset 子命令。用法: `antlane preset list` 或 `antlane preset use <名称或UUID>`；运行 `antlane preset --help` 查看用法。"
                .to_string(),
        ));
    };
    let Some(first) = first_os.to_str() else {
        return Err(ParseError(
            "无效的 preset 子命令参数。用法: `antlane preset list` 或 `antlane preset use <名称或UUID>`。"
                .to_string(),
        ));
    };

    match first {
        "-h" | "--help" => {
            if args.len() > 1 {
                return Err(ParseError(
                    "`antlane preset --help` 不接受额外参数。".to_string(),
                ));
            }
            Ok(PresetAction::Help)
        }
        "help" => {
            if args.len() > 1 {
                return Err(ParseError(
                    "`antlane preset help` 不接受额外参数。".to_string(),
                ));
            }
            Ok(PresetAction::Help)
        }
        "list" => {
            if let Some(extra) = args.get(1) {
                let s = extra.to_string_lossy();
                if matches!(s.as_ref(), "-h" | "--help") && args.len() == 2 {
                    return Ok(PresetAction::Help);
                }
                return Err(ParseError(format!(
                    "`antlane preset list` 不接受额外参数 '{s}'。"
                )));
            }
            Ok(PresetAction::List)
        }
        "use" => {
            let rest = &args[1..];
            if rest.is_empty() {
                return Err(ParseError(
                    "缺少要切换的配置方案名称或 UUID。用法: `antlane preset use <名称或UUID>`"
                        .to_string(),
                ));
            }
            let first_use_os = &rest[0];
            let Some(first_use) = first_use_os.to_str() else {
                return Err(ParseError(
                    "配置方案名称或 UUID 包含无效字符。".to_string(),
                ));
            };
            if matches!(first_use, "-h" | "--help") {
                if rest.len() > 1 {
                    return Err(ParseError(
                        "`antlane preset use --help` 不接受额外参数。".to_string(),
                    ));
                }
                return Ok(PresetAction::Help);
            }
            let target_slice = if first_use == "--" {
                &rest[1..]
            } else if first_use.starts_with('-') {
                return Err(ParseError(format!(
                    "未知选项 '{first_use}'。用法: `antlane preset use <名称或UUID>`"
                )));
            } else {
                rest
            };

            let Some(target_os) = target_slice.first() else {
                return Err(ParseError(
                    "缺少要切换的配置方案名称或 UUID。用法: `antlane preset use <名称或UUID>`"
                        .to_string(),
                ));
            };
            if let Some(extra) = target_slice.get(1) {
                return Err(ParseError(format!(
                    "`antlane preset use` 只接受单个配置方案名称或 UUID，遇到多余参数 '{}'（如果名称包含空格请使用引号包裹）。",
                    extra.to_string_lossy()
                )));
            }
            let target = target_os
                .to_str()
                .ok_or_else(|| ParseError("配置方案名称或 UUID 包含无效字符。".to_string()))?;
            if target.trim().is_empty() {
                return Err(ParseError("配置方案名称或 UUID 不能为空。".to_string()));
            }
            Ok(PresetAction::Use {
                target: target.to_string(),
            })
        }
        other => Err(ParseError(format!(
            "未知 preset 子命令 '{other}'。可用子命令: `list`, `use`；运行 `antlane preset --help` 查看用法。"
        ))),
    }
}

pub fn parse_inbound_args(args: &[OsString]) -> Result<InboundAction, ParseError> {
    let Some(first_os) = args.first() else {
        return Ok(InboundAction::Help);
    };
    let Some(first) = first_os.to_str() else {
        return Err(ParseError(
            "无效的 inbound 子命令参数。用法: `antlane inbound list [--json]` 或 `antlane inbound url <名称或UUID>`。"
                .to_string(),
        ));
    };

    match first {
        "-h" | "--help" => {
            if args.len() > 1 {
                return Err(ParseError(
                    "`antlane inbound --help` 不接受额外参数。".to_string(),
                ));
            }
            Ok(InboundAction::Help)
        }
        "help" => {
            if args.len() > 1 {
                return Err(ParseError(
                    "`antlane inbound help` 不接受额外参数。".to_string(),
                ));
            }
            Ok(InboundAction::Help)
        }
        "list" => {
            let mut json = false;
            for (idx, arg) in args[1..].iter().enumerate() {
                let Some(s) = arg.to_str() else {
                    return Err(ParseError(format!(
                        "`antlane inbound list` 不接受额外参数 '{}'。",
                        arg.to_string_lossy()
                    )));
                };
                match s {
                    "--json" => json = true,
                    "-h" | "--help" if args.len() == 2 && idx == 0 => {
                        return Ok(InboundAction::Help);
                    }
                    other => {
                        return Err(ParseError(format!(
                            "`antlane inbound list` 不支持参数 '{other}'。用法: `antlane inbound list [--json]`"
                        )));
                    }
                }
            }
            Ok(InboundAction::List { json })
        }
        "url" => {
            let rest = &args[1..];
            if rest.is_empty() {
                return Err(ParseError(
                    "缺少要查询的入站监听名称、UUID 或内置别名（mixed / wsl）。用法: `antlane inbound url <名称或UUID>`"
                        .to_string(),
                ));
            }
            let first_url_os = &rest[0];
            let Some(first_url) = first_url_os.to_str() else {
                return Err(ParseError(
                    "入站监听名称或 UUID 包含无效字符。".to_string(),
                ));
            };
            if matches!(first_url, "-h" | "--help") {
                if rest.len() > 1 {
                    return Err(ParseError(
                        "`antlane inbound url --help` 不接受额外参数。".to_string(),
                    ));
                }
                return Ok(InboundAction::Help);
            }
            let target_slice = if first_url == "--" {
                &rest[1..]
            } else if first_url.starts_with('-') {
                return Err(ParseError(format!(
                    "未知选项 '{first_url}'。用法: `antlane inbound url <名称或UUID>`"
                )));
            } else {
                rest
            };

            let Some(target_os) = target_slice.first() else {
                return Err(ParseError(
                    "缺少要查询的入站监听名称、UUID 或内置别名（mixed / wsl）。用法: `antlane inbound url <名称或UUID>`"
                        .to_string(),
                ));
            };
            if let Some(extra) = target_slice.get(1) {
                return Err(ParseError(format!(
                    "`antlane inbound url` 只接受单个名称或 UUID，遇到多余参数 '{}'（如果名称包含空格请使用引号包裹）。",
                    extra.to_string_lossy()
                )));
            }
            let target = target_os
                .to_str()
                .ok_or_else(|| ParseError("入站监听名称或 UUID 包含无效字符。".to_string()))?;
            if target.trim().is_empty() {
                return Err(ParseError("入站监听名称或 UUID 不能为空。".to_string()));
            }
            Ok(InboundAction::Url {
                target: target.to_string(),
            })
        }
        other => Err(ParseError(format!(
            "未知 inbound 子命令 '{other}'。可用子命令: `list`, `url`；运行 `antlane inbound --help` 查看用法。"
        ))),
    }
}

pub fn top_level_help_text() -> String {
    format!(
        "\
Antlane CLI v{version} — Windows 透明分应用代理命令行启动器

用法:
  antlane                            启动 Antlane 桌面端界面
  antlane run [选项] [--] <命令> [命令参数...]
                                     通过 Antlane 代理通道无感运行目标程序及其子进程
  antlane shim <子命令>              管理透明 CLI 命令垫片（免输入 `antlane run`）
  antlane preset list                列出所有配置方案及当前激活状态
  antlane preset use <名称或UUID>     切换当前激活的配置方案
  antlane inbound list [--json]      列出所有入站监听（含主 Mixed、WSL 2 与自定义监听）
  antlane inbound url <名称或UUID>    输出指定入站监听的本地代理 URL
  antlane help [run|shim|preset|inbound]
                                     显示帮助信息
  antlane --version                  显示版本号

参数划分规则:
  - 写在 `<命令>`（或 `--`）之前的选项归 `antlane run` 解析；
  - 遇到 `<命令>`（或 `--`）后立即停止解析，其后的所有参数（包括 `-h`, `-p`, `-t`, `-v` 等）原样透传给 `<命令>`。

示例:
  antlane run curl https://api.ip.sb
  antlane run -t Japan curl -v --proxy http://ignored.local https://example.com
  antlane run --fail-closed --wait-children cmd /c \"git pull && npm install\"
  antlane run -- my-tool.exe --help
  antlane preset list
  antlane preset use Default
  antlane inbound list --json
  antlane inbound url mixed

运行 `antlane run --help`、`antlane preset --help` 或 `antlane inbound --help` 查看对应子命令完整说明。",
        version = env!("CARGO_PKG_VERSION")
    )
}

pub fn shim_help_text() -> &'static str {
    "\
antlane shim — 管理透明 CLI 命令垫片（普通用户与管理员均可使用）

用法:
  antlane shim add <名称> [选项]        创建垫片并生成 <名称>.exe
  antlane shim edit <名称> [选项]       修改已有垫片配置
  antlane shim enable <名称>            启用垫片（通过 Antlane 代理运行）
  antlane shim disable <名称>           停用垫片（直通模式，不经过 Antlane）
  antlane shim remove <名称>            移除垫片及其二进制文件
  antlane shim list [--json]            列出所有已配置的垫片
  antlane shim path [status|enable|disable]
                                        管理用户 PATH (HKCU\\Environment\\Path)
  antlane shim sync                     将所有垫片二进制同步到当前 Antlane CLI 版本
  antlane shim doctor [--json]          检查 PATH、系统遮蔽、目标命令与哈希一致性

add / edit 常用选项:
      --command <CMD_OR_PATH>           目标命令或绝对路径（add 时省略则自动检测）
  -t, --target <GROUP_OR_NODE>          绑定内置内核策略组或代理节点
  -p, --proxy <NAME_OR_ID>              绑定独立代理服务器名称或 UUID
      --clear-route                     （edit）清除显式路由绑定，回到默认分流
      --strict, --fail-closed           开启严格防泄漏模式
      --no-children                     不继承代理到子进程
      --allow-quic                      允许 QUIC (UDP 443)
      --bypass-tailscale                放行 Tailscale 网段直连
      --bypass-lan                      放行局域网白名单直连
  -C, --cwd <DIR>                       指定默认工作目录
      --extra-arg <ARG>                 附加前置参数（可重复传入）
      --force                           （add）覆盖已存在的同名垫片"
}

pub fn inbound_help_text() -> &'static str {
    "\
antlane inbound — 查询 Antlane 本地入站代理监听状态与地址（只读）

用法:
  antlane inbound list [--json]        列出主 Mixed 端口、WSL 2 端口与自定义入站监听（可输出 JSON）
  antlane inbound url <NAME_OR_ID>     输出指定入站监听的本地代理 URL（支持 mixed、wsl、builtin:mixed、builtin:wsl、自定义名称或 UUID）
  antlane inbound --help               显示此帮助信息

说明:
  - 本命令仅通过只读用户状态通道查询，普通用户与管理员均可使用；
  - 输出严格脱敏，不包含任何入站监听用户名或密码；
  - `inbound url` 仅在内置内核运行且目标监听启用并处于监听状态时返回 0 并输出纯 URL，便于脚本调用（例如 `curl -x \"$(antlane inbound url mixed)\"`）；
  - 若自定义监听名称与内置别名（mixed / wsl）重名，请使用 `builtin:mixed` / `builtin:wsl` 指定内置端口，或直接传入自定义监听 UUID；
  - 若自定义监听名称包含空格，请用引号包裹（例如 `antlane inbound url \"Dev HTTP\"`）；若存在重名冲突，请直接传入 UUID。"
}

pub fn preset_help_text() -> String {
    "\
antlane preset — 查询与切换 Antlane 配置方案

用法:
  antlane preset list                  列出所有配置方案（含激活状态、UUID、默认策略、规则数与引用告警）
  antlane preset use <NAME_OR_UUID>    按 UUID 或配置方案名称切换当前激活方案
  antlane preset --help                显示此帮助信息

说明:
  - 普通用户可通过用户通道列出方案，并在目标方案已开启普通用户切换授权且满足系统保护策略时执行切换；
  - 若目标方案名称包含空格，请用引号包裹（例如 `antlane preset use \"Work US\"`）；若存在重名冲突，请直接传入方案 UUID。"
        .to_string()
}

pub fn run_help_text() -> String {
    "\
antlane run — 无感透明代理运行指定命令及子进程树

用法:
  antlane run [ANTLANE_OPTIONS...] [--] <COMMAND> [COMMAND_ARGS...]

参数边界说明:
  `antlane run` 仅解析位于 `<COMMAND>`（或 `--`）之前的 Antlane 运行选项；
  一旦遇到目标命令 `<COMMAND>` 或 `--`，对 `.exe`/`.com` 可执行文件后续所有参数都原样透传，不做任何改写；
  若目标命令为 `.bat`/`.cmd` 批处理脚本，将通过 `cmd.exe /d /v:off /s /c` 隔离展开并用批处理规则引用，且会拒绝包含 `\"`、`%`、`\\r`、`\\n` 的参数（退出码 `126`）。
  若目标命令路径以 `-` 开头，请在命令前加上 `--`。

路由选项:
  -t, --target <GROUP_OR_NODE>  临时绑定内置内核策略组或代理节点（与 -p 互斥）
  -p, --proxy <NAME_OR_ID>      临时绑定已配置的独立代理服务器名称或 UUID（与 -t 互斥）

进程树与生命周期:
      --no-children             仅代理目标主进程，不继承到子进程（不可与 --wait-children 同用）
  -d, --detach                  后台启动后立即返回（退出码 0），服务在进程树退出后自动清理会话
      --wait-children           等待主进程及其所有派生子进程退出后再返回；若无法绑定作业跟踪会在启动前中止并返回 125
  （默认前台模式返回主进程退出码；若主进程先行退出，服务会继续保持存活子进程的代理与严格策略直至整棵子进程树退出）

网络策略（仅对本次会话生效，不写入持久配置或 WFP）:
      --fail-closed, --strict   开启严格防泄漏：禁用 DIRECT 回退、独立阻断 IPv6 泄漏，若被不兼容的持久规则覆盖则拒绝启动，并绑定服务退出保护作业
      --allow-quic              允许本次会话走 QUIC（UDP 443）
      --bypass-tailscale        放行 Tailscale 网段直连（100.64.0.0/10 等）
      --bypass-lan              放行 Antlane 全局配置的局域网/NAS 白名单直连

执行与诊断:
  -C, --cwd <DIR>               指定目标程序的工作目录
  -v, --verbose                 输出会话注册、路由与退出诊断信息到 stderr
  -q, --quiet                   静默模式，抑制非致命警告提示（与 -v 互斥）
      --dry-run                 仅解析参数、定位目标程序并向服务校验策略，不实际启动进程（默认隐藏目标命令参数以防泄露凭据）
      --show-args               与 --dry-run 联用，明文显示目标命令参数（注意：可能包含 API Key、Token 或带凭据的 URL）
  -h, --help                    显示此帮助信息

记录与安全边界:
  - 本地使用记录（非无痕运行）：临时会话不会修改 config.json 或持久化 WFP 规则，但代理流量仍会记录到本地 traffic_stats.json（保留 65 天，含程序名称、可执行文件路径、上传/下载流量、连接次数与代理使用信息；普通用户查询时隐藏应用明细，管理员可查看），连接日志亦按现有机制保留在内存中。
  - 严格模式服务退出保护：--strict / --fail-closed 会将目标进程绑定至服务持有的 KILL_ON_JOB_CLOSE 内核作业（Job Object）；若服务停止、关闭引擎或异常崩溃退出，操作系统将自动中止严格会话进程树以防直连泄漏。如需跨重启或离线持久化网络锁，请在桌面端配置开启 Kill Switch 的持久化应用规则。

退出码约定:
  0       成功（或 --detach / --dry-run / --help 完成）
  2       antlane 参数解析错误
  125     Antlane 后台服务离线、权限被拒或策略校验失败（目标程序未启动）
  126     工作目录无效或目标程序无法执行
  127     未找到目标程序或命令
  其他    原样透传目标程序自身的退出码（未加 --detach 时）

示例:
  antlane run curl -s https://api.ip.sb
  antlane run -t \"香港节点\" -v python fetch.py --proxy raw-arg
  antlane run -p \"MySOCKS5\" --fail-closed -- git clone https://github.com/org/repo.git
  antlane run -d notepad.exe"
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os_vec(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_run_stops_at_first_positional_and_forwards_command_flags_verbatim() {
        let args = os_vec(&[
            "run",
            "-t",
            "Japan",
            "--fail-closed",
            "curl.exe",
            "-v",
            "--target",
            "ignored-by-antlane",
            "-p",
            "http://local:1234",
            "-h",
            "--help",
            "--",
            "--extra",
        ]);
        let action = parse_top_level(&args).expect("parse ok");
        let TopLevelAction::Run(opts) = action else {
            panic!("expected Run action, got {action:?}");
        };
        assert_eq!(opts.target.as_deref(), Some("Japan"));
        assert_eq!(opts.proxy, None);
        assert!(opts.fail_closed);
        assert!(!opts.verbose);
        assert!(opts.include_children);
        assert_eq!(opts.command, OsString::from("curl.exe"));
        assert_eq!(
            opts.command_args,
            os_vec(&[
                "-v",
                "--target",
                "ignored-by-antlane",
                "-p",
                "http://local:1234",
                "-h",
                "--help",
                "--",
                "--extra"
            ])
        );
    }

    #[test]
    fn parse_run_supports_explicit_double_dash_for_hyphen_command() {
        let args = os_vec(&[
            "run",
            "--proxy=MyProxy",
            "--no-children",
            "--",
            "-weird.exe",
            "--help",
            "-d",
        ]);
        let TopLevelAction::Run(opts) = parse_top_level(&args).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(opts.proxy.as_deref(), Some("MyProxy"));
        assert!(!opts.include_children);
        assert!(!opts.detach);
        assert_eq!(opts.command, OsString::from("-weird.exe"));
        assert_eq!(opts.command_args, os_vec(&["--help", "-d"]));
    }

    #[test]
    fn parse_run_supports_bundled_short_flags_inline_values_and_all_long_flags() {
        let args = os_vec(&[
            "run",
            "-dv",
            "-tTokyo",
            "-C=C:\\Work Dir",
            "--strict",
            "--allow-quic",
            "--bypass-tailscale",
            "--bypass-lan",
            "--dry-run",
            "tool.exe",
            "arg1",
        ]);
        let TopLevelAction::Run(opts) = parse_top_level(&args).unwrap() else {
            panic!("expected Run");
        };
        assert!(opts.detach);
        assert!(opts.verbose);
        assert_eq!(opts.target.as_deref(), Some("Tokyo"));
        assert_eq!(opts.cwd, Some(PathBuf::from(r"C:\Work Dir")));
        assert!(opts.fail_closed);
        assert!(opts.allow_quic);
        assert!(opts.bypass_tailscale);
        assert!(opts.bypass_lan);
        assert!(opts.dry_run);
        assert!(!opts.show_args);
        assert_eq!(opts.command, OsString::from("tool.exe"));
        assert_eq!(opts.command_args, os_vec(&["arg1"]));
    }

    #[test]
    fn parse_run_supports_show_args_only_with_dry_run() {
        let args = os_vec(&["run", "--dry-run", "--show-args", "curl.exe", "--token", "secret"]);
        let TopLevelAction::Run(opts) = parse_top_level(&args).unwrap() else {
            panic!("expected Run");
        };
        assert!(opts.dry_run);
        assert!(opts.show_args);
        assert_eq!(opts.command_args, os_vec(&["--token", "secret"]));

        for bad in [
            vec!["run", "--show-args", "curl.exe"],
            vec!["run", "--dry-run", "--show-args=true", "curl.exe"],
        ] {
            assert!(
                parse_top_level(&os_vec(&bad)).is_err(),
                "expected parse failure for {bad:?}"
            );
        }

        let help = run_help_text();
        assert!(help.contains("--show-args"));
        assert!(help.contains("traffic_stats.json"));
        assert!(help.contains("65"));
        assert!(help.contains("KILL_ON_JOB_CLOSE"));
    }

    #[test]
    fn parse_run_rejects_conflicts_unknown_prefix_flags_and_missing_command() {
        for bad in [
            vec!["run"],
            vec!["run", "--"],
            vec!["run", "--target"],
            vec!["run", "-t", "A", "-p", "B", "curl"],
            vec!["run", "-d", "--wait-children", "curl"],
            vec!["run", "--no-children", "--wait-children", "curl"],
            vec!["run", "-v", "-q", "curl"],
            vec!["run", "--unknown-flag", "curl"],
            vec!["run", "-x", "curl"],
            vec!["run", "--target=", "curl"],
            vec!["run", "--detach=true", "curl"],
        ] {
            assert!(
                parse_top_level(&os_vec(&bad)).is_err(),
                "expected parse failure for {bad:?}"
            );
        }
    }

    #[test]
    fn top_level_handles_gui_help_version_and_unknown_subcommands() {
        assert_eq!(
            parse_top_level(&[]).unwrap(),
            TopLevelAction::LaunchGui(Vec::new())
        );
        assert_eq!(
            parse_top_level(&os_vec(&["--autostart"])).unwrap(),
            TopLevelAction::LaunchGui(os_vec(&["--autostart"]))
        );
        assert_eq!(
            parse_top_level(&os_vec(&["--help"])).unwrap(),
            TopLevelAction::Help {
                run_subcommand: false
            }
        );
        assert_eq!(
            parse_top_level(&os_vec(&["help", "run"])).unwrap(),
            TopLevelAction::Help {
                run_subcommand: true
            }
        );
        assert_eq!(
            parse_top_level(&os_vec(&["run", "--help"])).unwrap(),
            TopLevelAction::Help {
                run_subcommand: true
            }
        );
        assert_eq!(
            parse_top_level(&os_vec(&["run", "-dv", "-h"])).unwrap(),
            TopLevelAction::Help {
                run_subcommand: true
            }
        );
        assert_eq!(
            parse_top_level(&os_vec(&["--version"])).unwrap(),
            TopLevelAction::Version
        );
        assert!(parse_top_level(&os_vec(&["curl.exe"])).is_err());

        assert!(should_dispatch_gui_args_to_cli(&os_vec(&["run", "curl"])));
        assert!(should_dispatch_gui_args_to_cli(&os_vec(&["preset", "list"])));
        assert!(should_dispatch_gui_args_to_cli(&os_vec(&["inbound", "list"])));
        assert!(should_dispatch_gui_args_to_cli(&os_vec(&["--help"])));
        assert!(should_dispatch_gui_args_to_cli(&os_vec(&["--version"])));
        assert!(!should_dispatch_gui_args_to_cli(&[]));
        assert!(!should_dispatch_gui_args_to_cli(&os_vec(&["--autostart"])));
        assert!(!should_dispatch_gui_args_to_cli(&os_vec(&[
            "--takeover-instance"
        ])));
        assert!(!should_dispatch_gui_args_to_cli(&os_vec(&[
            "--takeover-instance",
            "--restore-view=page=settings,scroll=420"
        ])));
    }

    #[test]
    fn preset_subcommands_parse_list_use_help_and_reject_invalid_args() {
        assert_eq!(
            parse_top_level(&os_vec(&["preset", "list"])).unwrap(),
            TopLevelAction::Preset(PresetAction::List)
        );
        assert_eq!(
            parse_top_level(&os_vec(&["preset", "use", "Work"])).unwrap(),
            TopLevelAction::Preset(PresetAction::Use {
                target: "Work".to_string()
            })
        );
        let id = "00000000-0000-4000-8000-646566707273";
        assert_eq!(
            parse_top_level(&os_vec(&["preset", "use", id])).unwrap(),
            TopLevelAction::Preset(PresetAction::Use {
                target: id.to_string()
            })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["preset", "use", "--", "-dash-preset"])).unwrap(),
            TopLevelAction::Preset(PresetAction::Use {
                target: "-dash-preset".to_string()
            })
        );
        for help_args in [
            vec!["preset", "--help"],
            vec!["preset", "-h"],
            vec!["preset", "help"],
            vec!["preset", "list", "--help"],
            vec!["preset", "use", "-h"],
            vec!["help", "preset"],
        ] {
            assert_eq!(
                parse_top_level(&os_vec(&help_args)).unwrap(),
                TopLevelAction::Preset(PresetAction::Help),
                "expected PresetAction::Help for {help_args:?}"
            );
        }

        for bad in [
            vec!["preset"],
            vec!["preset", "unknown"],
            vec!["preset", "list", "extra"],
            vec!["preset", "use"],
            vec!["preset", "use", "   "],
            vec!["preset", "use", "--"],
            vec!["preset", "use", "--unknown", "Work"],
            vec!["preset", "use", "Work", "Extra"],
        ] {
            assert!(
                parse_top_level(&os_vec(&bad)).is_err(),
                "expected parse failure for {bad:?}"
            );
        }

        assert!(top_level_help_text().contains("antlane preset list"));
        assert!(top_level_help_text().contains("antlane preset use"));
        assert!(preset_help_text().contains("antlane preset list"));
        assert!(preset_help_text().contains("antlane preset use"));
    }

    #[test]
    fn inbound_subcommands_parse_list_url_help_and_reject_invalid_args() {
        assert_eq!(
            parse_top_level(&os_vec(&["inbound"])).unwrap(),
            TopLevelAction::Inbound(InboundAction::Help)
        );
        for help_args in [
            vec!["inbound", "--help"],
            vec!["inbound", "-h"],
            vec!["inbound", "help"],
            vec!["inbound", "list", "--help"],
            vec!["inbound", "list", "-h"],
            vec!["inbound", "url", "--help"],
            vec!["inbound", "url", "-h"],
            vec!["help", "inbound"],
        ] {
            assert_eq!(
                parse_top_level(&os_vec(&help_args)).unwrap(),
                TopLevelAction::Inbound(InboundAction::Help),
                "expected InboundAction::Help for {help_args:?}"
            );
        }

        assert_eq!(
            parse_top_level(&os_vec(&["inbound", "list"])).unwrap(),
            TopLevelAction::Inbound(InboundAction::List { json: false })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["inbound", "list", "--json"])).unwrap(),
            TopLevelAction::Inbound(InboundAction::List { json: true })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["inbound", "url", "mixed"])).unwrap(),
            TopLevelAction::Inbound(InboundAction::Url {
                target: "mixed".to_string()
            })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["inbound", "url", "Dev HTTP"])).unwrap(),
            TopLevelAction::Inbound(InboundAction::Url {
                target: "Dev HTTP".to_string()
            })
        );
        let id = "11111111-2222-4333-8444-555555555555";
        assert_eq!(
            parse_top_level(&os_vec(&["inbound", "url", id])).unwrap(),
            TopLevelAction::Inbound(InboundAction::Url {
                target: id.to_string()
            })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["inbound", "url", "--", "-dash-listener"])).unwrap(),
            TopLevelAction::Inbound(InboundAction::Url {
                target: "-dash-listener".to_string()
            })
        );

        for bad in [
            vec!["inbound", "unknown"],
            vec!["inbound", "--help", "extra"],
            vec!["inbound", "help", "extra"],
            vec!["inbound", "list", "extra"],
            vec!["inbound", "list", "--bad-flag"],
            vec!["inbound", "list", "--json", "--bad-flag"],
            vec!["inbound", "list", "--json", "--help"],
            vec!["inbound", "url"],
            vec!["inbound", "url", "   "],
            vec!["inbound", "url", "--"],
            vec!["inbound", "url", "--unknown", "mixed"],
            vec!["inbound", "url", "mixed", "extra"],
            vec!["inbound", "url", "--help", "extra"],
        ] {
            assert!(
                parse_top_level(&os_vec(&bad)).is_err(),
                "expected parse failure for {bad:?}"
            );
        }

        assert!(top_level_help_text().contains("antlane inbound list"));
        assert!(top_level_help_text().contains("antlane inbound url"));
        assert!(inbound_help_text().contains("antlane inbound list"));
        assert!(inbound_help_text().contains("antlane inbound url"));
    }

    #[test]
    fn parse_shim_subcommands_cover_add_edit_path_sync_doctor() {
        assert!(should_dispatch_gui_args_to_cli(&os_vec(&["shim", "list"])));
        assert_eq!(
            parse_top_level(&os_vec(&["help", "shim"])).unwrap(),
            TopLevelAction::Shim(ShimAction::Help)
        );
        assert_eq!(
            parse_top_level(&os_vec(&["shim", "list", "--json"])).unwrap(),
            TopLevelAction::Shim(ShimAction::List { json: true })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["shim", "doctor", "--json"])).unwrap(),
            TopLevelAction::Shim(ShimAction::Doctor { json: true })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["shim", "sync"])).unwrap(),
            TopLevelAction::Shim(ShimAction::Sync)
        );
        assert_eq!(
            parse_top_level(&os_vec(&["shim", "path"])).unwrap(),
            TopLevelAction::Shim(ShimAction::Path {
                action: ShimPathSubAction::Status
            })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["shim", "path", "enable"])).unwrap(),
            TopLevelAction::Shim(ShimAction::Path {
                action: ShimPathSubAction::Enable
            })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["shim", "path", "disable"])).unwrap(),
            TopLevelAction::Shim(ShimAction::Path {
                action: ShimPathSubAction::Disable
            })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["shim", "enable", "claude"])).unwrap(),
            TopLevelAction::Shim(ShimAction::Enable {
                name: "claude".to_string()
            })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["shim", "disable", "claude"])).unwrap(),
            TopLevelAction::Shim(ShimAction::Disable {
                name: "claude".to_string()
            })
        );
        assert_eq!(
            parse_top_level(&os_vec(&["shim", "remove", "claude"])).unwrap(),
            TopLevelAction::Shim(ShimAction::Remove {
                name: "claude".to_string()
            })
        );

        let add = parse_top_level(&os_vec(&[
            "shim",
            "add",
            "claude",
            "--command",
            r"C:\bin\claude.exe",
            "-t",
            "Japan",
            "--strict",
            "--no-children",
            "--allow-quic",
            "--bypass-tailscale",
            "--bypass-lan",
            "--cwd",
            r"D:\work",
            "--extra-arg",
            "--verbose",
            "--force",
        ]))
        .unwrap();
        assert_eq!(
            add,
            TopLevelAction::Shim(ShimAction::Add(ShimAddOptions {
                name: "claude".to_string(),
                command: Some(r"C:\bin\claude.exe".to_string()),
                target: Some("Japan".to_string()),
                proxy: None,
                fail_closed: true,
                include_children: false,
                allow_quic: true,
                bypass_tailscale: true,
                bypass_lan: true,
                cwd: Some(PathBuf::from(r"D:\work")),
                extra_args: vec!["--verbose".to_string()],
                force: true,
            }))
        );

        let edit = parse_top_level(&os_vec(&[
            "shim",
            "edit",
            "claude",
            "--no-strict",
            "--children",
            "--clear-route",
            "--clear-cwd",
        ]))
        .unwrap();
        assert_eq!(
            edit,
            TopLevelAction::Shim(ShimAction::Edit(ShimEditOptions {
                name: "claude".to_string(),
                command: None,
                target: None,
                proxy: None,
                clear_route: true,
                fail_closed: Some(false),
                include_children: Some(true),
                allow_quic: None,
                bypass_tailscale: None,
                bypass_lan: None,
                cwd: None,
                clear_cwd: true,
                extra_args: None,
            }))
        );

        // Mutually exclusive -t and -p rejected
        assert!(
            parse_top_level(&os_vec(&["shim", "add", "claude", "-t", "JP", "-p", "S1"])).is_err()
        );
        assert!(
            parse_top_level(&os_vec(&["shim", "edit", "claude", "-t", "JP", "-p", "S1"])).is_err()
        );
    }
}
