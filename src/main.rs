use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

mod init;
mod policy;
mod prompt;
mod rules;

use policy::{
    default_config_path, default_log_dir, find_field, find_paths, load_policy, log_error,
    log_event, log_shape, resolve_path, user_home,
};
use rules::{
    GateHit, GateKind, classify_command, classify_command_with_passthrough, classify_file_paths,
    format_block_message,
};

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum Mode {
    Opencode,
    Freebuff,
    Cursor,
    Claude,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum InitTarget {
    Freebuff,
    Opencode,
    Cursor,
    Claude,
    All,
}

#[derive(Subcommand)]
enum SubCmd {
    /// Open the native Windows No / Explain / Allow once dialog for one blocked command.
    Request {
        /// Short plain-language reason why this command is needed
        #[arg(long)]
        reason: String,
        /// Exact command to run once if approved
        #[arg(long)]
        command: String,
        /// Working directory (defaults to current dir)
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Dialog auto-deny timeout in seconds (10..=600)
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,
        /// Shell used to run the approved command (pwsh, cmd, or bash)
        #[arg(long, default_value = "pwsh")]
        shell: String,
        /// Optional risk heading override (used with --preview-bmp)
        #[arg(long)]
        risk: Option<String>,
        /// Render an offscreen BMP preview of the dialog without showing any window
        #[arg(long)]
        preview_bmp: Option<PathBuf>,
    },
    /// Generate or install hook configuration for Freebuff, OpenCode, Cursor, or Claude Code.
    Init {
        /// Which agent to configure
        #[arg(value_enum, default_value_t = InitTarget::Freebuff)]
        target: InitTarget,
        /// Workspace root path embedded in generated hooks
        #[arg(long)]
        root: Option<PathBuf>,
        /// Explicit path to the operguard binary
        #[arg(long)]
        bin: Option<PathBuf>,
        /// Optional output path (manifest for freebuff, plugin dir for opencode, settings json for cursor/claude)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Print what would be written without modifying disk
        #[arg(long)]
        dry_run: bool,
    },
    /// Check binary, policy, log directory, and detected agent hook configs.
    Doctor {
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Print or initialize the policy JSON.
    Policy {
        /// Write default policy to the config path (or --out)
        #[arg(long)]
        write: bool,
        /// Enable workspace write-boundary checks when writing policy
        #[arg(long)]
        strict_boundary: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Parser)]
#[command(
    name = "operguard",
    version,
    about = "Cross-agent PreToolUse safety gate with a native Windows confirmation dialog"
)]
struct Args {
    #[command(subcommand)]
    sub: Option<SubCmd>,
    /// Agent hook protocol mode
    #[arg(long, value_enum)]
    mode: Option<Mode>,
    /// Shorthand for --mode freebuff (also enables workspace write-boundary checks)
    #[arg(long)]
    freebuff: bool,
    /// Shorthand for --mode opencode
    #[arg(long, alias = "lite")]
    opencode: bool,
    /// Shorthand for --mode cursor
    #[arg(long)]
    cursor: bool,
    /// Shorthand for --mode claude
    #[arg(long)]
    claude: bool,
    /// Workspace root directory
    #[arg(long)]
    root: Option<PathBuf>,
    /// Explicit policy JSON file
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Override tool name (for manual tests)
    #[arg(long)]
    tool: Option<String>,
    /// Override path (for manual tests)
    #[arg(long)]
    path: Option<String>,
    /// Override shell command (for manual tests)
    #[arg(long)]
    command: Option<String>,
    /// Override written content (for manual tests)
    #[arg(long)]
    content: Option<String>,
    /// Log JSON key paths only (never values) to payload-shape.log
    #[arg(long)]
    log_shape: bool,
}

fn resolve_mode(args: &Args) -> Mode {
    if let Some(m) = args.mode {
        return m;
    }
    if args.freebuff {
        return Mode::Freebuff;
    }
    if args.cursor {
        return Mode::Cursor;
    }
    if args.claude {
        return Mode::Claude;
    }
    Mode::Opencode
}

fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::Opencode => "opencode",
        Mode::Freebuff => "freebuff",
        Mode::Cursor => "cursor",
        Mode::Claude => "claude",
    }
}

fn emit_block(mode: Mode, message: &str) -> u8 {
    match mode {
        Mode::Cursor => {
            let out = json!({
                "permission": "deny",
                "user_message": message,
                "agent_message": message,
            });
            println!("{out}");
        }
        Mode::Claude | Mode::Freebuff => {
            let out = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": message,
                }
            });
            println!("{out}");
            eprintln!("{message}");
        }
        Mode::Opencode => {
            eprintln!("{message}");
        }
    }
    2
}

fn emit_allow(mode: Mode) -> u8 {
    if mode == Mode::Cursor {
        println!("{}", json!({ "permission": "allow" }));
    }
    0
}

fn read_stdin_payload(args: &Args) -> Value {
    if args.command.is_some() || args.path.is_some() || io::stdin().is_terminal() {
        return Value::Null;
    }
    let mut raw = String::new();
    let _ = io::stdin().read_to_string(&mut raw);
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Value::Null;
    }
    serde_json::from_str(trimmed).unwrap_or(Value::Null)
}

fn run_hook(args: &Args) -> u8 {
    let mode = resolve_mode(args);
    let mname = mode_name(mode);
    let root = args
        .root
        .clone()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    let (policy, _src) = match load_policy(args.policy.as_deref()) {
        Ok(p) => p,
        Err(err) => {
            log_error(&format!("fail-closed policy load error: {err:#}"));
            return emit_block(
                mode,
                "OPERGUARD BLOCKED (hard): failed to load policy (fail-closed).",
            );
        }
    };

    let payload = read_stdin_payload(args);
    if args.log_shape && !payload.is_null() {
        log_shape(&payload);
    }

    let tool = args
        .tool
        .clone()
        .or_else(|| find_field(&payload, &["tool_name", "toolName", "tool"]))
        .unwrap_or_default();
    let command = args
        .command
        .clone()
        .or_else(|| find_field(&payload, &["command", "cmd", "script"]));
    let mut paths = if let Some(p) = args.path.as_ref().filter(|s| !s.trim().is_empty()) {
        vec![p.clone()]
    } else {
        find_paths(
            &payload,
            &["path", "file_path", "filePath", "target_file", "paths", "files"],
        )
    };
    let content = args.content.clone().or_else(|| {
        find_field(
            &payload,
            &["content", "new_string", "newString", "new_str", "patch", "diff"],
        )
    });
    let cwd = find_field(&payload, &["cwd", "workdir", "working_directory"])
        .filter(|c| Path::new(c).is_absolute())
        .map(|c| resolve_path(&root, &c))
        .unwrap_or_else(|| root.clone());

    let low_tool = tool.to_ascii_lowercase();
    let is_shell_tool = low_tool.is_empty() || policy.is_shell_tool(&low_tool);
    let is_file_tool = policy.is_write_tool(&low_tool) || policy.is_read_tool(&low_tool);

    let enforce_boundary = mode == Mode::Freebuff || policy.enforce_write_boundary;

    let hit = if let Some(cmd) = command.as_deref().filter(|s| !s.trim().is_empty()) {
        if is_shell_tool || !is_file_tool {
            classify_command_with_passthrough(&root, &policy, cmd, &cwd)
        } else {
            None
        }
    } else if !paths.is_empty() || (is_file_tool && content.as_deref().is_some_and(|s| !s.is_empty())) {
        let effective_tool = if low_tool.is_empty() {
            "write_file"
        } else {
            low_tool.as_str()
        };
        classify_file_paths(
            &root,
            &policy,
            effective_tool,
            &paths,
            content.as_deref(),
            &cwd,
            enforce_boundary,
        )
    } else {
        None
    };

    if paths.is_empty() {
        if let Some(p) = args.path.clone() {
            paths.push(p);
        }
    }
    let joined_paths = if paths.is_empty() {
        None
    } else {
        Some(paths.join(", "))
    };
    let target_for_log = command.as_deref().or(joined_paths.as_deref());
    log_event(
        mname,
        if tool.is_empty() { "shell" } else { &tool },
        target_for_log,
        hit.as_ref().map(|h| h.reason.as_str()),
    );

    if let Some(h) = hit {
        emit_block(mode, &format_block_message(&h, &policy))
    } else {
        emit_allow(mode)
    }
}

fn run_approved_command(shell: &str, command: &str, cwd: &Path) -> Result<u8> {
    let mut proc = match shell.to_ascii_lowercase().as_str() {
        "cmd" | "cmd.exe" => {
            let mut c = Command::new("cmd.exe");
            c.args(["/d", "/s", "/c", command]);
            c
        }
        "bash" | "sh" => {
            let mut c = Command::new(shell);
            c.args(["-c", command]);
            c
        }
        _ => {
            let mut c = Command::new("pwsh");
            c.args(["-NoProfile", "-NonInteractive", "-Command", command]);
            c
        }
    };
    let status = proc
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("failed to spawn {shell}"))?;
    Ok(status.code().unwrap_or(1).clamp(0, 255) as u8)
}

fn run_request(
    reason: String,
    command: String,
    cwd_opt: Option<PathBuf>,
    timeout_secs: u64,
    shell: String,
    risk_override: Option<String>,
    preview_bmp: Option<PathBuf>,
    root: &Path,
    policy_path: Option<&Path>,
) -> u8 {
    let cwd = cwd_opt
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| root.to_path_buf());

    if let Some(out) = preview_bmp {
        let risk = risk_override.unwrap_or_else(|| "recursive delete of old-build".into());
        let info = prompt::PromptInfo {
            risk_reason: &risk,
            reason: &reason,
            command: &command,
            cwd: &cwd,
            timeout_secs,
        };
        return match prompt::render_preview_bmp(&info, &out) {
            Ok(()) => {
                println!("wrote preview {}", out.display());
                0
            }
            Err(err) => {
                eprintln!("preview error: {err:#}");
                1
            }
        };
    }

    let (policy, _) = match load_policy(policy_path) {
        Ok(p) => p,
        Err(err) => {
            log_error(&format!("request policy error: {err:#}"));
            eprintln!("OPERGUARD BLOCKED (hard): failed to load policy (fail-closed).");
            return 2;
        }
    };

    let hit = classify_command(root, &policy, &command, &cwd).unwrap_or(GateHit {
        kind: GateKind::Requestable,
        reason: "owner confirmation requested".into(),
    });

    if hit.kind == GateKind::HardBlock {
        log_event("request:hard", "shell", Some(&command), Some(&hit.reason));
        eprintln!(
            "OPERGUARD BLOCKED (hard): {}. This cannot be overridden with `operguard request`.",
            hit.reason
        );
        return 2;
    }

    let info = prompt::PromptInfo {
        risk_reason: &hit.reason,
        reason: &reason,
        command: &command,
        cwd: &cwd,
        timeout_secs,
    };

    match prompt::ask_owner(&info) {
        prompt::Decision::AllowOnce => {
            log_event("request:allow", "shell", Some(&command), None);
            match run_approved_command(&shell, &command, &cwd) {
                Ok(code) => code,
                Err(err) => {
                    log_error(&format!("request exec error: {err:#}"));
                    eprintln!("OPERGUARD EXEC ERROR: {err:#}");
                    1
                }
            }
        }
        prompt::Decision::Explain => {
            log_event("request:explain", "shell", Some(&command), Some(&hit.reason));
            eprintln!(
                "OPERGUARD EXPLAIN: the owner clicked \"Explain\". Do NOT run the command yet. \
                 Explain plainly what this exact command does, what could be lost, and how to \
                 undo it, then ask before trying again."
            );
            2
        }
        prompt::Decision::Timeout => {
            log_event("request:timeout", "shell", Some(&command), Some(&hit.reason));
            eprintln!(
                "OPERGUARD TIMEOUT: No response within {timeout_secs}s; treated as \"No\". \
                 Do not retry or work around the gate."
            );
            2
        }
        prompt::Decision::Deny => {
            log_event("request:deny", "shell", Some(&command), Some(&hit.reason));
            eprintln!(
                "OPERGUARD DENIED: the owner clicked \"No\" (or closed the dialog). \
                 Do not retry or work around the gate."
            );
            2
        }
    }
}

fn run_doctor(policy_path: Option<&Path>) -> u8 {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("operguard"));
    let home = user_home();
    let cfg = policy_path.map(PathBuf::from).unwrap_or_else(default_config_path);
    let log_dir = default_log_dir();
    let (policy_ok, policy_src, custom_rules) = match load_policy(policy_path) {
        Ok((p, Some(path))) => ("ok", path.display().to_string(), p.custom_rules_count()),
        Ok((p, None)) => ("ok (built-in default)", cfg.display().to_string(), p.custom_rules_count()),
        Err(e) => {
            eprintln!("policy error: {e:#}");
            ("error", cfg.display().to_string(), 0)
        }
    };

    let report = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "binary": exe.display().to_string(),
        "os": std::env::consts::OS,
        "native_dialog": cfg!(windows),
        "policy_status": policy_ok,
        "policy_path": policy_src,
        "custom_rules": custom_rules,
        "log_dir": log_dir.display().to_string(),
        "detected_configs": {
            "freebuff_hooks": home.join(".agents").join("hooks.json").is_file(),
            "cursor_hooks": home.join(".cursor").join("hooks.json").is_file(),
            "claude_settings": home.join(".claude").join("settings.json").is_file(),
            "opencode_config": home.join(".config").join("opencode").join("opencode.json").is_file(),
        }
    });
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    if policy_ok.starts_with("ok") { 0 } else { 1 }
}

fn main() -> ExitCode {
    let args = Args::parse();
    let root = args
        .root
        .clone()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));

    let code = match args.sub {
        Some(SubCmd::Request {
            reason,
            command,
            cwd,
            timeout_secs,
            shell,
            risk,
            preview_bmp,
        }) => run_request(
            reason,
            command,
            cwd,
            timeout_secs,
            shell,
            risk,
            preview_bmp,
            &root,
            args.policy.as_deref(),
        ),
        Some(SubCmd::Init {
            target,
            root: init_root,
            bin,
            out,
            dry_run,
        }) => {
            let r = init_root.unwrap_or_else(|| root.clone());
            let res = match target {
                InitTarget::Freebuff => init::init_freebuff(&r, bin.as_deref(), out.as_deref(), dry_run),
                InitTarget::Opencode => init::init_opencode(&r, bin.as_deref(), out.as_deref(), dry_run),
                InitTarget::Cursor => init::init_cursor(&r, bin.as_deref(), out.as_deref(), dry_run),
                InitTarget::Claude => init::init_claude(&r, bin.as_deref(), out.as_deref(), dry_run),
                InitTarget::All => init::init_freebuff(&r, bin.as_deref(), None, dry_run)
                    .and_then(|()| init::init_opencode(&r, bin.as_deref(), None, dry_run))
                    .and_then(|()| init::init_cursor(&r, bin.as_deref(), None, dry_run))
                    .and_then(|()| init::init_claude(&r, bin.as_deref(), None, dry_run)),
            };
            match res {
                Ok(()) => 0,
                Err(err) => {
                    eprintln!("init error: {err:#}");
                    1
                }
            }
        }
        Some(SubCmd::Doctor { policy }) => run_doctor(policy.as_deref()),
        Some(SubCmd::Policy {
            write,
            strict_boundary,
            out,
            dry_run,
        }) => {
            if write {
                match init::write_default_policy(out.as_deref(), strict_boundary, dry_run) {
                    Ok(()) => 0,
                    Err(err) => {
                        eprintln!("policy write error: {err:#}");
                        1
                    }
                }
            } else {
                match load_policy(args.policy.as_deref()) {
                    Ok((p, _)) => {
                        println!("{}", serde_json::to_string_pretty(&p).unwrap());
                        0
                    }
                    Err(err) => {
                        eprintln!("policy error: {err:#}");
                        1
                    }
                }
            }
        }
        None => run_hook(&args),
    };
    ExitCode::from(code)
}
