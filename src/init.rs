use crate::policy::{Policy, default_config_path, user_home};
use anyhow::{Context, Result};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

fn fwd(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn current_exe_or_arg(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("operguard"))
}

fn backup_and_write(path: &Path, content: &str, dry_run: bool) -> Result<()> {
    if dry_run {
        println!("[dry-run] would write {}", path.display());
        println!("{content}");
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    if path.exists() {
        let bak = path.with_extension(format!(
            "{}.bak",
            path.extension().and_then(|e| e.to_str()).unwrap_or("json")
        ));
        let _ = fs::copy(path, &bak);
    }
    fs::write(path, content).with_context(|| format!("failed to write {}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

pub fn init_freebuff(root: &Path, bin: Option<&Path>, write_manifest: Option<&Path>, dry_run: bool) -> Result<()> {
    let exe = current_exe_or_arg(bin);
    let cmd = format!("\"{}\" --freebuff --root \"{}\"", fwd(&exe), fwd(root));
    let manifest = json!({
        "_comment": "Canonical Freebuff PreToolUse hook manifest. Install via Freebuff Desktop propose_hook approval — never hand-edit ~/.agents/hooks.json (manual edits void approval).",
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": ".*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": cmd,
                            "timeout": 10,
                            "freebuffName": "operguard"
                        }
                    ]
                }
            ]
        }
    });
    let pretty = serde_json::to_string_pretty(&manifest)? + "\n";

    println!("Freebuff native PreToolUse hook (install via Desktop propose_hook, do NOT hand-edit ~/.agents/hooks.json):");
    println!("  event:   PreToolUse");
    println!("  matcher: .*");
    println!("  command: {cmd}");
    println!("  timeout: 10");
    println!("  reason:  operguard");

    let target = write_manifest
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join(".agents").join("hooks").join("operguard.freebuff.json"));
    backup_and_write(&target, &pretty, dry_run)?;
    Ok(())
}

pub fn init_opencode(root: &Path, bin: Option<&Path>, plugin_dir: Option<&Path>, dry_run: bool) -> Result<()> {
    let exe = current_exe_or_arg(bin);
    let exe_js = serde_json::to_string(&fwd(&exe))?;
    let root_js = serde_json::to_string(&fwd(root))?;
    let js = format!(
        r#"import {{ spawnSync }} from "node:child_process"
import {{ resolve }} from "node:path"

const guard = {exe_js}
const root = {root_js}

const FILE_TOOLS = new Set(["read", "read_files", "write", "edit", "patch", "multiedit", "read_file", "write_file", "str_replace", "apply_patch"])
const PTY_TOOLS = new Set(["pty_spawn", "pty_write", "terminal"])
const MCP_RISK_RE = /(?:exec|shell|bash|terminal|command|run_script|delete|remove|read_file|write_file)/i

function runGuard(payload) {{
  const run = spawnSync(guard, ["--opencode", "--root", root], {{
    input: JSON.stringify(payload),
    encoding: "utf8",
    timeout: 10_000,
    windowsHide: true,
  }})
  if (run.error) throw new Error(`OPERGUARD ERROR (fail-closed): ${{run.error.message}}`)
  if (run.signal) throw new Error(`OPERGUARD ERROR (fail-closed): terminated by ${{run.signal}}`)
  if (run.status === 2) throw new Error((run.stderr || "OPERGUARD BLOCKED").trim())
  if (run.status !== 0) {{
    const detail = (run.stderr || "").trim() || `exit ${{run.status}}`
    throw new Error(`OPERGUARD ERROR (fail-closed): ${{detail}}`)
  }}
}}

function buildPayload(event, cwd) {{
  const tool = String(event.tool || "").toLowerCase()
  const input = event.input || {{}}

  if (tool === "shell" || tool === "bash") {{
    if (!input.command) return null
    return {{ tool, command: String(input.command), cwd }}
  }}
  if (PTY_TOOLS.has(tool)) {{
    if (tool === "pty_spawn") {{
      const cmd = String(input.command || "")
      const args = Array.isArray(input.args) ? input.args.map(String).join(" ") : ""
      const combined = [cmd, args].filter(Boolean).join(" ").trim()
      return combined ? {{ tool: "shell", command: combined, cwd }} : null
    }}
    const data = input.data ?? input.input ?? input.command
    return data ? {{ tool: "shell", command: String(data), cwd }} : null
  }}
  if (FILE_TOOLS.has(tool)) {{
    const paths = Array.isArray(input.paths) ? input.paths.map(String) : Array.isArray(input.files) ? input.files.map(String) : []
    const path = input.path ?? input.filePath ?? input.file_path
    let content = ""
    if (typeof input.content === "string") content = input.content
    else if (typeof input.newString === "string") content = input.newString
    else if (typeof input.patch === "string") content = input.patch
    else if (Array.isArray(input.edits)) {{
      content = input.edits.map((e) => (typeof e?.newString === "string" ? e.newString : "")).join("\n")
    }}
    if (!path && paths.length === 0 && !content) return null
    return {{ tool, ...(path ? {{ path: String(path) }} : {{}}), ...(paths.length ? {{ paths }} : {{}}), content, cwd }}
  }}
  if (MCP_RISK_RE.test(tool)) {{
    const command = input.command ?? input.cmd ?? input.script
    if (typeof command === "string" && command.trim()) return {{ tool: "shell", command, cwd }}
    const path = input.path ?? input.filePath ?? input.file_path
    if (typeof path === "string" && path.trim()) {{
      const mapped = /read/i.test(tool) ? "read" : "write"
      return {{ tool: mapped, path, content: typeof input.content === "string" ? input.content : "", cwd }}
    }}
  }}
  return null
}}

export default {{
  id: "operguard",
  async setup(ctx) {{
    await ctx.tool.hook("execute.before", (event) => {{
      const cwd = resolve(ctx.location?.directory ?? root, event.input?.workdir ?? event.input?.cwd ?? ".")
      const payload = buildPayload(event, cwd)
      if (!payload) return
      runGuard(payload)
    }})
  }},
}}
"#
    );

    let dir = plugin_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join(".agents").join("hooks").join("operguard"));
    let target = dir.join("index.js");
    backup_and_write(&target, &js, dry_run)?;
    println!(
        "Add \"{}\" to \"plugins\" in opencode.json to enable.",
        fwd(&dir)
    );
    Ok(())
}

pub fn init_cursor(root: &Path, bin: Option<&Path>, settings_path: Option<&Path>, dry_run: bool) -> Result<()> {
    let exe = current_exe_or_arg(bin);
    let target = settings_path
        .map(PathBuf::from)
        .unwrap_or_else(|| user_home().join(".cursor").join("hooks.json"));

    let mut cfg: Value = if target.is_file() {
        let raw = fs::read_to_string(&target)
            .with_context(|| format!("failed to read {}", target.display()))?;
        serde_json::from_str(&raw).with_context(|| format!("invalid JSON in {}", target.display()))?
    } else {
        json!({ "version": 1, "hooks": {} })
    };

    let cmd = if cfg!(windows) {
        format!("& '{}' --cursor --root '{}'", exe.display(), root.display())
    } else {
        format!(
            "\"{}\" --cursor --root \"{}\"",
            exe.display(),
            root.display()
        )
    };
    let entry = json!({ "command": cmd, "timeout": 10 });

    let obj = cfg
        .as_object_mut()
        .context("Cursor hooks.json root must be an object")?;
    obj.entry("version").or_insert_with(|| json!(1));
    let hooks = obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("Cursor hooks.hooks must be an object")?;
    let list = hooks
        .entry("beforeShellExecution")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .context("beforeShellExecution must be an array")?;
    let exists = list.iter().any(|item| {
        item.get("command")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.contains("operguard"))
    });
    if !exists {
        list.push(entry);
    }

    let pretty = serde_json::to_string_pretty(&cfg)? + "\n";
    backup_and_write(&target, &pretty, dry_run)
}

pub fn init_claude(root: &Path, bin: Option<&Path>, settings_path: Option<&Path>, dry_run: bool) -> Result<()> {
    let exe = current_exe_or_arg(bin);
    let target = settings_path
        .map(PathBuf::from)
        .unwrap_or_else(|| user_home().join(".claude").join("settings.json"));

    let mut cfg: Value = if target.is_file() {
        let raw = fs::read_to_string(&target)
            .with_context(|| format!("failed to read {}", target.display()))?;
        serde_json::from_str(&raw).with_context(|| format!("invalid JSON in {}", target.display()))?
    } else {
        json!({})
    };

    let entry = json!({
        "matcher": "Bash|PowerShell|Write|Edit|Read",
        "hooks": [
            {
                "type": "command",
                "command": fwd(&exe),
                "args": ["--claude", "--root", fwd(root)],
                "timeout": 10
            }
        ]
    });

    let obj = cfg
        .as_object_mut()
        .context("Claude settings.json root must be an object")?;
    let hooks = obj
        .entry("hooks")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .context("Claude settings.hooks must be an object")?;
    let list = hooks
        .entry("PreToolUse")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .context("PreToolUse must be an array")?;
    let exists = list.iter().any(|item| {
        item.to_string().contains("operguard")
    });
    if !exists {
        list.push(entry);
    }

    let pretty = serde_json::to_string_pretty(&cfg)? + "\n";
    backup_and_write(&target, &pretty, dry_run)
}

pub fn write_default_policy(path: Option<&Path>, enforce_boundary: bool, dry_run: bool) -> Result<()> {
    let target = path.map(PathBuf::from).unwrap_or_else(default_config_path);
    let mut policy = Policy::default();
    policy.enforce_write_boundary = enforce_boundary;
    let pretty = serde_json::to_string_pretty(&policy)? + "\n";
    backup_and_write(&target, &pretty, dry_run)
}
