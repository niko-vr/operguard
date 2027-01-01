use anyhow::{Context, Result};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

pub const RIGHT_NULL: &[&str] = &["/dev/null", "/dev/stdout", "/dev/stderr", "nul", "$null"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub version: i64,
    pub enforce_write_boundary: bool,
    pub write_tools: Vec<String>,
    pub read_tools: Vec<String>,
    pub shell_tools: Vec<String>,
    pub all_tools: Vec<String>,
    pub allowed_write_roots: Vec<String>,
    pub external_temp_roots: Vec<String>,
    pub secret_sinks: Vec<String>,
    pub protected_write_prefixes: Vec<String>,
    pub disposable_dirs: Vec<String>,
    pub max_command_chars: usize,
    pub dialog_timeout_secs: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            enforce_write_boundary: false,
            write_tools: vec![
                "write_file".into(),
                "str_replace".into(),
                "apply_patch".into(),
                "write".into(),
                "edit".into(),
                "patch".into(),
                "multiedit".into(),
                "call_mcp_tool".into(),
            ],
            read_tools: vec![
                "read_file".into(),
                "read".into(),
                "view_file".into(),
                "read_files".into(),
                "read_tool_output".into(),
                "cloud_read_document".into(),
                "cloud_read_skill".into(),
                "code_search".into(),
                "glob".into(),
                "list_directory".into(),
                "search_history".into(),
                "read_thread_context".into(),
                "search_mcp_tools".into(),
                "search_integration_tools".into(),
                "get_integration_tool_schemas".into(),
                "load_tools".into(),
            ],
            shell_tools: vec![
                "run_terminal_command".into(),
                "terminal".into(),
                "process".into(),
                "bash".into(),
                "powershell".into(),
                "shell".into(),
                "pty_spawn".into(),
                "pty_write".into(),
                "call_tool".into(),
                "call_mcp_tool".into(),
            ],
            all_tools: vec![
                "write_file".into(),
                "str_replace".into(),
                "apply_patch".into(),
                "write".into(),
                "edit".into(),
                "patch".into(),
                "multiedit".into(),
                "read_files".into(),
                "read_tool_output".into(),
                "read_file".into(),
                "read".into(),
                "view_file".into(),
                "code_search".into(),
                "glob".into(),
                "list_directory".into(),
                "run_terminal_command".into(),
                "terminal".into(),
                "process".into(),
                "bash".into(),
                "powershell".into(),
                "shell".into(),
                "pty_spawn".into(),
                "pty_write".into(),
                "load_tools".into(),
                "call_tool".into(),
                "search_mcp_tools".into(),
                "call_mcp_tool".into(),
                "search_integration_tools".into(),
                "get_integration_tool_schemas".into(),
                "run_integration_tools".into(),
                "connect_integration".into(),
                "ask_questions".into(),
                "generate_image".into(),
                "web_search".into(),
                "read_url".into(),
                "researcher_web".into(),
                "spawn_agents".into(),
                "freebuff_auditor".into(),
                "gravity_index".into(),
                "render_ui".into(),
                "reveal_file".into(),
                "request_elevation".into(),
                "propose_hook".into(),
                "search_history".into(),
                "read_thread_context".into(),
                "watch_pr_checks".into(),
                "cloud_read_document".into(),
                "cloud_read_skill".into(),
                "cloud_manage_skills".into(),
                "report_project_profile".into(),
                "report_task_check".into(),
            ],
            allowed_write_roots: vec![".".into()],
            external_temp_roots: vec!["/tmp".into(), "/var/tmp".into(), "%TEMP%".into(), "%TMP%".into()],
            secret_sinks: vec![
                ".env".into(),
                ".env.*".into(),
                "tmp/**".into(),
                "_tmp/**".into(),
                "*.local.json".into(),
                "**/*.local.json".into(),
            ],
            protected_write_prefixes: vec![".git/".into()],
            disposable_dirs: vec![
                "tmp".into(),
                "_tmp".into(),
                "temp".into(),
                "work".into(),
                "node_modules".into(),
                "dist".into(),
                "build".into(),
                "target".into(),
                ".venv".into(),
                "__pycache__".into(),
                ".next".into(),
                ".cache".into(),
            ],
            max_command_chars: 20_000,
            dialog_timeout_secs: 60,
        }
    }
}

pub fn user_home() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_config_path() -> PathBuf {
    if cfg!(windows) {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("operguard").join("policy.json");
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("operguard").join("policy.json");
    }
    user_home().join(".config").join("operguard").join("policy.json")
}

pub fn default_log_dir() -> PathBuf {
    if cfg!(windows) {
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local).join("operguard");
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("operguard");
    }
    user_home().join(".local").join("share").join("operguard")
}

pub fn load_policy(explicit: Option<&Path>) -> Result<(Policy, Option<PathBuf>)> {
    if let Some(path) = explicit {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read policy {}", path.display()))?;
        let policy: Policy = serde_json::from_str(&raw)
            .with_context(|| format!("invalid policy JSON {}", path.display()))?;
        return Ok((policy, Some(path.to_path_buf())));
    }
    let cfg = default_config_path();
    if cfg.is_file() {
        let raw = fs::read_to_string(&cfg)
            .with_context(|| format!("failed to read policy {}", cfg.display()))?;
        let policy: Policy = serde_json::from_str(&raw)
            .with_context(|| format!("invalid policy JSON {}", cfg.display()))?;
        return Ok((policy, Some(cfg)));
    }
    Ok((Policy::default(), None))
}

fn normalized_key(k: &str) -> String {
    k.chars()
        .filter(|&c| c != '_' && c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn find_field_rec(value: &Value, wanted: &HashSet<String>, depth: usize) -> Option<String> {
    if depth > 6 {
        return None;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if wanted.contains(&normalized_key(k)) {
                    match v {
                        Value::String(s) => return Some(s.clone()),
                        Value::Number(n) => return Some(n.to_string()),
                        _ => {}
                    }
                }
            }
            for v in map.values() {
                if let Some(found) = find_field_rec(v, wanted, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for item in items.iter().take(50) {
                if let Some(found) = find_field_rec(item, wanted, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

pub fn find_field(payload: &Value, names: &[&str]) -> Option<String> {
    let wanted: HashSet<String> = names.iter().map(|n| normalized_key(n)).collect();
    find_field_rec(payload, &wanted, 0)
}

fn walk_keys_rec(value: &Value, prefix: &str, depth: usize, out: &mut Vec<String>) {
    if depth > 5 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let p = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                out.push(p.clone());
                walk_keys_rec(v, &p, depth + 1, out);
            }
        }
        Value::Array(items) => {
            let p = format!("{prefix}[]");
            for item in items.iter().take(3) {
                walk_keys_rec(item, &p, depth + 1, out);
            }
        }
        _ => {}
    }
}

pub fn log_shape(payload: &Value) {
    let mut keys = Vec::new();
    walk_keys_rec(payload, "", 0, &mut keys);
    keys.sort();
    keys.dedup();
    let shape = if keys.is_empty() {
        "(empty)".to_string()
    } else {
        keys.join(" | ")
    };
    let dir = default_log_dir();
    let _ = fs::create_dir_all(&dir);
    let log = dir.join("payload-shape.log");
    let mut lines: Vec<String> = fs::read_to_string(&log)
        .map(|s| s.lines().map(String::from).collect())
        .unwrap_or_default();
    if lines.iter().any(|l| l == &shape) {
        return;
    }
    lines.push(shape);
    if lines.len() > 40 {
        lines.drain(0..lines.len() - 40);
    }
    let _ = fs::write(&log, lines.join("\n") + "\n");
}

pub fn log_event(mode: &str, tool: &str, target: Option<&str>, reason: Option<&str>) {
    let now = Utc::now();
    let ts = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let dir = default_log_dir();
    let _ = fs::create_dir_all(&dir);
    let log = dir.join("hooks.log");
    let verdict = if reason.is_some() { "blocked" } else { "allowed" };
    let tool_disp = if tool.is_empty() { "?" } else { tool };
    let line = if let Some(t) = target {
        let collapsed: String = t.split_whitespace().collect::<Vec<_>>().join(" ");
        let clipped: String = collapsed.chars().take(260).collect();
        format!("{ts} mode={mode} tool={tool_disp} target={clipped:?} verdict={verdict}\n")
    } else {
        format!("{ts} mode={mode} tool={tool_disp} verdict={verdict}\n")
    };
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log) {
        let _ = f.write_all(line.as_bytes());
        if let Some(r) = reason {
            let _ = writeln!(f, "  reason: {r}");
        }
    }
}

pub fn log_error(msg: &str) {
    let dir = default_log_dir();
    let _ = fs::create_dir_all(&dir);
    let log = dir.join("errors.log");
    let ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log) {
        let _ = writeln!(f, "{ts} OperGuardError: {msg}");
    }
}

fn expand_env_vars(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(end_rel) = raw[i + 1..].find('%') {
                let var = &raw[i + 1..i + 1 + end_rel];
                if !var.is_empty() && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    if let Ok(val) = std::env::var(var) {
                        out.push_str(&val);
                        i += end_rel + 2;
                        continue;
                    }
                }
            }
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    if out == "~" || out.starts_with("~/") || out.starts_with("~\\") {
        let home = user_home().to_string_lossy().into_owned();
        return format!("{home}{}", &out[1..]);
    }
    out
}

fn strip_verbatim(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn resolve_path(base: &Path, raw: &str) -> PathBuf {
    let trimmed = raw.trim().trim_matches(['"', '\'']);
    let mut value = expand_env_vars(trimmed);
    let b = value.as_bytes();
    if cfg!(windows)
        && b.len() >= 3
        && b[0] == b'/'
        && b[1].is_ascii_alphabetic()
        && b[2] == b'/'
    {
        let drive = (b[1] as char).to_ascii_uppercase();
        value = format!("{drive}:/{}", &value[3..]);
    }
    let p = PathBuf::from(&value);
    let joined = if p.is_absolute() { p } else { base.join(p) };
    if let Ok(canon) = fs::canonicalize(&joined) {
        return strip_verbatim(&canon);
    }
    let mut cur = joined.clone();
    let mut tail = Vec::new();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        if !cur.pop() {
            break;
        }
    }
    let anchor = fs::canonicalize(&cur)
        .map(|c| strip_verbatim(&c))
        .unwrap_or(cur);
    let mut full = anchor;
    for seg in tail.into_iter().rev() {
        full.push(seg);
    }
    normalize_lexical(&full)
}

pub fn relative_display(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let mut parts = Vec::new();
    for c in rel.components() {
        if let Component::Normal(os) = c {
            parts.push(os.to_string_lossy().into_owned());
        }
    }
    Some(parts.join("/"))
}

fn glob_to_regex(pattern: &str) -> Regex {
    let pat = pattern.replace('\\', "/");
    let chars: Vec<char> = pat.chars().collect();
    let mut out = String::from("^");
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if i + 1 < chars.len() && chars[i + 1] == '*' {
                    i += 2;
                    if i < chars.len() && chars[i] == '/' {
                        i += 1;
                        out.push_str("(?:.*/)?");
                    } else {
                        out.push_str(".*");
                    }
                    continue;
                }
                out.push_str("[^/]*");
            }
            '?' => out.push_str("[^/]"),
            c => {
                let mut buf = [0u8; 4];
                out.push_str(&regex::escape(c.encode_utf8(&mut buf)));
            }
        }
        i += 1;
    }
    out.push('$');
    Regex::new(&out).unwrap_or_else(|_| Regex::new("^$").unwrap())
}

pub fn path_matches(relative: &str, pattern: &str) -> bool {
    let mut rel = relative.replace('\\', "/");
    if let Some(rest) = rel.strip_prefix("./") {
        rel = rest.to_string();
    }
    glob_to_regex(pattern).is_match(&rel)
}

pub fn is_secret_sink(relative: &str, policy: &Policy) -> bool {
    if relative.is_empty() {
        return false;
    }
    policy
        .secret_sinks
        .iter()
        .any(|pat| path_matches(relative, pat))
}

pub fn is_external_temp(path: &Path, policy: &Policy) -> bool {
    for val in &policy.external_temp_roots {
        let expanded = expand_env_vars(val);
        if expanded.contains('%') {
            continue;
        }
        let p = PathBuf::from(&expanded);
        if !p.is_absolute() {
            continue;
        }
        let root = fs::canonicalize(&p)
            .map(|c| strip_verbatim(&c))
            .unwrap_or_else(|_| normalize_lexical(&p));
        if path.starts_with(&root) {
            return true;
        }
    }
    false
}

pub fn destination_allows_secret(root: &Path, policy: &Policy, raw_path: &str) -> bool {
    let resolved = resolve_path(root, raw_path);
    if is_external_temp(&resolved, policy) {
        return true;
    }
    if let Some(rel) = relative_display(root, &resolved) {
        return is_secret_sink(&rel, policy);
    }
    false
}

pub fn is_allowed_write_path(root: &Path, policy: &Policy, raw_path: &str) -> bool {
    let resolved = resolve_path(root, raw_path);
    if is_external_temp(&resolved, policy) {
        return true;
    }
    for entry in &policy.allowed_write_roots {
        let allowed = resolve_path(root, entry);
        if resolved.starts_with(&allowed) {
            return true;
        }
    }
    false
}

fn secret_patterns() -> &'static [(&'static str, Regex)] {
    static P: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    P.get_or_init(|| {
        vec![
            ("openai", Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}").unwrap()),
            ("anthropic", Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{20,}").unwrap()),
            ("github", Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}").unwrap()),
            ("github_pat", Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}").unwrap()),
            ("aws", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap()),
            ("slack", Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}").unwrap()),
            ("google", Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap()),
            ("stripe", Regex::new(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}").unwrap()),
            (
                "private_key",
                Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap(),
            ),
        ]
    })
}

pub fn load_env_values(root: &Path) -> Vec<String> {
    let env_file = root.join(".env");
    let Ok(text) = fs::read_to_string(env_file) else {
        return Vec::new();
    };
    let mut vals = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((_, v)) = trimmed.split_once('=') {
            let v = v.trim().trim_matches(['"', '\'']);
            if v.len() >= 16 && !v.contains(' ') {
                vals.push(v.to_string());
            }
        }
    }
    vals
}

pub fn secret_hits(text: &str, env_values: &[String]) -> Vec<String> {
    let mut hits = Vec::new();
    for (name, re) in secret_patterns() {
        if re.is_match(text) {
            hits.push((*name).to_string());
        }
    }
    if env_values.iter().any(|v| text.contains(v.as_str())) {
        hits.push("env_value".to_string());
    }
    hits
}
