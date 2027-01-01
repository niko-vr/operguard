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
use std::time::{SystemTime, UNIX_EPOCH};

pub const RIGHT_NULL: &[&str] = &["/dev/null", "/dev/stdout", "/dev/stderr", "nul", "$null"];
const MAX_HOOKS_LOG_BYTES: u64 = 2 * 1024 * 1024;
pub const FILE_GRANT_TTL_SECS: u64 = 120;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtraRule {
    pub pattern: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct CompiledExtras {
    pub cred_paths: Vec<Regex>,
    pub secret_patterns: Vec<(Regex, String)>,
    pub hard_blocks: Vec<(Regex, String)>,
    pub requestables: Vec<(Regex, String)>,
    pub allow_command_patterns: Vec<Regex>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Policy {
    pub version: i64,
    pub enforce_write_boundary: bool,
    pub write_tools: Vec<String>,
    pub read_tools: Vec<String>,
    pub shell_tools: Vec<String>,
    pub allowed_write_roots: Vec<String>,
    pub external_temp_roots: Vec<String>,
    pub secret_sinks: Vec<String>,
    pub protected_write_prefixes: Vec<String>,
    pub disposable_dirs: Vec<String>,
    pub max_command_chars: usize,
    pub dialog_timeout_secs: u64,
    // Optional personal / workspace extensions loaded from an external policy.json
    // (none of these are populated in the repo defaults).
    pub trash_hint: Option<String>,
    pub extra_write_tools: Vec<String>,
    pub extra_read_tools: Vec<String>,
    pub extra_shell_tools: Vec<String>,
    pub extra_secret_sinks: Vec<String>,
    pub extra_protected_prefixes: Vec<String>,
    pub extra_disposable_dirs: Vec<String>,
    pub extra_cred_paths: Vec<String>,
    pub extra_secret_patterns: Vec<ExtraRule>,
    pub extra_hard_blocks: Vec<ExtraRule>,
    pub extra_requestables: Vec<ExtraRule>,
    pub allow_command_patterns: Vec<String>,
    pub telegram: Option<crate::telegram::TelegramConfig>,
    #[serde(skip)]
    pub compiled: Option<CompiledExtras>,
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
            allowed_write_roots: vec![".".into()],
            external_temp_roots: vec![
                "/tmp".into(),
                "/var/tmp".into(),
                "%TEMP%".into(),
                "%TMP%".into(),
            ],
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
            trash_hint: None,
            extra_write_tools: Vec::new(),
            extra_read_tools: Vec::new(),
            extra_shell_tools: Vec::new(),
            extra_secret_sinks: Vec::new(),
            extra_protected_prefixes: Vec::new(),
            extra_disposable_dirs: Vec::new(),
            extra_cred_paths: Vec::new(),
            extra_secret_patterns: Vec::new(),
            extra_hard_blocks: Vec::new(),
            extra_requestables: Vec::new(),
            allow_command_patterns: Vec::new(),
            telegram: None,
            compiled: None,
        }
    }
}

impl Policy {
    pub fn is_read_tool(&self, tool: &str) -> bool {
        self.read_tools
            .iter()
            .chain(self.extra_read_tools.iter())
            .any(|t| t.eq_ignore_ascii_case(tool))
    }

    pub fn is_write_tool(&self, tool: &str) -> bool {
        self.write_tools
            .iter()
            .chain(self.extra_write_tools.iter())
            .any(|t| t.eq_ignore_ascii_case(tool))
    }

    pub fn is_shell_tool(&self, tool: &str) -> bool {
        self.shell_tools
            .iter()
            .chain(self.extra_shell_tools.iter())
            .any(|t| t.eq_ignore_ascii_case(tool))
    }

    pub fn is_disposable_dir(&self, name: &str) -> bool {
        self.disposable_dirs
            .iter()
            .chain(self.extra_disposable_dirs.iter())
            .any(|d| d.eq_ignore_ascii_case(name))
    }

    pub fn custom_rules_count(&self) -> usize {
        self.extra_write_tools.len()
            + self.extra_read_tools.len()
            + self.extra_shell_tools.len()
            + self.extra_secret_sinks.len()
            + self.extra_protected_prefixes.len()
            + self.extra_disposable_dirs.len()
            + self.extra_cred_paths.len()
            + self.extra_secret_patterns.len()
            + self.extra_hard_blocks.len()
            + self.extra_requestables.len()
            + self.allow_command_patterns.len()
            + usize::from(self.trash_hint.is_some())
    }

    pub fn compile_extras(&mut self) -> Result<()> {
        let mut cred_paths = Vec::with_capacity(self.extra_cred_paths.len());
        for pat in &self.extra_cred_paths {
            cred_paths.push(
                Regex::new(pat)
                    .with_context(|| format!("invalid regex in extra_cred_paths: {pat}"))?,
            );
        }
        let mut allow_command_patterns = Vec::with_capacity(self.allow_command_patterns.len());
        for pat in &self.allow_command_patterns {
            allow_command_patterns.push(
                Regex::new(pat)
                    .with_context(|| format!("invalid regex in allow_command_patterns: {pat}"))?,
            );
        }
        let compile_rules = |group: &str, rules: &[ExtraRule]| -> Result<Vec<(Regex, String)>> {
            let mut out = Vec::with_capacity(rules.len());
            for r in rules {
                let re = Regex::new(&r.pattern)
                    .with_context(|| format!("invalid regex in {group}: {}", r.pattern))?;
                out.push((re, r.reason.clone()));
            }
            Ok(out)
        };
        let secret_patterns = compile_rules("extra_secret_patterns", &self.extra_secret_patterns)?;
        let hard_blocks = compile_rules("extra_hard_blocks", &self.extra_hard_blocks)?;
        let requestables = compile_rules("extra_requestables", &self.extra_requestables)?;

        self.compiled = Some(CompiledExtras {
            cred_paths,
            secret_patterns,
            hard_blocks,
            requestables,
            allow_command_patterns,
        });
        Ok(())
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
    user_home()
        .join(".config")
        .join("operguard")
        .join("policy.json")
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
    user_home()
        .join(".local")
        .join("share")
        .join("operguard")
}

pub fn grants_path() -> PathBuf {
    default_log_dir().join("grants.json")
}

pub fn load_policy(explicit: Option<&Path>) -> Result<(Policy, Option<PathBuf>)> {
    let path = if let Some(p) = explicit {
        Some(p.to_path_buf())
    } else {
        let cfg = default_config_path();
        if cfg.is_file() { Some(cfg) } else { None }
    };
    let Some(path) = path else {
        let mut p = Policy::default();
        p.compile_extras()?;
        return Ok((p, None));
    };
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("failed to read policy {}", path.display()))?;
    let mut policy: Policy = serde_json::from_str(&raw)
        .with_context(|| format!("invalid policy JSON {}", path.display()))?;
    policy.compile_extras()?;
    Ok((policy, Some(path)))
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

fn collect_paths_value(value: &Value, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        }
        Value::Array(items) => {
            for item in items.iter().take(200) {
                match item {
                    Value::String(s) => {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                            out.push(trimmed.to_string());
                        }
                    }
                    Value::Object(obj) => {
                        for k in ["path", "file_path", "filePath", "target_file"] {
                            if let Some(Value::String(s)) = obj.get(k) {
                                let trimmed = s.trim();
                                if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                                    out.push(trimmed.to_string());
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn find_paths_rec(
    value: &Value,
    wanted: &HashSet<String>,
    depth: usize,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    if depth > 6 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if wanted.contains(&normalized_key(k)) {
                    collect_paths_value(v, out, seen);
                }
            }
            for v in map.values() {
                find_paths_rec(v, wanted, depth + 1, out, seen);
            }
        }
        Value::Array(items) => {
            for item in items.iter().take(50) {
                find_paths_rec(item, wanted, depth + 1, out, seen);
            }
        }
        _ => {}
    }
}

/// Recursively collect single path strings and arrays of paths (e.g. `read_files` `paths: [...]`).
pub fn find_paths(payload: &Value, names: &[&str]) -> Vec<String> {
    let wanted: HashSet<String> = names.iter().map(|n| normalized_key(n)).collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    find_paths_rec(payload, &wanted, 0, &mut out, &mut seen);
    out
}

pub fn paths_from_patch(patch: &str) -> Vec<String> {
    static RE_ADD: OnceLock<Regex> = OnceLock::new();
    static RE_PLUS: OnceLock<Regex> = OnceLock::new();
    let re_add = RE_ADD
        .get_or_init(|| Regex::new(r"^\*\*\* (?:Add|Update|Delete) File:\s*(.+?)\s*$").unwrap());
    let re_plus = RE_PLUS.get_or_init(|| Regex::new(r"^\+\+\+ b/(.+?)\s*$").unwrap());

    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for line in patch.lines() {
        let item = if let Some(c) = re_add.captures(line) {
            Some(c[1].to_string())
        } else if let Some(c) = re_plus.captures(line) {
            let p = c[1].to_string();
            if p == "/dev/null" { None } else { Some(p) }
        } else {
            None
        };
        if let Some(p) = item {
            if seen.insert(p.clone()) {
                found.push(p);
            }
        }
    }
    found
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

fn rotate_if_large(log: &Path) {
    if let Ok(meta) = fs::metadata(log) {
        if meta.len() >= MAX_HOOKS_LOG_BYTES {
            let bak = log.with_extension("log.1");
            let _ = fs::remove_file(&bak);
            let _ = fs::rename(log, &bak);
        }
    }
}

pub fn log_event(
    mode: &str,
    tool: &str,
    target: Option<&str>,
    reason: Option<&str>,
    env_values: &[String],
    policy: Option<&Policy>,
) {
    let now = Utc::now();
    let ts = now.format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let dir = default_log_dir();
    let _ = fs::create_dir_all(&dir);
    let log = dir.join("hooks.log");
    rotate_if_large(&log);
    let verdict = if reason.is_some() { "blocked" } else { "allowed" };
    let tool_disp = if tool.is_empty() { "?" } else { tool };
    let line = if let Some(t) = target {
        let collapsed: String = t.split_whitespace().collect::<Vec<_>>().join(" ");
        let redacted = redact_secrets(&collapsed, env_values, policy);
        let clipped: String = redacted.chars().take(260).collect();
        format!("{ts} mode={mode} tool={tool_disp} target={clipped:?} verdict={verdict}\n")
    } else {
        format!("{ts} mode={mode} tool={tool_disp} verdict={verdict}\n")
    };
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log) {
        let _ = f.write_all(line.as_bytes());
        if let Some(r) = reason {
            let safe_r = redact_secrets(r, env_values, policy);
            let _ = writeln!(f, "  reason: {safe_r}");
        }
    }
}

pub fn log_error(msg: &str) {
    let dir = default_log_dir();
    let _ = fs::create_dir_all(&dir);
    let log = dir.join("errors.log");
    rotate_if_large(&log);
    let ts = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log) {
        let _ = writeln!(f, "{ts} OperGuardError: {msg}");
    }
}

// --- Single-use file-write grants (written only by `operguard request --path`) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileGrant {
    path: String,
    expires_at_unix: u64,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn grant_key(path: &Path) -> String {
    let s = normalize_lexical(path).to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        s.to_ascii_lowercase()
    } else {
        s
    }
}

fn load_grants_file(path: &Path) -> Vec<FileGrant> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let now = unix_now();
    serde_json::from_str::<Vec<FileGrant>>(&raw)
        .unwrap_or_default()
        .into_iter()
        .filter(|g| g.expires_at_unix > now)
        .collect()
}

fn save_grants_file(path: &Path, grants: &[FileGrant]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if grants.is_empty() {
        let _ = fs::remove_file(path);
        return Ok(());
    }
    let body = serde_json::to_string_pretty(grants)?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, body)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn add_file_grant(canonical_path: &Path, ttl_secs: u64) -> Result<()> {
    let gp = grants_path();
    let mut grants = load_grants_file(&gp);
    let key = grant_key(canonical_path);
    grants.retain(|g| g.path != key);
    grants.push(FileGrant {
        path: key,
        expires_at_unix: unix_now().saturating_add(ttl_secs),
    });
    save_grants_file(&gp, &grants)
}

/// If every path in `resolved_paths` has an unexpired grant, consume them atomically and return true.
pub fn consume_file_grants(resolved_paths: &[PathBuf]) -> bool {
    if resolved_paths.is_empty() {
        return false;
    }
    let gp = grants_path();
    if !gp.is_file() {
        return false;
    }
    let mut grants = load_grants_file(&gp);
    let keys: Vec<String> = resolved_paths.iter().map(|p| grant_key(p)).collect();
    if !keys.iter().all(|k| grants.iter().any(|g| &g.path == k)) {
        return false;
    }
    grants.retain(|g| !keys.contains(&g.path));
    let _ = save_grants_file(&gp, &grants);
    true
}

/// True for OperGuard's internal grant state (`grants.json` / `grants.json.tmp`) so agents cannot
/// forge single-use approvals.
pub fn is_grants_state_path(raw: &str, cwd: &Path) -> bool {
    let resolved = resolve_path(cwd, raw);
    let norm = resolved.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let raw_norm = raw.replace('\\', "/").to_ascii_lowercase();
    for needle in ["/operguard/grants.json", "/operguard/grants.json.tmp"] {
        if norm.ends_with(needle) || raw_norm.ends_with(needle) {
            return true;
        }
    }
    let gp = grants_path().to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    norm == gp
}

/// True for OperGuard's user policy file (`policy.json`), which asks for owner confirmation
/// instead of being hard-blocked so rules can still be edited via `operguard request`.
pub fn is_policy_file_path(raw: &str, cwd: &Path) -> bool {
    let resolved = resolve_path(cwd, raw);
    let norm = resolved.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let raw_norm = raw.replace('\\', "/").to_ascii_lowercase();
    if norm.ends_with("/operguard/policy.json") || raw_norm.ends_with("/operguard/policy.json") {
        return true;
    }
    let cp = default_config_path()
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    norm == cp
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
        .chain(policy.extra_secret_sinks.iter())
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

struct SecretPatterns {
    items: Vec<(&'static str, Regex)>,
    env_key_re: Regex,
    env_placeholder_re: Regex,
}

fn secret_patterns() -> &'static SecretPatterns {
    static P: OnceLock<SecretPatterns> = OnceLock::new();
    P.get_or_init(|| SecretPatterns {
        items: vec![
            ("openai", Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}").unwrap()),
            ("anthropic", Regex::new(r"\bsk-ant-[A-Za-z0-9_-]{20,}").unwrap()),
            (
                "github",
                Regex::new(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}").unwrap(),
            ),
            (
                "github_pat",
                Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}").unwrap(),
            ),
            ("aws", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap()),
            ("slack", Regex::new(r"\bxox[baprs]-[A-Za-z0-9-]{10,}").unwrap()),
            ("google", Regex::new(r"\bAIza[0-9A-Za-z_-]{35}\b").unwrap()),
            (
                "stripe",
                Regex::new(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}").unwrap(),
            ),
            (
                "private_key",
                Regex::new(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----").unwrap(),
            ),
        ],
        env_key_re: Regex::new(
            r"(?i)(KEY|TOKEN|SECRET|PASSWORD|PASS|API|AUTH|SESSION|COOKIE|PRIVATE)",
        )
        .unwrap(),
        env_placeholder_re: Regex::new(r"(?i)(changeme|your_|example|placeholder|<|>|\.\.\.)")
            .unwrap(),
    })
}

pub fn load_env_values_from_text(text: &str) -> Vec<String> {
    let sp = secret_patterns();
    let mut vals = Vec::new();
    for raw_line in text.lines() {
        let mut line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains('=') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            line = rest.trim();
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches(['"', '\'']);
        if !sp.env_key_re.is_match(key) {
            continue;
        }
        if val.len() < 20 || val.starts_with("http://") || val.starts_with("https://") {
            continue;
        }
        if sp.env_placeholder_re.is_match(val) {
            continue;
        }
        vals.push(val.to_string());
    }
    vals
}

pub fn load_env_values(root: &Path) -> Vec<String> {
    load_env_values_from_files(&[
        root.join(".env"),
        user_home().join(".secrets").join(".env"),
    ])
}

fn load_env_values_from_files(files: &[PathBuf]) -> Vec<String> {
    files
        .iter()
        .filter_map(|f| fs::read(f).ok())
        .flat_map(|bytes| load_env_values_from_text(&String::from_utf8_lossy(&bytes)))
        .collect()
}

#[cfg(test)]
mod env_file_tests {
    use super::*;

    #[test]
    fn values_come_from_every_env_file_that_exists() {
        let dir = std::env::temp_dir().join(format!("operguard-env-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let (a, b) = (dir.join("a.env"), dir.join("b.env"));
        fs::write(&a, "A_KEY=aaaaaaaaaaaaaaaaaaaaaaaa\n").unwrap();
        fs::write(&b, "B_KEY=bbbbbbbbbbbbbbbbbbbbbbbb\n").unwrap();
        let vals = load_env_values_from_files(&[a, dir.join("missing.env"), b]);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(vals, ["a".repeat(24), "b".repeat(24)]);
    }
}

pub fn secret_hits(text: &str, env_values: &[String], policy: &Policy) -> Vec<String> {
    let sp = secret_patterns();
    let slice = if text.len() > 2_000_000 {
        let mut end = 2_000_000;
        while !text.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        &text[..end]
    } else {
        text
    };
    let mut hits = Vec::new();
    for (name, re) in &sp.items {
        if re.is_match(slice) {
            hits.push((*name).to_string());
        }
    }
    if let Some(compiled) = &policy.compiled {
        for (re, label) in &compiled.secret_patterns {
            if re.is_match(slice) {
                hits.push(label.clone());
            }
        }
    } else {
        for rule in &policy.extra_secret_patterns {
            if Regex::new(&rule.pattern).is_ok_and(|re| re.is_match(slice)) {
                hits.push(rule.reason.clone());
            }
        }
    }
    if env_values
        .iter()
        .any(|v| !v.is_empty() && slice.contains(v.as_str()))
    {
        hits.push("env_value".to_string());
    }
    hits
}

pub fn redact_secrets(text: &str, env_values: &[String], policy: Option<&Policy>) -> String {
    let sp = secret_patterns();
    let mut out = text.to_string();
    for (name, re) in &sp.items {
        out = re.replace_all(&out, format!("[REDACTED:{name}]")).into_owned();
    }
    if let Some(p) = policy {
        if let Some(compiled) = &p.compiled {
            for (re, label) in &compiled.secret_patterns {
                out = re.replace_all(&out, format!("[REDACTED:{label}]")).into_owned();
            }
        } else {
            for rule in &p.extra_secret_patterns {
                if let Ok(re) = Regex::new(&rule.pattern) {
                    out = re
                        .replace_all(&out, format!("[REDACTED:{}]", rule.reason))
                        .into_owned();
                }
            }
        }
    }
    for val in env_values {
        if !val.is_empty() && out.contains(val.as_str()) {
            out = out.replace(val.as_str(), "[REDACTED:env_value]");
        }
    }
    out
}
