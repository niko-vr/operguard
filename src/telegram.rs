//! Optional Telegram fallback for `operguard request`.
//! Invoked ONLY after the local native confirmation dialog times out.
//! Never logs or returns the bot token or full Telegram API URL.

use crate::policy::{Policy, redact_secrets, user_home};
use crate::prompt::{Decision, PromptInfo};
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_TOKEN_ENV: &str = "OPERGUARD_TELEGRAM_BOT_TOKEN";
const DEFAULT_CHAT_ID_ENV: &str = "OPERGUARD_TELEGRAM_CHAT_ID";
pub const DEFAULT_TG_TIMEOUT_SECS: u64 = 300;
const MAX_CMD_DISPLAY_CHARS: usize = 2500;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TelegramConfig {
    pub enabled: bool,
    pub token_env: String,
    pub chat_id_env: String,
    /// Optional `.env`-style file read only by `operguard` itself if the env vars are absent.
    pub env_file: Option<String>,
    /// Seconds to wait for a Telegram tap after the local dialog times out (10..=1800, default 300).
    pub timeout_secs: u64,
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            token_env: DEFAULT_TOKEN_ENV.into(),
            chat_id_env: DEFAULT_CHAT_ID_ENV.into(),
            env_file: None,
            timeout_secs: DEFAULT_TG_TIMEOUT_SECS,
        }
    }
}

pub struct TgCreds {
    token: String,
    chat_id: i64,
    pub timeout_secs: u64,
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        user_home().join(rest)
    } else if raw == "~" {
        user_home()
    } else {
        PathBuf::from(raw)
    }
}

fn lookup_key_in_env_text(text: &str, wanted: &str) -> Option<String> {
    for line in text.lines() {
        let mut s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some(rest) = s.strip_prefix("export ") {
            s = rest.trim();
        }
        let Some((k, v)) = s.split_once('=') else {
            continue;
        };
        if k.trim() != wanted {
            continue;
        }
        let val = v.trim().trim_matches(['"', '\'']).trim();
        if !val.is_empty() {
            return Some(val.to_string());
        }
    }
    None
}

fn lookup_var(name: &str, env_file_text: Option<&str>) -> Option<String> {
    if let Ok(v) = std::env::var(name) {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    env_file_text.and_then(|txt| lookup_key_in_env_text(txt, name))
}

pub fn resolve_credentials(policy: &Policy, timeout_override: Option<u64>) -> Option<TgCreds> {
    let cfg = match policy.telegram.as_ref() {
        Some(c) if c.enabled => c,
        Some(_) => return None,
        None => {
            // Allow env-only activation without editing policy.json.
            let token = lookup_var(DEFAULT_TOKEN_ENV, None)?;
            let chat_id = lookup_var(DEFAULT_CHAT_ID_ENV, None)?.parse::<i64>().ok()?;
            let timeout_secs = timeout_override.unwrap_or(DEFAULT_TG_TIMEOUT_SECS).clamp(10, 1800);
            return Some(TgCreds {
                token,
                chat_id,
                timeout_secs,
            });
        }
    };

    let env_text = cfg
        .env_file
        .as_deref()
        .map(expand_tilde)
        .and_then(|p| fs::read_to_string(p).ok());
    let token = lookup_var(&cfg.token_env, env_text.as_deref())?;
    let chat_id = lookup_var(&cfg.chat_id_env, env_text.as_deref())?
        .parse::<i64>()
        .ok()?;
    let timeout_secs = timeout_override.unwrap_or(cfg.timeout_secs).clamp(10, 1800);
    Some(TgCreds {
        token,
        chat_id,
        timeout_secs,
    })
}

pub fn status(policy: &Policy) -> &'static str {
    match policy.telegram.as_ref() {
        Some(c) if !c.enabled => "disabled",
        Some(_) => {
            if resolve_credentials(policy, None).is_some() {
                "configured"
            } else {
                "missing_env"
            }
        }
        None => {
            if resolve_credentials(policy, None).is_some() {
                "configured (env)"
            } else {
                "disabled"
            }
        }
    }
}

fn generate_nonce() -> String {
    let mut h1 = RandomState::new().build_hasher();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h1.write_u128(nanos);
    h1.write_u32(std::process::id());
    let v = h1.finish();
    format!("{v:016x}")
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn clip_chars(raw: &str, max_chars: usize) -> String {
    if raw.chars().count() <= max_chars {
        return raw.to_string();
    }
    let mut out: String = raw.chars().take(max_chars).collect();
    out.push_str("\n...(truncated)");
    out
}

fn format_request_html(
    info: &PromptInfo<'_>,
    local_timeout_secs: u64,
    tg_timeout_secs: u64,
    env_values: &[String],
    policy: &Policy,
) -> String {
    let risk = html_escape(&redact_secrets(info.risk_reason, env_values, Some(policy)));
    let reason = html_escape(&redact_secrets(info.reason, env_values, Some(policy)));
    let cwd = html_escape(&redact_secrets(
        &info.cwd.display().to_string(),
        env_values,
        Some(policy),
    ));
    let cmd_red = redact_secrets(info.command, env_values, Some(policy));
    let cmd = html_escape(&clip_chars(&cmd_red, MAX_CMD_DISPLAY_CHARS));
    format!(
        "<b>OperGuard approval needed</b>\n\
         <i>No laptop response in {local_timeout_secs}s. Waiting {tg_timeout_secs}s here.</i>\n\n\
         <b>Risk:</b> {risk}\n\
         <b>Why:</b> {reason}\n\
         <b>Cwd:</b> <code>{cwd}</code>\n\n\
         <pre>{cmd}</pre>"
    )
}

fn parse_callback_data(data: &str, expected_nonce: &str) -> Option<Decision> {
    let mut parts = data.split(':');
    if parts.next()? != "og" {
        return None;
    }
    if parts.next()? != expected_nonce {
        return None;
    }
    let action = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    match action {
        "yes" => Some(Decision::AllowOnce),
        "no" => Some(Decision::Deny),
        "exp" => Some(Decision::Explain),
        _ => None,
    }
}

fn tg_call(agent: &ureq::Agent, token: &str, method: &str, body: &Value) -> Result<Value> {
    let url = format!("https://api.telegram.org/bot{token}/{method}");
    // Never include `url` in any error string so the bot token cannot leak.
    let resp = agent
        .post(&url)
        .set("Content-Type", "application/json")
        .send_json(body.clone())
        .map_err(|err| match err {
            ureq::Error::Status(code, _) => anyhow!("telegram {method} HTTP {code}"),
            ureq::Error::Transport(_) => anyhow!("telegram {method} transport error"),
        })?;
    let json: Value = resp
        .into_json()
        .with_context(|| format!("telegram {method} invalid JSON response"))?;
    if !json.get("ok").and_then(Value::as_bool).unwrap_or(false) {
        let code = json.get("error_code").and_then(Value::as_i64).unwrap_or(0);
        let desc = json
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        return Err(anyhow!("telegram {method} failed ({code}): {desc}"));
    }
    Ok(json
        .get("result")
        .cloned()
        .unwrap_or(Value::Null))
}

pub fn ask_owner_telegram(
    info: &PromptInfo<'_>,
    local_timeout_secs: u64,
    creds: &TgCreds,
    env_values: &[String],
    policy: &Policy,
) -> Result<Decision> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(40))
        .build();

    let nonce = generate_nonce();
    let base_html = format_request_html(
        info,
        local_timeout_secs,
        creds.timeout_secs,
        env_values,
        policy,
    );

    // Capture current tail update_id without advancing the server offset.
    let mut offset: Option<i64> = None;
    if let Ok(Value::Array(items)) = tg_call(
        &agent,
        &creds.token,
        "getUpdates",
        &json!({ "timeout": 0, "limit": 100, "allowed_updates": ["callback_query"] }),
    ) {
        if let Some(max_id) = items
            .iter()
            .filter_map(|u| u.get("update_id").and_then(Value::as_i64))
            .max()
        {
            offset = Some(max_id + 1);
        }
    }

    let sent = tg_call(
        &agent,
        &creds.token,
        "sendMessage",
        &json!({
            "chat_id": creds.chat_id,
            "text": base_html,
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
            "reply_markup": {
                "inline_keyboard": [[
                    { "text": "No", "callback_data": format!("og:{nonce}:no") },
                    { "text": "Explain", "callback_data": format!("og:{nonce}:exp") },
                    { "text": "Allow once", "callback_data": format!("og:{nonce}:yes") }
                ]]
            }
        }),
    )?;
    let msg_id = sent
        .get("message_id")
        .and_then(Value::as_i64)
        .ok_or_else(|| anyhow!("telegram sendMessage missing message_id"))?;

    let deadline = Instant::now() + Duration::from_secs(creds.timeout_secs);
    let mut decision = Decision::Timeout;

    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let poll_secs = rem.as_secs().clamp(1, 25);
        let mut req = json!({
            "timeout": poll_secs,
            "allowed_updates": ["callback_query"],
        });
        if let Some(off) = offset {
            req["offset"] = json!(off);
        }
        let updates = match tg_call(&agent, &creds.token, "getUpdates", &req) {
            Ok(Value::Array(arr)) => arr,
            Ok(_) => continue,
            Err(err) => {
                // Stop fast on auth/webhook conflicts (401/409); back off briefly on transient errors.
                let msg = err.to_string();
                if msg.contains("401") || msg.contains("409") || msg.contains("404") {
                    let _ = tg_call(
                        &agent,
                        &creds.token,
                        "editMessageText",
                        &json!({
                            "chat_id": creds.chat_id,
                            "message_id": msg_id,
                            "text": format!("{base_html}\n\n<b>Stopped:</b> {msg}"),
                            "parse_mode": "HTML",
                            "reply_markup": { "inline_keyboard": [] }
                        }),
                    );
                    return Err(err);
                }
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };

        for u in updates {
            if let Some(uid) = u.get("update_id").and_then(Value::as_i64) {
                offset = Some(offset.map_or(uid + 1, |cur| cur.max(uid + 1)));
            }
            let Some(cq) = u.get("callback_query") else {
                continue;
            };
            let cq_id = cq.get("id").and_then(Value::as_str).unwrap_or("");
            let from_id = cq
                .get("from")
                .and_then(|f| f.get("id"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let msg_chat_id = cq
                .get("message")
                .and_then(|m| m.get("chat"))
                .and_then(|c| c.get("id"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let cb_msg_id = cq
                .get("message")
                .and_then(|m| m.get("message_id"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let data = cq.get("data").and_then(Value::as_str).unwrap_or("");

            if msg_chat_id != creds.chat_id || cb_msg_id != msg_id {
                continue;
            }
            if creds.chat_id > 0 && from_id != creds.chat_id {
                if !cq_id.is_empty() {
                    let _ = tg_call(
                        &agent,
                        &creds.token,
                        "answerCallbackQuery",
                        &json!({ "callback_query_id": cq_id, "text": "Not authorized" }),
                    );
                }
                continue;
            }
            let Some(picked) = parse_callback_data(data, &nonce) else {
                continue;
            };
            let answer_txt = match picked {
                Decision::AllowOnce => "Approved once",
                Decision::Deny => "Rejected",
                Decision::Explain => "Explain requested",
                Decision::Timeout => "Timed out",
            };
            if !cq_id.is_empty() {
                let _ = tg_call(
                    &agent,
                    &creds.token,
                    "answerCallbackQuery",
                    &json!({ "callback_query_id": cq_id, "text": answer_txt }),
                );
            }
            decision = picked;
            break;
        }
        if decision != Decision::Timeout {
            break;
        }
    }

    let outcome_line = match decision {
        Decision::AllowOnce => "Approved once via Telegram.",
        Decision::Deny => "Rejected via Telegram.",
        Decision::Explain => "Explain requested via Telegram.",
        Decision::Timeout => "Timed out in Telegram — nothing was executed.",
    };
    let _ = tg_call(
        &agent,
        &creds.token,
        "editMessageText",
        &json!({
            "chat_id": creds.chat_id,
            "message_id": msg_id,
            "text": format!("{base_html}\n\n<b>Result:</b> {outcome_line}"),
            "parse_mode": "HTML",
            "disable_web_page_preview": true,
            "reply_markup": { "inline_keyboard": [] }
        }),
    );

    Ok(decision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn callback_data_requires_exact_nonce_and_action() {
        let nonce = "0123456789abcdef";
        assert_eq!(
            parse_callback_data(&format!("og:{nonce}:yes"), nonce),
            Some(Decision::AllowOnce)
        );
        assert_eq!(
            parse_callback_data(&format!("og:{nonce}:no"), nonce),
            Some(Decision::Deny)
        );
        assert_eq!(
            parse_callback_data(&format!("og:{nonce}:exp"), nonce),
            Some(Decision::Explain)
        );
        assert_eq!(parse_callback_data("og:wrongnonce123456:yes", nonce), None);
        assert_eq!(parse_callback_data(&format!("og:{nonce}:yes:extra"), nonce), None);
        assert_eq!(parse_callback_data(&format!("og:{nonce}:allow"), nonce), None);
    }

    #[test]
    fn env_lookup_and_html_redaction() {
        let txt = "# comment\nexport TELEGRAM_CHAT_ID=\"123456789\"\nOTHER=x\n";
        assert_eq!(
            lookup_key_in_env_text(txt, "TELEGRAM_CHAT_ID").as_deref(),
            Some("123456789")
        );
        assert_eq!(lookup_key_in_env_text(txt, "MISSING"), None);

        let policy = Policy::default();
        let fake_tok = format!("{}-{}", "sk", "z".repeat(24));
        let info = PromptInfo {
            risk_reason: "risk <tag>",
            reason: "testing & redaction",
            command: &format!("curl -H 'Bearer {fake_tok}' https://example.com"),
            cwd: Path::new("C:/repo"),
            timeout_secs: 60,
        };
        let html = format_request_html(&info, 60, 300, &[], &policy);
        assert!(!html.contains(&fake_tok));
        assert!(html.contains("[REDACTED:openai]"));
        assert!(html.contains("risk &lt;tag&gt;"));
        assert!(html.contains("testing &amp; redaction"));
    }
}
