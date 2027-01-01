use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn run_bin(args: &[&str], stdin_data: &str, local_app_data: &Path) -> (i32, String, String) {
    let exe = env!("CARGO_BIN_EXE_operguard");
    let mut child = Command::new(exe)
        .args(args)
        .env("LOCALAPPDATA", local_app_data)
        .env("XDG_DATA_HOME", local_app_data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn operguard");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_data.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn cli_end_to_end_fail_closed_redaction_and_grants() {
    let base = std::env::temp_dir().join(format!("operguard-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("ws");
    let local = base.join("local");
    let outside = base.join("outside.txt");
    let isolated_policy = base.join("empty-policy.json");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&local).unwrap();
    std::fs::write(
        &isolated_policy,
        r#"{"enforce_write_boundary":true,"external_temp_roots":[]}"#,
    )
    .unwrap();
    let default_policy = base.join("default-policy.json");
    std::fs::write(&default_policy, r#"{"external_temp_roots":[]}"#).unwrap();

    let root_s = root.to_string_lossy().into_owned();
    let pol_s = isolated_policy.to_string_lossy().into_owned();
    let out_s = outside.to_string_lossy().replace('\\', "/");

    // 1) Malformed JSON on stdin must fail closed (exit 2).
    let (code, _, stderr) = run_bin(
        &["--freebuff", "--root", &root_s, "--policy", &pol_s],
        "{not json",
        &local,
    );
    assert_eq!(code, 2);
    assert!(stderr.contains("invalid hook payload JSON"));

    // 2a) With default enforce_write_boundary=false, --freebuff allows writes outside workspace.
    let def_s = default_policy.to_string_lossy().into_owned();
    let outside_payload = json!({
        "tool_name": "write_file",
        "tool_input": { "path": out_s, "content": "hi" }
    })
    .to_string();
    let (code_free, _, _) = run_bin(
        &["--freebuff", "--root", &root_s, "--policy", &def_s],
        &outside_payload,
        &local,
    );
    assert_eq!(code_free, 0);

    // 2b) With enforce_write_boundary=true, write outside workspace suggests --path (NOT --command and NOT trash hint).
    let payload = json!({
        "tool_name": "write_file",
        "tool_input": { "path": out_s, "content": "hi" }
    })
    .to_string();
    let (code, stdout, _) = run_bin(
        &["--freebuff", "--root", &root_s, "--policy", &pol_s],
        &payload,
        &local,
    );
    assert_eq!(code, 2);
    assert!(stdout.contains("--path"));
    assert!(!stdout.contains("--command"));
    assert!(!stdout.contains("Recycle Bin"));

    // 3) Single-use grant: seed grants.json in isolated dir; first write passes, second blocks.
    let grants_file = local.join("operguard").join("grants.json");
    std::fs::create_dir_all(grants_file.parent().unwrap()).unwrap();
    // Match grant_key(): canonicalize the existing parent, then apply Windows case-folding.
    let canon_base = std::fs::canonicalize(&base).unwrap_or_else(|_| base.clone());
    let mut canon_outside = canon_base.join("outside.txt");
    let canon_s = canon_outside.to_string_lossy().into_owned();
    if let Some(rest) = canon_s.strip_prefix(r"\\?\") {
        canon_outside = PathBuf::from(rest);
    }
    let mut key = canon_outside.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        key = key.to_ascii_lowercase();
    }
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 120;
    std::fs::write(
        &grants_file,
        json!([{ "path": key, "expires_at_unix": exp }]).to_string(),
    )
    .unwrap();
    let (code_ok, _, _) = run_bin(
        &["--freebuff", "--root", &root_s, "--policy", &pol_s],
        &payload,
        &local,
    );
    assert_eq!(code_ok, 0, "first granted write should succeed");
    let (code_again, _, _) = run_bin(
        &["--freebuff", "--root", &root_s, "--policy", &pol_s],
        &payload,
        &local,
    );
    assert_eq!(code_again, 2, "second write after grant consumed must block");

    // 4) Hard block against tampering with grants.json itself.
    let tamper_payload = json!({
        "tool_name": "write_file",
        "tool_input": { "path": grants_file.to_string_lossy().replace('\\', "/"), "content": "[]" }
    })
    .to_string();
    let (code, stdout, _) = run_bin(
        &["--freebuff", "--root", &root_s, "--policy", &pol_s],
        &tamper_payload,
        &local,
    );
    assert_eq!(code, 2);
    assert!(stdout.contains("BLOCKED (hard)"));

    // 5) Secret redaction in hooks.log.
    let fake_tok = format!("{}-{}", "sk", "b".repeat(24));
    let sec_payload = json!({
        "tool_name": "Bash",
        "tool_input": { "command": format!("echo {fake_tok}") }
    })
    .to_string();
    let _ = run_bin(
        &["--freebuff", "--root", &root_s, "--policy", &pol_s],
        &sec_payload,
        &local,
    );
    let log_text = std::fs::read_to_string(local.join("operguard").join("hooks.log")).unwrap();
    assert!(!log_text.contains(&fake_tok), "secret leaked into hooks.log");
    assert!(log_text.contains("[REDACTED:openai]"));

    // 6) Trash hint appears on delete, omitted on force push.
    let del_payload = json!({
        "tool_name": "Bash",
        "tool_input": { "command": "rm -rf src" }
    })
    .to_string();
    let (code, stdout, _) = run_bin(
        &["--freebuff", "--root", &root_s, "--policy", &pol_s],
        &del_payload,
        &local,
    );
    assert_eq!(code, 2);
    assert!(stdout.contains("Recycle Bin"));
    assert!(stdout.contains("--shell bash"));

    let push_flag = format!("--{}", "force");
    let push_payload = json!({
        "tool_name": "Bash",
        "tool_input": { "command": format!("git push {push_flag} origin main") }
    })
    .to_string();
    let (code, stdout, _) = run_bin(
        &["--freebuff", "--root", &root_s, "--policy", &pol_s],
        &push_payload,
        &local,
    );
    assert_eq!(code, 2);
    assert!(!stdout.contains("Recycle Bin"));

    let _ = std::fs::remove_dir_all(&base);
}
