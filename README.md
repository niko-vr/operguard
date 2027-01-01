# OperGuard

A single-binary Rust `PreToolUse` safety gate with a native Windows confirmation dialog (**No / Explain / Allow once**) built for **Freebuff**, **OpenCode**, **Cursor**, and **Claude Code**.

Most agent hooks either block everything silently or nag you on every command. OperGuard uses a two-step flow:

1. Risky commands fail fast and quietly in the hook (`exit 2`).
2. When a command is genuinely needed, the agent calls `operguard request --reason "..." --command '<exact>'`, which pops up a dark matte native confirmation dialog.
3. The dialog has a **1-second click guard** on all three buttons, defaults focus to **No**, auto-denies after **60 s**, and includes an **Explain** button that asks the agent to explain what the command does before running it.
4. If approved, OperGuard executes **that exact command once in memory** — no approval tokens on disk, no shell chaining (`;`, `&&`, `|`, `$(...)`, `$env:`).

Hard blocks (reading `.env`, SSH private keys, cloud credentials, dumping environment secrets, disk wipes) **never** get an Allow button.

## What it catches

- **Hard block (no override):** disk wipers (`format`, `diskpart`, `mkfs`, `shred`, `cipher /w`, `dd of=/dev/`), system destructive commands (`rm -rf /`, `takeown /f`, `icacls /reset`), reading `.env` or SSH/cloud credentials (`id_rsa`, `id_ed25519`, `*.pem`/`*.ppk`, `.aws/credentials`, `.kube/config`, gcloud, Azure, Docker config, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `gh/hosts.yml`), environment dumps (`env`, `printenv`, `declare -x`, `Get-ChildItem Env:`, `$env:*KEY*`), and oversized commands (> 20,000 chars).
- **Confirmable (`operguard request`):**
  - recursive deletes outside disposable folders (`tmp`, `node_modules`, `dist`, `build`, `target`, `.venv`, etc.)
  - pipeline deletes (`Get-ChildItem | Remove-Item`), inline Python (`shutil.rmtree`, `os.remove`, `os.unlink`) and Node (`rmSync`, `unlinkSync`, `fs.rm`) deletes, `find -delete`, `xargs rm`, `rsync --delete`
  - nested shells (`bash -c`, `sh -c`, `pwsh -Command`, `cmd /c`) up to depth 3, and encoded PowerShell (`-enc` / `-EncodedCommand`)
  - `git` global flags normalized (`git -C <dir>`, `-c k=v`, `--git-dir=...`, `--work-tree=...`)
  - `git reset --hard`, `git checkout/restore .`, `git restore <file>` (allows `--staged`), `git branch -D`, `git clean -f`, force/delete/mirror/prune `git push`, `git stash drop/clear`, `git filter-branch`, `git reflog expire`, `git gc --prune=now`
  - `curl | bash`, `wget | sh`, `iwr | iex`, `irm | iex`
  - `gh repo delete`, `gh repo edit --visibility public`
  - moving/copying/archiving `.env` or SSH/cloud credentials, or writing secret-looking tokens outside declared sinks
  - file tools (`read`/`write`/`edit`/`patch`/`str_replace`/`apply_patch`), plus optional workspace write-boundary enforcement (enabled automatically in `--freebuff` mode)
- **Fail-closed:** policy read/parse errors or hook runner failures deny the action instead of silently allowing it.

## Freebuff native integration

Freebuff Desktop verifies hooks installed through its UI — **never hand-edit `~/.agents/hooks.json`**, because manual edits void approval.

Generate the manifest and exact `propose_hook` parameters:

```powershell
operguard init freebuff --root "C:\path\to\workspace"
```

Then propose the printed `PreToolUse` hook (`matcher: ".*"`, `timeout: 10`, `freebuffName: "operguard"`) through Freebuff Desktop and approve it once. File tools (`write_file`, `str_replace`, `apply_patch`, `read_file`) and shell tools (`run_terminal_command`, `terminal`, `process`) are all checked through `--freebuff`, which enforces workspace write boundaries automatically and emits Freebuff/Claude-compatible `PreToolUse` deny JSON plus stderr.

Use `--log-shape` during testing to record JSON key paths (never values) to `payload-shape.log`.

## Other agents

```powershell
# OpenCode V2 plugin (shell + file tools + PTY + risky MCP tools, fail-closed)
operguard init opencode --root "C:\path\to\workspace"

# Cursor (~/.cursor/hooks.json, backs up existing file to .bak)
operguard init cursor --root "C:\path\to\workspace"

# Claude Code (~/.claude/settings.json, backs up existing file to .bak)
operguard init claude --root "C:\path\to\workspace"

# Generate all configs at once
operguard init all --root "C:\path\to\workspace"
```

## CLI reference

```powershell
operguard --freebuff --root <dir>     # Freebuff PreToolUse hook
operguard --opencode --root <dir>     # OpenCode hook (--lite alias supported)
operguard --cursor   --root <dir>     # Cursor beforeShellExecution hook
operguard --claude   --root <dir>     # Claude Code PreToolUse hook
operguard request --reason "..." --command '<exact>' [--cwd <dir>] [--timeout-secs 60] [--tg-timeout-secs 300] [--shell auto|pwsh|cmd|bash]
operguard request --reason "..." --path "<file>" [--cwd <dir>] [--timeout-secs 60] [--tg-timeout-secs 300]
operguard init [freebuff|opencode|cursor|claude|all] [--dry-run]
operguard policy [--write] [--strict-boundary]
operguard doctor
```

- **Command approval:** runs that exact approved command once in-memory (no chaining). `--shell bash` on Windows prefers Git Bash over WSL `System32\bash.exe`.
- **Distinct exit codes on `request`:** `0` / command exit code when approved, `2` when explicitly rejected (`No`, `Esc`, closed dialog) or `Explain`, and **`124`** on timeout (owner did not respond — not treated as a rejection).
- **Optional Telegram fallback (only on local timeout):** when configured via `policy.json` (`"telegram"`) or `OPERGUARD_TELEGRAM_BOT_TOKEN` + `OPERGUARD_TELEGRAM_CHAT_ID`, a local dialog timeout sends a redacted card with **No / Explain / Allow once** inline buttons and waits 5 minutes (`300 s`, configurable via `telegram.timeout_secs` or `--tg-timeout-secs`). If answered on the laptop, Telegram is never called.
- **File approval (`--path`):** writes a single-use, 120-second grant to `%LOCALAPPDATA%\operguard\grants.json` (hard-blocked from agent edits) so the next `write_file`/`edit` to that exact canonical file passes once.
- **Hard blocks** (`.env` / `keys.env` / `.dev.vars` reads, SSH/cloud creds, env dumps, disk wipes, and edits to `operguard/grants.json`) can never be overridden. Edits to `operguard/policy.json` and oversized commands ask via `operguard request`.
- **Write boundary:** `--freebuff` respects `enforce_write_boundary` in `policy.json` (`false` by default) instead of forcing workspace-only writes.
- **Fail-closed:** malformed stdin JSON and invalid regexes return `exit 2`.
- **Logs:** secrets and `.env` values are redacted, targets clipped to 260 chars, rotated at 2 MB (`hooks.log` → `hooks.log.1`) in `%LOCALAPPDATA%\operguard\hooks.log` on Windows or `~/.local/share/operguard/hooks.log` elsewhere.
- **Delete hints:** `trash_hint` is shown only on delete blocks, never on force-push, secret, or outside-workspace blocks.

## External `policy.json` (not bundled in the repo)

OperGuard works zero-config with built-in defaults. To add your own rules, protected paths, secret sinks, credential paths, or allowlist overrides without modifying the source code, create `%APPDATA%\operguard\policy.json` (Windows), `~/.config/operguard/policy.json` (macOS/Linux), or pass `--policy <file>`.

Every field is optional — omitted fields inherit the built-in defaults, and all regexes are compiled once at load time (invalid regexes fail closed with `exit 2`).

| Field | Purpose |
|---|---|
| `trash_hint` | Suggested Recycle Bin command shown on delete blocks only |
| `dialog_timeout_secs` | Default `request` timeout in seconds (`10..=600`, exits `124` on timeout) |
| `telegram` | Optional `{ "enabled": true, "token_env": "...", "chat_id_env": "...", "env_file": "~/.secrets/.env", "timeout_secs": 300 }` fallback after local timeout |
| `extra_protected_prefixes` | Relative paths/prefixes (or `*.db`) requiring confirmation on write |
| `extra_secret_sinks` | Glob patterns allowed to hold secret-looking content |
| `extra_cred_paths` | Regexes for credential files hard-blocked on read / confirmable on copy |
| `extra_secret_patterns` | `{ "pattern": "...", "reason": "..." }` for secret detection and log redaction |
| `extra_hard_blocks` | `{ "pattern": "...", "reason": "..." }` — never overridable |
| `extra_requestables` | `{ "pattern": "...", "reason": "..." }` — confirmable via `request` |
| `extra_disposable_dirs` | Extra directory names allowed for recursive cleanup |
| `extra_read_tools` / `extra_write_tools` / `extra_shell_tools` | Extra harness tool names |
| `allow_command_patterns` | Regex allowlist for requestable false positives (never overrides hard blocks) |

## Build

```powershell
cargo test
cargo build --release
```

## Current limits

- Native confirmation dialog is **Windows 11 only**; on macOS/Linux `operguard request` denies cleanly (hook checking works cross-platform).
- Windows release binary is unsigned, so SmartScreen may warn on first run.
- Regex-based shell inspection is much harder to bypass with `git -C`, nested shells, pipelines, and inline Python/Node deletes, but it is still not a full shell AST or OS sandbox.

## License

MIT
