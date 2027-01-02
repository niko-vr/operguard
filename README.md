# OperGuard

A single-binary Rust `PreToolUse` safety gate with a native confirmation dialog (**No / Explain / Allow once**) built for **Freebuff**, **OpenCode**, **Cursor**, and **Claude Code**. Ready-made packages are published for Windows, Linux, and macOS — download a build instead of compiling from source.

Most agent hooks either block everything silently or nag you on every command. OperGuard uses a two-step flow:

1. Risky commands fail fast and quietly in the hook (`exit 2`).
2. When a command is genuinely needed, the agent calls `operguard request --reason "..." --command '<exact>'`, which pops up a native confirmation dialog on Windows, Linux, and macOS.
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

## Install a ready-made build

Download the package for your OS from [GitHub Releases](https://github.com/niko-vr/operguard/releases). Do not build from source unless you are developing OperGuard.

| OS | Package | Install |
|---|---|---|
| Windows | `operguard-v*-windows-x64.zip` | Unzip, then run `install.ps1` (copies `operguard.exe` to `%LOCALAPPDATA%\Programs\OperGuard` and adds it to your user PATH) |
| Linux | `operguard_*_amd64.deb` or `operguard-v*-linux-x86_64.tar.gz` | `sudo apt install ./operguard_*_amd64.deb`, or unpack the tarball and run `./install.sh` (installs to `~/.local/bin`) |
| macOS | `operguard-v*-macos-*.tar.gz` | Unpack and run `./install.sh` (installs `OperGuard.app` to `~/Applications` and the CLI to `~/.local/bin`) |

Then open a new terminal and run `operguard doctor`. Linux needs a graphical session (`DISPLAY` or Wayland) for the confirmation window; the `.deb` recommends `zenity` or `kdialog` as a fallback. macOS uses the built-in GUI, with `osascript` as a fallback. If a session cannot show a dialog, `operguard request` denies the action.

## Freebuff native integration

Freebuff Desktop verifies hooks installed through its UI — **never hand-edit `~/.agents/hooks.json`**, because manual edits void approval.

Generate the manifest and exact `propose_hook` parameters:

```bash
operguard init freebuff --root "/path/to/workspace"
```

Then propose the printed `PreToolUse` hook (`matcher: ".*"`, `timeout: 10`, `freebuffName: "operguard"`) through Freebuff Desktop and approve it once. File tools (`write_file`, `str_replace`, `apply_patch`, `read_file`) and shell tools (`run_terminal_command`, `terminal`, `process`) are all checked through `--freebuff`, which enforces workspace write boundaries automatically and emits Freebuff/Claude-compatible `PreToolUse` deny JSON plus stderr.

Use `--log-shape` during testing to record JSON key paths (never values) to `payload-shape.log`.

## Other agents

```bash
# OpenCode V2 plugin (shell + file tools + PTY + risky MCP tools, fail-closed)
operguard init opencode --root "/path/to/workspace"

# Cursor (~/.cursor/hooks.json, backs up existing file to .bak)
operguard init cursor --root "/path/to/workspace"

# Claude Code (~/.claude/settings.json, backs up existing file to .bak)
operguard init claude --root "/path/to/workspace"

# Generate all configs at once
operguard init all --root "/path/to/workspace"
```

## CLI reference

```bash
operguard --freebuff --root <dir>     # Freebuff PreToolUse hook
operguard --opencode --root <dir>     # OpenCode hook (--lite alias supported)
operguard --cursor   --root <dir>     # Cursor beforeShellExecution hook
operguard --claude   --root <dir>     # Claude Code PreToolUse hook
operguard request --reason "..." --command '<exact>' [--cwd <dir>] [--timeout-secs 60] [--tg-timeout-secs 300] [--shell auto|pwsh|cmd|bash]
operguard request --reason "..." --path "<file>" [--cwd <dir>] [--timeout-secs 60] [--tg-timeout-secs 300]
operguard init [freebuff|opencode|cursor|claude|all] [--dry-run]
operguard install [--prefix <dir>]    # copy this binary into the per-user install path
operguard policy [--write] [--strict-boundary]
operguard doctor
```

- **Command approval:** runs that exact approved command once in-memory (no chaining). `--shell bash` on Windows prefers Git Bash over WSL `System32\bash.exe`.
- **Distinct exit codes on `request`:** `0` / command exit code when approved, `2` when explicitly rejected (`No`, `Esc`, closed dialog) or `Explain`, and **`124`** on timeout (owner did not respond — not treated as a rejection).
- **Optional Telegram fallback (only on local timeout):** when configured via `policy.json` (`"telegram"`) or `OPERGUARD_TELEGRAM_BOT_TOKEN` + `OPERGUARD_TELEGRAM_CHAT_ID`, a local dialog timeout sends a redacted card with **No / Explain / Allow once** inline buttons and waits 5 minutes (`300 s`, configurable via `telegram.timeout_secs` or `--tg-timeout-secs`). If answered on the laptop, Telegram is never called.
- **File approval (`--path`):** writes a single-use, 120-second grant to `%LOCALAPPDATA%\operguard\grants.json` on Windows or `~/.local/share/operguard/grants.json` elsewhere (hard-blocked from agent edits) so the next `write_file`/`edit` to that exact canonical file passes once.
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

## Build from source (developers)

```bash
cargo test
cargo build --release
bash scripts/package.sh
```

## Current limits

- Confirmation dialog needs a desktop session. Headless Linux without `DISPLAY`/`WAYLAND_DISPLAY` denies `operguard request`.
- Release binaries are unsigned: Windows SmartScreen and macOS Gatekeeper may warn on first run.
- Regex-based shell inspection is much harder to bypass with `git -C`, nested shells, pipelines, and inline Python/Node deletes, but it is still not a full shell AST or OS sandbox.

## License

MIT
