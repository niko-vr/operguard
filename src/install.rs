use anyhow::{Context, Result};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub fn default_install_path() -> PathBuf {
    if cfg!(windows) {
        if let Some(local) = env::var_os("LOCALAPPDATA") {
            return PathBuf::from(local)
                .join("Programs")
                .join("OperGuard")
                .join("operguard.exe");
        }
    }
    crate::policy::user_home()
        .join(".local")
        .join("bin")
        .join("operguard")
}

pub fn run_install(prefix: Option<&Path>, dry_run: bool) -> Result<()> {
    let src = env::current_exe().context("failed to resolve current executable")?;
    let bin_name = if cfg!(windows) {
        "operguard.exe"
    } else {
        "operguard"
    };
    let dest = prefix
        .map(|p| {
            let file_name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let names_binary = file_name.eq_ignore_ascii_case("operguard")
                || file_name.eq_ignore_ascii_case("operguard.exe");
            if names_binary && !p.is_dir() {
                p.to_path_buf()
            } else if p.is_dir() || p.extension().is_none() {
                p.join(bin_name)
            } else {
                p.to_path_buf()
            }
        })
        .unwrap_or_else(default_install_path);

    if dry_run {
        println!("[dry-run] would install {} -> {}", src.display(), dest.display());
        print_path_hint(&dest);
        return Ok(());
    }

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    fs::copy(&src, &dest).with_context(|| {
        format!(
            "failed to copy {} to {}",
            src.display(),
            dest.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&dest)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&dest, perms)?;
    }
    println!("installed {}", dest.display());
    print_path_hint(&dest);
    maybe_append_unix_path(&dest);
    Ok(())
}

fn print_path_hint(dest: &Path) {
    if let Some(dir) = dest.parent() {
        if cfg!(windows) {
            println!(
                "Add this folder to your user PATH if needed:\n  {}",
                dir.display()
            );
        } else {
            println!(
                "Ensure this folder is on PATH:\n  export PATH=\"{}:$PATH\"",
                dir.display()
            );
        }
    }
}

fn maybe_append_unix_path(dest: &Path) {
    if cfg!(windows) {
        return;
    }
    let Some(dir) = dest.parent() else {
        return;
    };
    let home = crate::policy::user_home();
    let marker = dir.to_string_lossy();
    for rc in [home.join(".bashrc"), home.join(".zshrc"), home.join(".profile")] {
        if !rc.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(&rc) else {
            continue;
        };
        if text.contains(marker.as_ref()) {
            return;
        }
    }
    let profile = home.join(".profile");
    let line = format!(
        "\n# Added by operguard install\nexport PATH=\"{}:$PATH\"\n",
        dir.display()
    );
    let _ = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&profile)
        .and_then(|mut f| {
            use std::io::Write;
            f.write_all(line.as_bytes())
        });
    println!("updated {}", profile.display());
}
