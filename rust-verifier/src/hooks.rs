//! Cross-OS Git `pre-push` hook installer.
//!
//! Replaces `scripts/install-git-hooks.ps1`. Supports:
//!   - `--repo <path>`        : Install into one repository's `.git/hooks/pre-push`
//!   - `--all-sibling-repos`  : Install into every sibling Git repo next to `github-pipeline-configs`
//!   - `--global`             : Configure `git config --global core.hooksPath`
//!
//! Always writes LF-only UTF-8 bytes so Git Bash / POSIX `/usr/bin/env sh` runs
//! reliably across Windows, macOS, and Linux, and backs up unmanaged existing hooks.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::process_util::{command_exists, run_command};

const MANAGED_MARKER: &str = "Managed by: tvpavankumar/github-pipeline-configs";

/// Options parsed for `sec-verify install-hooks`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookInstallOptions {
    pub repo: Option<PathBuf>,
    pub all_sibling_repos: bool,
    pub global: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InstallOutcome {
    Installed,
    UpToDate,
    Skipped,
}

/// Entry point for `sec-verify install-hooks`. Returns exit code (`0` or `1`).
pub fn run(opts: &HookInstallOptions) -> i32 {
    if !opts.global && !opts.all_sibling_repos && opts.repo.is_none() {
        println!("Usage:");
        println!("  sec-verify install-hooks --repo <path-to-repo>");
        println!("  sec-verify install-hooks --all-sibling-repos");
        println!("  sec-verify install-hooks --global");
        return 0;
    }

    let (pipeline_root, source_hook) = match locate_source_hook() {
        Ok(pair) => pair,
        Err(msg) => {
            eprintln!("[FAIL] {}", msg);
            return 1;
        }
    };

    let raw_source = match fs::read_to_string(&source_hook) {
        Ok(text) => text,
        Err(err) => {
            eprintln!(
                "[FAIL] Unable to read source hook {}: {}",
                source_hook.display(),
                err
            );
            return 1;
        }
    };

    // Normalize line endings to LF (`\n`) so POSIX `sh` never chokes on CRLF.
    let lf_bytes = normalize_to_lf(&raw_source);
    if let Err(err) = fs::write(&source_hook, &lf_bytes) {
        eprintln!(
            "[WARN] Could not normalize source hook {}: {}",
            source_hook.display(),
            err
        );
    }
    set_executable_if_unix(&source_hook);

    let mut had_error = false;

    if opts.global {
        if !command_exists("git") {
            eprintln!("[FAIL] 'git' is not installed or not on PATH.");
            return 1;
        }
        let hooks_dir = pipeline_root.join("hooks");
        let hooks_posix = hooks_dir.to_string_lossy().replace('\\', "/");
        match run_command(
            "git",
            &["config", "--global", "core.hooksPath", hooks_posix.as_str()],
            &pipeline_root,
            &[],
        ) {
            Ok(out) if out.exit_code == 0 => {
                println!("[PASS] Configured global Git hooksPath: {}", hooks_posix);
                println!(
                    "[INFO] All Git repos will run '{}/pre-push'. Unset with: git config --global --unset core.hooksPath",
                    hooks_posix
                );
            }
            Ok(out) => {
                eprintln!(
                    "[FAIL] git config --global core.hooksPath failed (exit {}): {}",
                    out.exit_code,
                    out.stderr.trim()
                );
                had_error = true;
            }
            Err(err) => {
                eprintln!("[FAIL] {}", err);
                had_error = true;
            }
        }
    }

    if let Some(target_repo) = &opts.repo {
        if !target_repo.exists() {
            eprintln!(
                "[FAIL] Target repository does not exist: {}",
                target_repo.display()
            );
            return 1;
        }
        match install_into_repo(target_repo, &lf_bytes) {
            Ok(InstallOutcome::Installed) => {
                println!("[PASS] Installed pre-push hook: {}", target_repo.display());
            }
            Ok(InstallOutcome::UpToDate) => {
                println!("[OK]   Already up-to-date: {}", target_repo.display());
            }
            Ok(InstallOutcome::Skipped) => {
                println!(
                    "[SKIP] Not a Git repository (no .git): {}",
                    target_repo.display()
                );
            }
            Err(err) => {
                eprintln!("[FAIL] {}", err);
                had_error = true;
            }
        }
    }

    if opts.all_sibling_repos {
        let sibling_root = pipeline_root
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| pipeline_root.clone());

        println!(
            "=== Installing pre-push hook across repositories under: {} ===",
            sibling_root.display()
        );

        let mut installed = 0usize;
        let mut up_to_date = 0usize;
        let mut skipped = 0usize;

        match fs::read_dir(&sibling_root) {
            Ok(entries) => {
                let mut child_dirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                child_dirs.sort();

                for dir in child_dirs {
                    if !dir.join(".git").exists() {
                        skipped += 1;
                        continue;
                    }
                    match install_into_repo(&dir, &lf_bytes) {
                        Ok(InstallOutcome::Installed) => {
                            println!("[PASS] Installed pre-push hook: {}", dir.display());
                            installed += 1;
                        }
                        Ok(InstallOutcome::UpToDate) => {
                            println!("[OK]   Already up-to-date: {}", dir.display());
                            up_to_date += 1;
                        }
                        Ok(InstallOutcome::Skipped) => skipped += 1,
                        Err(err) => {
                            eprintln!("[FAIL] {}: {}", dir.display(), err);
                            had_error = true;
                        }
                    }
                }
            }
            Err(err) => {
                eprintln!(
                    "[FAIL] Could not list sibling directory {}: {}",
                    sibling_root.display(),
                    err
                );
                had_error = true;
            }
        }

        println!(
            "\nSummary: Installed={}, Up-to-date={}, Skipped={}",
            installed, up_to_date, skipped
        );
    }

    if had_error { 1 } else { 0 }
}

/// Converts CRLF (`\r\n`) to LF (`\n`) and returns UTF-8 bytes without BOM.
pub fn normalize_to_lf(text: &str) -> Vec<u8> {
    let stripped = text.strip_prefix('\u{feff}').unwrap_or(text);
    stripped.replace("\r\n", "\n").into_bytes()
}

/// Installs `hook_bytes` into `<repo>/.git/hooks/pre-push` (handling worktrees & backups).
fn install_into_repo(target_repo: &Path, hook_bytes: &[u8]) -> Result<InstallOutcome, String> {
    let git_path = target_repo.join(".git");
    if !git_path.exists() {
        return Ok(InstallOutcome::Skipped);
    }

    let git_dir = resolve_git_dir(target_repo, &git_path)?;
    let hooks_dir = git_dir.join("hooks");
    fs::create_dir_all(&hooks_dir)
        .map_err(|e| format!("Failed to create {}: {}", hooks_dir.display(), e))?;

    let dest = hooks_dir.join("pre-push");
    if dest.is_file() {
        if let Ok(existing) = fs::read(&dest) {
            if existing == hook_bytes {
                return Ok(InstallOutcome::UpToDate);
            }
            let existing_text = String::from_utf8_lossy(&existing);
            if !existing_text.contains(MANAGED_MARKER) {
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let backup = hooks_dir.join(format!("pre-push.bak.{}", ts));
                fs::copy(&dest, &backup).map_err(|e| {
                    format!("Failed to back up existing hook to {}: {}", backup.display(), e)
                })?;
                println!("[INFO] Backed up existing custom hook to: {}", backup.display());
            }
        }
    }

    fs::write(&dest, hook_bytes)
        .map_err(|e| format!("Failed to write {}: {}", dest.display(), e))?;
    set_executable_if_unix(&dest);

    Ok(InstallOutcome::Installed)
}

/// Resolves `.git` directory, including `.git` pointer files used by Git worktrees/submodules.
fn resolve_git_dir(repo_root: &Path, git_path: &Path) -> Result<PathBuf, String> {
    if git_path.is_dir() {
        return Ok(git_path.to_path_buf());
    }
    let content = fs::read_to_string(git_path)
        .map_err(|e| format!("Failed to read {}: {}", git_path.display(), e))?;
    let first_line = content.lines().next().unwrap_or("").trim();
    if let Some(raw) = first_line.strip_prefix("gitdir:") {
        let raw_path = PathBuf::from(raw.trim());
        if raw_path.is_absolute() {
            return Ok(raw_path);
        }
        return Ok(repo_root.join(raw_path));
    }
    Ok(git_path.to_path_buf())
}

/// Locates `hooks/pre-push` via env var, executable ancestors, CWD, or default path.
fn locate_source_hook() -> Result<(PathBuf, PathBuf), String> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(env_dir) = env::var("GITHUB_PIPELINE_CONFIGS_DIR") {
        if !env_dir.trim().is_empty() {
            candidates.push(PathBuf::from(env_dir));
        }
    }

    if let Ok(exe) = env::current_exe() {
        // When built at `<repo>/rust-verifier/target/release/sec-verify`, walk ancestors.
        for anc in exe.ancestors() {
            candidates.push(anc.to_path_buf());
        }
    }

    if let Ok(cwd) = env::current_dir() {
        for anc in cwd.ancestors() {
            candidates.push(anc.to_path_buf());
        }
    }

    candidates.push(PathBuf::from(
        r"C:\Projects\github\tvpavankumar\github-pipeline-configs",
    ));

    for root in candidates {
        let hook = root.join("hooks").join("pre-push");
        if hook.is_file() {
            return Ok((root, hook));
        }
    }

    Err("Could not locate 'hooks/pre-push'. Set GITHUB_PIPELINE_CONFIGS_DIR to your github-pipeline-configs directory.".to_string())
}

fn set_executable_if_unix(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_crlf_and_backs_up_unmanaged_hook() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let repo = env::temp_dir().join(format!("sec_verify_hooks_{}", nanos));
        let hooks_dir = repo.join(".git").join("hooks");
        fs::create_dir_all(&hooks_dir).unwrap();

        let existing = hooks_dir.join("pre-push");
        fs::write(&existing, "#!/bin/sh\necho custom hook\n").unwrap();

        let hook_bytes = normalize_to_lf("#!/usr/bin/env sh\r\n# Managed by: tvpavankumar/github-pipeline-configs\r\nexit 0\r\n");
        assert!(!hook_bytes.contains(&b'\r'));

        let outcome1 = install_into_repo(&repo, &hook_bytes).unwrap();
        assert_eq!(outcome1, InstallOutcome::Installed);

        // Second install must be idempotent (UpToDate)
        let outcome2 = install_into_repo(&repo, &hook_bytes).unwrap();
        assert_eq!(outcome2, InstallOutcome::UpToDate);

        // Verify a backup file was created for the previous unmanaged hook
        let has_backup = fs::read_dir(&hooks_dir)
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("pre-push.bak."));
        assert!(has_backup);

        let _ = fs::remove_dir_all(&repo);
    }
}
