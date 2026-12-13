//! Safe cross-OS executable discovery and subprocess execution.
//!
//! Rust concept: `std::process::Command` always passes arguments as an explicit
//! OS argument array (`argv`), never through a shell (`sh -c` / `cmd /C`). This
//! eliminates command-injection vulnerabilities by construction.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Captured result of running an external tool.
#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Resolves an executable on `PATH` using pure Rust `std` (zero subprocess calls).
///
/// Handles Windows `PATHEXT` (`.exe`, `.cmd`, `.bat`, `.com`) as well as Unix
/// executable permission bits.
pub fn find_command(cmd: &str) -> Option<PathBuf> {
    if cmd.is_empty() {
        return None;
    }

    // If caller passed an explicit path (contains `/` or `\`), verify directly.
    let direct = Path::new(cmd);
    if cmd.contains('/') || cmd.contains('\\') {
        return if is_executable_file(direct) {
            Some(direct.to_path_buf())
        } else {
            None
        };
    }

    let path_var = env::var_os("PATH")?;

    #[cfg(windows)]
    let extensions = windows_pathext();

    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(cmd);

        #[cfg(windows)]
        {
            if candidate.extension().is_some() {
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            } else {
                // On Windows, prefer PATHEXT (.exe/.cmd/.bat) so extensionless
                // POSIX shims (like `C:\Program Files\nodejs\npm`) are skipped.
                for ext in &extensions {
                    let with_ext = dir.join(format!("{}{}", cmd, ext));
                    if is_executable_file(&with_ext) {
                        return Some(with_ext);
                    }
                }
            }
        }

        #[cfg(not(windows))]
        {
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    None
}

/// Returns `true` if `cmd` is available on the system `PATH`.
pub fn command_exists(cmd: &str) -> bool {
    find_command(cmd).is_some()
}

/// Executes `program` with explicit `args` in `cwd` and optional extra env vars.
// Rust concept: Returning `Result<T, E>` forces callers to explicitly handle
// spawn/IO failures rather than crashing with uncaught exceptions.
pub fn run_command(
    program: &str,
    args: &[&str],
    cwd: &Path,
    extra_env: &[(&str, &str)],
) -> Result<CmdOutput, String> {
    let executable = find_command(program).unwrap_or_else(|| PathBuf::from(program));

    let mut command = Command::new(&executable);
    command.args(args).current_dir(cwd);

    for (key, value) in extra_env {
        command.env(key, value);
    }

    let output = command.output().map_err(|err| {
        format!(
            "Failed to execute '{}' ({}): {}",
            program,
            executable.display(),
            err
        )
    })?;

    Ok(CmdOutput {
        exit_code: output.status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Checks whether `path` is a regular file (and executable on Unix).
fn is_executable_file(path: &Path) -> bool {
    let meta = match path.metadata() {
        Ok(m) if m.is_file() => m,
        _ => return false,
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }

    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

#[cfg(windows)]
fn windows_pathext() -> Vec<String> {
    let raw = env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    let mut exts: Vec<String> = raw
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    // Ensure standard executable extensions are always tried.
    for fallback in [".exe", ".cmd", ".bat"] {
        if !exts.iter().any(|e| e == fallback) {
            exts.push(fallback.to_string());
        }
    }
    exts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonexistent_command_returns_false() {
        assert!(!command_exists("definitely_not_a_real_binary_xyz_99999"));
    }

    #[test]
    fn run_command_reports_error_for_missing_binary() {
        let res = run_command(
            "definitely_not_a_real_binary_xyz_99999",
            &["--version"],
            &env::temp_dir(),
            &[],
        );
        assert!(res.is_err());
    }
}
