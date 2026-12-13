//! Check 5: Auto-Detected Unit Test Runner.
//!
//! Replaces `scripts/security/5-unit-tests-check.ps1`.
//! Auto-detects and executes unit tests for:
//!   - Node.js (`package.json` with a real `"test"` script) -> `npm test`
//!   - Gradle (`gradlew.bat` / `./gradlew` + `core/`) -> `:core:test --no-daemon`
//!     (on Windows, falls back to `C:\Program Files\Java\jdk-20` when `JAVA_HOME`
//!     is unset or points to Java 25)
//!   - Rust (`Cargo.toml`) -> `cargo test`
//!   - Python (`pytest.ini`, `tests/*.py`, or `pyproject.toml` `[tool.pytest`) -> `pytest`
//!   - SwiftPM (`Package.swift`) -> `swift test` on Unix, or macOS CI note on Windows.

use std::fs;
use std::path::Path;
use std::time::Instant;

use crate::models::{CheckReport, Finding};
use crate::process_util::{command_exists, run_command};

/// Runs Check 5 (auto-detected local unit tests).
pub fn run(repo_path: &Path) -> CheckReport {
    let start = Instant::now();
    let mut report = CheckReport::new(5, "Unit Tests Check");
    let mut ran_any_suite = false;

    // 1. Node.js (package.json with non-placeholder "test" script)
    let package_json = repo_path.join("package.json");
    if package_json.is_file() {
        if let Ok(content) = fs::read_to_string(&package_json) {
            if package_json_has_test_script(&content) {
                ran_any_suite = true;
                if !command_exists("npm") {
                    report.findings.push(Finding::error(
                        Some("package.json".to_string()),
                        None,
                        "Node-Tests",
                        "package.json defines a test script, but 'npm' is not on PATH",
                    ));
                } else {
                    report
                        .notes
                        .push("Node.js project detected; running 'npm test'.".to_string());
                    run_suite(&mut report, "Node-Tests", "npm", &["test"], repo_path, &[]);
                }
            }
        }
    }

    // 2. Gradle (:core:test when gradlew + core/ exist)
    let core_dir = repo_path.join("core");
    #[cfg(windows)]
    let gradlew = repo_path.join("gradlew.bat");
    #[cfg(not(windows))]
    let gradlew = repo_path.join("gradlew");

    if gradlew.is_file() && core_dir.is_dir() {
        ran_any_suite = true;
        let gradlew_str = gradlew.to_string_lossy().into_owned();
        let extra_env_owned = resolve_gradle_java_env();
        let extra_env_refs: Vec<(&str, &str)> = extra_env_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        if !extra_env_owned.is_empty() {
            report.notes.push(
                "Using C:\\Program Files\\Java\\jdk-20 for Gradle compatibility.".to_string(),
            );
        }
        report
            .notes
            .push("Gradle :core module detected; running ':core:test --no-daemon'.".to_string());

        run_suite(
            &mut report,
            "Gradle-Tests",
            &gradlew_str,
            &[":core:test", "--no-daemon"],
            repo_path,
            &extra_env_refs,
        );
    }

    // 3. Rust (Cargo.toml at repository root)
    if repo_path.join("Cargo.toml").is_file() {
        ran_any_suite = true;
        if !command_exists("cargo") {
            report.findings.push(Finding::error(
                Some("Cargo.toml".to_string()),
                None,
                "Rust-Tests",
                "Cargo.toml found, but 'cargo' is not on PATH",
            ));
        } else {
            report
                .notes
                .push("Rust project detected; running 'cargo test'.".to_string());
            run_suite(
                &mut report,
                "Rust-Tests",
                "cargo",
                &["test"],
                repo_path,
                &[],
            );
        }
    }

    // 4. Python (pytest.ini, tests/*.py, or pyproject.toml [tool.pytest)
    if has_python_tests(repo_path) {
        ran_any_suite = true;
        if command_exists("pytest") {
            report
                .notes
                .push("Python test suite detected; running 'pytest'.".to_string());
            run_suite(&mut report, "Python-Tests", "pytest", &[], repo_path, &[]);
        } else if command_exists("python") {
            report
                .notes
                .push("Python test suite detected; running 'python -m pytest'.".to_string());
            run_suite(
                &mut report,
                "Python-Tests",
                "python",
                &["-m", "pytest"],
                repo_path,
                &[],
            );
        } else if command_exists("python3") {
            report
                .notes
                .push("Python test suite detected; running 'python3 -m pytest'.".to_string());
            run_suite(
                &mut report,
                "Python-Tests",
                "python3",
                &["-m", "pytest"],
                repo_path,
                &[],
            );
        } else {
            report.findings.push(Finding::error(
                None,
                None,
                "Python-Tests",
                "Python test suite detected, but neither 'pytest' nor 'python' is on PATH",
            ));
        }
    }

    // 5. SwiftPM (Package.swift)
    if repo_path.join("Package.swift").is_file() {
        ran_any_suite = true;
        #[cfg(windows)]
        {
            report.findings.push(Finding::info(
                Some("Package.swift".to_string()),
                None,
                "Swift-Tests",
                "SwiftPM project detected; 'swift test' runs on macOS CI (skipping on Windows).",
            ));
        }
        #[cfg(not(windows))]
        {
            if command_exists("swift") {
                report
                    .notes
                    .push("SwiftPM project detected; running 'swift test'.".to_string());
                run_suite(&mut report, "Swift-Tests", "swift", &["test"], repo_path, &[]);
            } else {
                report.findings.push(Finding::info(
                    Some("Package.swift".to_string()),
                    None,
                    "Swift-Tests",
                    "SwiftPM project detected, but 'swift' is not installed locally; runs on macOS CI.",
                ));
            }
        }
    }

    if !ran_any_suite {
        report
            .notes
            .push("No supported local unit test suite detected in repository root.".to_string());
    }

    report.finalize(start.elapsed().as_millis(), false);
    report
}

fn run_suite(
    report: &mut CheckReport,
    rule: &str,
    program: &str,
    args: &[&str],
    cwd: &Path,
    extra_env: &[(&str, &str)],
) {
    match run_command(program, args, cwd, extra_env) {
        Ok(out) if out.exit_code != 0 => {
            let tail = tail_nonempty_line(&out.stderr)
                .or_else(|| tail_nonempty_line(&out.stdout))
                .unwrap_or_else(|| format!("exit code {}", out.exit_code));
            report.findings.push(Finding::error(
                None,
                None,
                rule,
                format!("Test command failed (exit {}): {}", out.exit_code, tail),
            ));
        }
        Ok(_) => {
            report.notes.push(format!("{} passed cleanly.", rule));
        }
        Err(err) => {
            report.findings.push(Finding::error(None, None, rule, err));
        }
    }
}

/// Pure-Rust check for a real `"scripts": { ..., "test": "..." }` entry in `package.json`.
pub fn package_json_has_test_script(content: &str) -> bool {
    let scripts_pos = match content.find("\"scripts\"") {
        Some(p) => p + "\"scripts\"".len(),
        None => return false,
    };
    let rest = &content[scripts_pos..];
    let open = match rest.find('{') {
        Some(p) => p,
        None => return false,
    };

    // Extract balanced `{ ... }` for `"scripts"`.
    let mut depth = 0usize;
    let mut end = None;
    for (idx, ch) in rest[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    end = Some(open + idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let body = match end {
        Some(e) => &rest[open + 1..e],
        None => return false,
    };

    let test_pos = match body.find("\"test\"") {
        Some(p) => p + "\"test\"".len(),
        None => return false,
    };
    let after_colon = match body[test_pos..].trim_start().strip_prefix(':') {
        Some(s) => s.trim_start(),
        None => return false,
    };
    let after_quote = match after_colon.strip_prefix('"') {
        Some(s) => s,
        None => return false,
    };
    // Scan until an unescaped closing quote (`"` not preceded by `\`).
    let mut escaped = false;
    let mut val_end = None;
    for (idx, ch) in after_quote.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            val_end = Some(idx);
            break;
        }
    }
    let val_end = match val_end {
        Some(e) => e,
        None => return false,
    };
    let script = after_quote[..val_end].trim();
    !script.is_empty() && !script.to_ascii_lowercase().contains("no test specified")
}

fn has_python_tests(repo_path: &Path) -> bool {
    if repo_path.join("pytest.ini").is_file() {
        return true;
    }
    let tests_dir = repo_path.join("tests");
    if tests_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(tests_dir) {
            for entry in entries.flatten() {
                if entry.path().extension().and_then(|e| e.to_str()) == Some("py") {
                    return true;
                }
            }
        }
    }
    let pyproject = repo_path.join("pyproject.toml");
    if pyproject.is_file() {
        if let Ok(text) = fs::read_to_string(pyproject) {
            if text.contains("[tool.pytest") {
                return true;
            }
        }
    }
    false
}

/// On Windows, selects `C:\Program Files\Java\jdk-20` when `JAVA_HOME` is unset or Java 25.
fn resolve_gradle_java_env() -> Vec<(String, String)> {
    #[cfg(windows)]
    {
        let jdk20 = Path::new(r"C:\Program Files\Java\jdk-20");
        if !jdk20.is_dir() {
            return Vec::new();
        }
        let java_home = std::env::var("JAVA_HOME").unwrap_or_default();
        let lower_home = java_home.to_ascii_lowercase();
        let needs_jdk20 = java_home.trim().is_empty()
            || lower_home.contains("jdk-25")
            || lower_home.contains("jdk25");

        if needs_jdk20 {
            let jdk20_str = jdk20.to_string_lossy().into_owned();
            let existing_path = std::env::var("PATH").unwrap_or_default();
            let new_path = format!(r"{}\bin;{}", jdk20_str, existing_path);
            return vec![
                ("JAVA_HOME".to_string(), jdk20_str),
                ("PATH".to_string(), new_path),
            ];
        }
    }
    Vec::new()
}

fn tail_nonempty_line(text: &str) -> Option<String> {
    text.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(120).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_real_vs_placeholder_npm_test_script() {
        let real = r#"{ "name": "app", "scripts": { "test": "vitest run" } }"#;
        let placeholder = r#"{ "name": "app", "scripts": { "test": "echo \"Error: no test specified\" && exit 1" } }"#;
        let none = r#"{ "name": "app", "scripts": { "build": "tsc" } }"#;

        assert!(package_json_has_test_script(real));
        assert!(!package_json_has_test_script(placeholder));
        assert!(!package_json_has_test_script(none));
    }
}
