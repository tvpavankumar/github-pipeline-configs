//! Check 2: Dependency Vulnerability (CVE) & Supply-Chain Scanner.
//!
//! Replaces `scripts/security/2-dependency-cve-scan.ps1`.
//! Priority:
//!   1. `trivy fs --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --exit-code 1`
//!   2. `osv-scanner --recursive`
//!   3. Fallback (with Warn install hint): `npm audit --omit=dev --audit-level=high`
//!      and `pip-audit` when lockfiles/requirements exist.
//! Always checks `*.gradle`, `*.gradle.kts`, and `libs.versions.toml` for unpinned
//! dynamic `+` dependency versions (e.g. `:1.+` or `:+`).

use std::path::Path;
use std::time::Instant;

use crate::fs_walk::{collect_files, read_text_lossy, rel_posix};
use crate::models::{CheckReport, Finding};
use crate::process_util::{command_exists, run_command};

/// Runs Check 2 (Gradle dynamic version audit + Trivy / OSV-Scanner / native audits).
pub fn run(repo_path: &Path, fail_on_warn: bool) -> CheckReport {
    let start = Instant::now();
    let mut report = CheckReport::new(2, "Dependency CVE & Supply-Chain");

    let all_files = collect_files(repo_path, true);

    // 1. Always audit Gradle & version catalog files for dynamic '+' versions.
    for file_path in &all_files {
        let file_name = match file_path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n,
            None => continue,
        };
        let is_gradle = file_name.ends_with(".gradle")
            || file_name.ends_with(".gradle.kts")
            || file_name == "libs.versions.toml";
        if !is_gradle {
            continue;
        }
        if let Some(content) = read_text_lossy(file_path) {
            let rel = rel_posix(repo_path, file_path);
            let is_toml = file_name == "libs.versions.toml";
            scan_gradle_dynamic_versions(&rel, &content, is_toml, &mut report.findings);
        }
    }

    // 2. Run preferred CVE scanner: Trivy -> OSV-Scanner -> Native fallback.
    if command_exists("trivy") {
        let repo_str = repo_path.to_string_lossy().into_owned();
        let args = [
            "fs",
            "--scanners",
            "vuln,secret,misconfig",
            "--severity",
            "HIGH,CRITICAL",
            "--exit-code",
            "1",
            repo_str.as_str(),
        ];
        report
            .notes
            .push("Trivy detected; ran filesystem vuln/secret/misconfig scan.".to_string());

        match run_command("trivy", &args, repo_path, &[]) {
            Ok(out) if out.exit_code != 0 => {
                report.findings.push(Finding::error(
                    None,
                    None,
                    "Trivy-CVE",
                    format!(
                        "Trivy reported HIGH/CRITICAL issues (exit code {})",
                        out.exit_code
                    ),
                ));
            }
            Ok(_) => {}
            Err(err) => report.findings.push(Finding::warn(None, None, "Trivy", err)),
        }
    } else if command_exists("osv-scanner") {
        let repo_str = repo_path.to_string_lossy().into_owned();
        report
            .notes
            .push("OSV-Scanner detected; ran recursive dependency scan.".to_string());

        match run_command("osv-scanner", &["--recursive", repo_str.as_str()], repo_path, &[]) {
            Ok(out) if out.exit_code != 0 => {
                report.findings.push(Finding::error(
                    None,
                    None,
                    "OSV-Scanner",
                    format!(
                        "OSV-Scanner reported dependency vulnerabilities (exit code {})",
                        out.exit_code
                    ),
                ));
            }
            Ok(_) => {}
            Err(err) => report
                .findings
                .push(Finding::warn(None, None, "OSV-Scanner", err)),
        }
    } else {
        report.findings.push(Finding::warn(
            None,
            None,
            "Dependency-Scanner",
            "Neither 'trivy' nor 'osv-scanner' found on PATH (install: winget install AquaSecurity.Trivy / brew install trivy); ran native fallbacks.",
        ));

        run_native_fallbacks(repo_path, &all_files, &mut report);
    }

    report.finalize(start.elapsed().as_millis(), fail_on_warn);
    report
}

fn run_native_fallbacks(
    repo_path: &Path,
    all_files: &[std::path::PathBuf],
    report: &mut CheckReport,
) {
    // Node.js: npm audit whenever package-lock.json is present
    for file_path in all_files {
        let name = file_path.file_name().and_then(|n| n.to_str());
        if name == Some("package-lock.json") {
            let pkg_dir = file_path.parent().unwrap_or(repo_path);
            let rel_dir = rel_posix(repo_path, pkg_dir);
            let display_dir = if rel_dir.is_empty() {
                ".".to_string()
            } else {
                rel_dir
            };

            if !command_exists("npm") {
                report.findings.push(Finding::warn(
                    Some(display_dir),
                    None,
                    "npm-audit",
                    "Found package-lock.json but 'npm' is not available on PATH.",
                ));
                continue;
            }

            report.notes.push(format!(
                "Ran 'npm audit --omit=dev --audit-level=high' in {}",
                display_dir
            ));
            match run_command(
                "npm",
                &["audit", "--omit=dev", "--audit-level=high"],
                pkg_dir,
                &[],
            ) {
                Ok(out) if out.exit_code != 0 => {
                    report.findings.push(Finding::error(
                        Some(display_dir),
                        None,
                        "npm-audit",
                        format!(
                            "npm audit found HIGH/CRITICAL vulnerabilities (exit code {})",
                            out.exit_code
                        ),
                    ));
                }
                Ok(_) => {}
                Err(err) => {
                    report
                        .findings
                        .push(Finding::warn(Some(display_dir), None, "npm-audit", err));
                }
            }
        } else if name == Some("requirements.txt") {
            let rel = rel_posix(repo_path, file_path);
            if !command_exists("pip-audit") {
                report.findings.push(Finding::warn(
                    Some(rel),
                    None,
                    "pip-audit",
                    "Found requirements.txt but 'pip-audit' is not installed (pip install pip-audit).",
                ));
                continue;
            }

            let req_str = file_path.to_string_lossy().into_owned();
            report.notes.push(format!("Ran 'pip-audit -r {}'", rel));
            match run_command("pip-audit", &["-r", req_str.as_str()], repo_path, &[]) {
                Ok(out) if out.exit_code != 0 => {
                    report.findings.push(Finding::error(
                        Some(rel),
                        None,
                        "pip-audit",
                        format!("pip-audit detected vulnerabilities (exit code {})", out.exit_code),
                    ));
                }
                Ok(_) => {}
                Err(err) => {
                    report
                        .findings
                        .push(Finding::warn(Some(rel), None, "pip-audit", err));
                }
            }
        }
    }
}

/// Scans Gradle scripts and `libs.versions.toml` for unpinned dynamic `+` versions.
pub fn scan_gradle_dynamic_versions(
    rel_path: &str,
    content: &str,
    is_versions_toml: bool,
    findings: &mut Vec<Finding>,
) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
        {
            continue;
        }

        let has_dynamic_coord = extract_quoted_strings(line)
            .into_iter()
            .any(is_dynamic_maven_coordinate);

        let has_dynamic_toml = is_versions_toml && is_dynamic_toml_version_line(trimmed);

        if has_dynamic_coord || has_dynamic_toml {
            findings.push(Finding::error(
                Some(rel_path.to_string()),
                Some(idx + 1),
                "Gradle-Dynamic-Version",
                format!("Unpinned dynamic '+' dependency version: {}", trimmed),
            ));
        }
    }
}

/// Extracts single- or double-quoted string slices from a single source line.
fn extract_quoted_strings(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != quote {
                end += 1;
            }
            if end < bytes.len() && line.is_char_boundary(start) && line.is_char_boundary(end) {
                out.push(&line[start..end]);
            }
            i = end + 1;
        } else {
            i += 1;
        }
    }
    out
}

/// Checks if a quoted string matches `group:artifact:version+` (e.g. `com.foo:bar:1.+`).
fn is_dynamic_maven_coordinate(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 3 {
        return false;
    }
    let (group, artifact, version) = (parts[0], parts[1], parts[2]);
    let valid_coord_part = |p: &str| {
        !p.is_empty()
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    };
    valid_coord_part(group) && valid_coord_part(artifact) && is_dynamic_version_spec(version)
}

/// Checks if a `libs.versions.toml` line assigns a dynamic `+` version (e.g. `okhttp = "4.+"`).
fn is_dynamic_toml_version_line(trimmed: &str) -> bool {
    let (lhs, rhs) = match trimmed.split_once('=') {
        Some(pair) => (pair.0.trim(), pair.1.trim()),
        None => return false,
    };
    let valid_key = !lhs.is_empty()
        && lhs
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if !valid_key {
        return false;
    }
    let unquoted = rhs
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| rhs.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')));
    match unquoted {
        Some(v) => is_dynamic_version_spec(v),
        None => false,
    }
}

fn is_dynamic_version_spec(version: &str) -> bool {
    version.ends_with('+')
        && !version.is_empty()
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b'+')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unpinned_gradle_and_toml_versions() {
        let gradle = r#"
dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("com.squareup.okhttp3:okhttp:4.+")
    implementation('org.jetbrains.kotlinx:kotlinx-coroutines-core:+')
    // implementation("com.ignored:comment:1.+")
}
"#;
        let mut findings = Vec::new();
        scan_gradle_dynamic_versions("app/build.gradle.kts", gradle, false, &mut findings);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].line, Some(4));
        assert_eq!(findings[1].line, Some(5));

        let toml = "[versions]\nkotlin = \"2.0.20\"\ncompose = \"1.7.+\"\n";
        let mut toml_findings = Vec::new();
        scan_gradle_dynamic_versions("gradle/libs.versions.toml", toml, true, &mut toml_findings);
        assert_eq!(toml_findings.len(), 1);
        assert_eq!(toml_findings[0].line, Some(3));
    }
}
