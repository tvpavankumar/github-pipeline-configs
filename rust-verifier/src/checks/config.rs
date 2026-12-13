//! Check 4: Platform Manifest, CI Workflow, and Repository Configuration Audit.
//!
//! Replaces `scripts/security/4-platform-config-audit.ps1`.
//! Audits:
//!   - `AndroidManifest.xml` (`android:debuggable="true"`, `android:allowBackup="true"`)
//!   - iOS `Info.plist` (`NSAllowsArbitraryLoads` -> `<true/>`)
//!   - Web `public/index.html` / `index.html` (`Content-Security-Policy`)
//!   - `.gitignore` (`.env`, plus `*.jks` & `*.keystore` for Android repos)
//!   - `.github/workflows/*.yml` (top-level `contents: write` or `permissions: write-all`)
//!   - Android `app/build.gradle.kts` / `app/build.gradle` (release debug-signing fallback)

use std::fs;
use std::path::Path;
use std::time::Instant;

use crate::fs_walk::{collect_files, read_text_lossy, rel_posix};
use crate::models::{CheckReport, Finding};

/// Runs Check 4 (Platform & Repository Configuration Audit).
pub fn run(repo_path: &Path, fail_on_warn: bool) -> CheckReport {
    let start = Instant::now();
    let mut report = CheckReport::new(4, "Platform & Repo Config Audit");

    let all_files = collect_files(repo_path, true);

    // 1. AndroidManifest.xml hardening checks
    let mut is_android_repo = repo_path.join("app").join("build.gradle.kts").is_file()
        || repo_path.join("app").join("build.gradle").is_file();

    for file_path in &all_files {
        let name = file_path.file_name().and_then(|n| n.to_str());
        let rel = rel_posix(repo_path, file_path);

        if name == Some("AndroidManifest.xml") {
            is_android_repo = true;
            let lower_rel = rel.to_ascii_lowercase();
            if lower_rel.contains("/test/") || lower_rel.contains("/androidtest/") {
                continue;
            }
            if let Some(content) = read_text_lossy(file_path) {
                audit_android_manifest(&rel, &content, &mut report.findings);
            }
        } else if name == Some("Info.plist") {
            if let Some(content) = read_text_lossy(file_path) {
                audit_ios_info_plist(&rel, &content, &mut report.findings);
            }
        }
    }

    // 2. Web Content-Security-Policy check
    for rel in ["public/index.html", "index.html"] {
        let html_path = repo_path.join(rel);
        if html_path.is_file() {
            if let Some(content) = read_text_lossy(&html_path) {
                audit_web_csp(rel, &content, &mut report.findings);
            }
        }
    }

    // 3. .gitignore hygiene check
    let has_git_or_build = repo_path.join(".git").exists()
        || repo_path.join("package.json").is_file()
        || repo_path.join("build.gradle.kts").is_file()
        || repo_path.join("build.gradle").is_file()
        || repo_path.join("Package.swift").is_file()
        || repo_path.join("pyproject.toml").is_file()
        || repo_path.join("requirements.txt").is_file()
        || repo_path.join("Cargo.toml").is_file();

    if has_git_or_build {
        let gitignore_path = repo_path.join(".gitignore");
        if !gitignore_path.is_file() {
            report.findings.push(Finding::error(
                Some(".gitignore".to_string()),
                None,
                "Gitignore-Missing",
                "Repository is missing a .gitignore file",
            ));
        } else if let Ok(content) = fs::read_to_string(&gitignore_path) {
            audit_gitignore(&content, is_android_repo, &mut report.findings);
        }
    }

    // 4. GitHub Actions workflow top-level permissions check
    let workflow_dir = repo_path.join(".github").join("workflows");
    if workflow_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&workflow_dir) {
            let mut wf_paths: Vec<_> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && matches!(
                            p.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
                            Some("yml") | Some("yaml")
                        )
                })
                .collect();
            wf_paths.sort();

            for wf in wf_paths {
                if let Some(content) = read_text_lossy(&wf) {
                    let rel = rel_posix(repo_path, &wf);
                    audit_github_workflow(&rel, &content, &mut report.findings);
                }
            }
        }
    }

    // 5. Android release debug-signing fallback check
    for rel in ["app/build.gradle.kts", "app/build.gradle"] {
        let gradle_path = repo_path.join(rel);
        if gradle_path.is_file() {
            if let Some(content) = read_text_lossy(&gradle_path) {
                audit_android_release_signing(rel, &content, &mut report.findings);
            }
        }
    }

    report.notes.push(format!(
        "Audited platform manifests, .gitignore, workflows, and build configs (Android={}).",
        is_android_repo
    ));

    report.finalize(start.elapsed().as_millis(), fail_on_warn);
    report
}

pub fn audit_android_manifest(rel: &str, content: &str, findings: &mut Vec<Finding>) {
    if has_xml_attr_true(content, "android:debuggable") {
        findings.push(Finding::error(
            Some(rel.to_string()),
            None,
            "AndroidManifest-Debuggable",
            "AndroidManifest.xml sets android:debuggable=\"true\" (must never be hardcoded)",
        ));
    }
    if has_xml_attr_true(content, "android:allowBackup") {
        findings.push(Finding::error(
            Some(rel.to_string()),
            None,
            "AndroidManifest-AllowBackup",
            "AndroidManifest.xml sets android:allowBackup=\"true\" (set to \"false\" to prevent ADB data extraction)",
        ));
    }
}

fn has_xml_attr_true(content: &str, attr: &str) -> bool {
    let mut offset = 0;
    while let Some(pos) = content[offset..].find(attr) {
        let start = offset + pos + attr.len();
        offset = start;
        let rest = content[start..].trim_start();
        if let Some(after_eq) = rest.strip_prefix('=') {
            let val = after_eq.trim_start();
            if val.starts_with("\"true\"") || val.starts_with("'true'") {
                return true;
            }
        }
    }
    false
}

pub fn audit_ios_info_plist(rel: &str, content: &str, findings: &mut Vec<Finding>) {
    // Strip all whitespace to match `<key>NSAllowsArbitraryLoads</key><true/>` across lines.
    let compact: String = content.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("<key>NSAllowsArbitraryLoads</key><true/>") {
        findings.push(Finding::error(
            Some(rel.to_string()),
            None,
            "iOS-ATS-Bypass",
            "Info.plist enables NSAllowsArbitraryLoads=<true/> (disables App Transport Security)",
        ));
    }
}

pub fn audit_web_csp(rel: &str, content: &str, findings: &mut Vec<Finding>) {
    let lower = content.to_ascii_lowercase();
    if !lower.contains("content-security-policy") {
        findings.push(Finding::warn(
            Some(rel.to_string()),
            None,
            "Web-CSP-Missing",
            "Web entry HTML is missing a Content-Security-Policy <meta> tag",
        ));
    }
}

pub fn audit_gitignore(content: &str, is_android_repo: bool, findings: &mut Vec<Finding>) {
    let active_lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();

    let has_env = active_lines
        .iter()
        .any(|l| matches!(*l, ".env" | ".env*" | ".env.*"));
    if !has_env {
        findings.push(Finding::error(
            Some(".gitignore".to_string()),
            None,
            "Gitignore-Env",
            "Missing '.env' entry in .gitignore",
        ));
    }

    if is_android_repo {
        let has_jks = active_lines.contains(&"*.jks");
        let has_keystore = active_lines.contains(&"*.keystore");
        if !has_jks || !has_keystore {
            findings.push(Finding::error(
                Some(".gitignore".to_string()),
                None,
                "Gitignore-Android-Keystore",
                "Android repository .gitignore must ignore both '*.jks' and '*.keystore'",
            ));
        }
    }
}

pub fn audit_github_workflow(rel: &str, content: &str, findings: &mut Vec<Finding>) {
    let mut in_top_level_permissions = false;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Stop inspecting top-level settings once `jobs:` starts at column 0.
        if line.starts_with("jobs:") || line.starts_with("jobs :") {
            break;
        }

        let is_top_level = !line.starts_with(' ') && !line.starts_with('\t');
        if is_top_level {
            if let Some(after_perm) = line.strip_prefix("permissions") {
                let after_colon = after_perm.trim_start().strip_prefix(':');
                if let Some(val) = after_colon {
                    let v = val.trim();
                    if v == "write-all" {
                        findings.push(Finding::warn(
                            Some(rel.to_string()),
                            Some(idx + 1),
                            "GHA-Permissions",
                            "Workflow uses top-level 'permissions: write-all'; scope write permissions to a specific release job",
                        ));
                        in_top_level_permissions = false;
                    } else if v.is_empty() {
                        in_top_level_permissions = true;
                    } else {
                        in_top_level_permissions = false;
                    }
                    continue;
                }
            }
            in_top_level_permissions = false;
        } else if in_top_level_permissions {
            if let Some(after_contents) = trimmed.strip_prefix("contents") {
                if let Some(val) = after_contents.trim_start().strip_prefix(':') {
                    if val.trim().starts_with("write") {
                        findings.push(Finding::warn(
                            Some(rel.to_string()),
                            Some(idx + 1),
                            "GHA-TopLevel-Write",
                            "Workflow grants top-level 'contents: write'; use 'contents: read' at top level and scope write to a release job",
                        ));
                    }
                }
            }
        }
    }
}

/// Checks if a Gradle `release { ... }` block falls back to debug signing config.
pub fn audit_android_release_signing(rel: &str, content: &str, findings: &mut Vec<Finding>) {
    if let Some(body) = extract_gradle_release_block(content) {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        let uses_debug_signing = compact.contains("signingConfigs.getByName(\"debug\")")
            || compact.contains("signingConfigs.getByName('debug')")
            || compact.contains("signingConfigs.debug");
        if uses_debug_signing {
            findings.push(Finding::error(
                Some(rel.to_string()),
                None,
                "Android-Release-DebugSigning",
                "Android release buildType falls back to debug signing config (signingConfigs.getByName(\"debug\"))",
            ));
        }
    }
}

/// Pure-Rust brace-balanced extractor for Gradle's `release { ... }` buildType block.
fn extract_gradle_release_block(content: &str) -> Option<&str> {
    let patterns = [
        "getByName(\"release\")",
        "create(\"release\")",
        "getByName('release')",
        "create('release')",
    ];

    // Try explicit Kotlin DSL / Groovy named forms first, then bare `release {`.
    let mut brace_open_idx = None;
    for pat in patterns {
        if let Some(pos) = content.find(pat) {
            let after = &content[pos + pat.len()..];
            if let Some(rel_brace) = after.find('{') {
                if after[..rel_brace].trim().is_empty() {
                    brace_open_idx = Some(pos + pat.len() + rel_brace);
                    break;
                }
            }
        }
    }

    if brace_open_idx.is_none() {
        let bytes = content.as_bytes();
        let mut offset = 0;
        while let Some(pos) = content[offset..].find("release") {
            let start = offset + pos;
            let end = start + "release".len();
            offset = end;
            let left_ok = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            if !left_ok {
                continue;
            }
            let after = &content[end..];
            let trimmed = after.trim_start();
            if trimmed.starts_with('{') {
                let ws_len = after.len() - trimmed.len();
                brace_open_idx = Some(end + ws_len);
                break;
            }
        }
    }

    let open = brace_open_idx?;
    let mut depth = 0usize;
    for (rel_idx, ch) in content[open..].char_indices() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&content[open + 1..open + rel_idx]);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_manifest_plist_csp_gitignore_workflow_and_gradle() {
        let mut f = Vec::new();
        audit_android_manifest(
            "app/src/main/AndroidManifest.xml",
            r#"<application android:debuggable="true" android:allowBackup="true" />"#,
            &mut f,
        );
        assert_eq!(f.len(), 2);

        let mut f_plist = Vec::new();
        audit_ios_info_plist(
            "App/Info.plist",
            "<dict>\n  <key>NSAllowsArbitraryLoads</key>\n  <true />\n</dict>",
            &mut f_plist,
        );
        assert_eq!(f_plist.len(), 1);

        let mut f_csp = Vec::new();
        audit_web_csp("public/index.html", "<html><head></head></html>", &mut f_csp);
        assert_eq!(f_csp.len(), 1);
        audit_web_csp(
            "public/index.html",
            r#"<meta http-equiv="Content-Security-Policy" content="default-src 'self'">"#,
            &mut f_csp,
        );
        assert_eq!(f_csp.len(), 1);

        let mut f_gi = Vec::new();
        audit_gitignore("node_modules/\n", true, &mut f_gi);
        assert_eq!(f_gi.len(), 2);

        let mut f_wf = Vec::new();
        audit_github_workflow(
            ".github/workflows/ci.yml",
            "name: CI\npermissions:\n  contents: write\njobs:\n  build:\n    runs-on: ubuntu-latest\n",
            &mut f_wf,
        );
        assert_eq!(f_wf.len(), 1);

        let mut f_wf_ok = Vec::new();
        audit_github_workflow(
            ".github/workflows/release.yml",
            "name: Release\npermissions:\n  contents: read\njobs:\n  release:\n    permissions:\n      contents: write\n",
            &mut f_wf_ok,
        );
        assert!(f_wf_ok.is_empty());

        let mut f_gradle = Vec::new();
        audit_android_release_signing(
            "app/build.gradle.kts",
            r#"
android {
    buildTypes {
        getByName("release") {
            isMinifyEnabled = true
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}
"#,
            &mut f_gradle,
        );
        assert_eq!(f_gradle.len(), 1);
    }
}
