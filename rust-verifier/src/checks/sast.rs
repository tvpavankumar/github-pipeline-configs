//! Check 3: Static Application Security Testing (SAST) & TwinCast Compliance Gate.
//!
//! Replaces `scripts/security/3-sast-code-scan.ps1`.
//! Runs `semgrep scan --config auto --error` when installed, and ALWAYS executes a
//! fast built-in pure-Rust pattern scanner across Kotlin, Java, Swift, JS/TS, and Python.

use std::path::Path;
use std::time::Instant;

use crate::checks::is_twincast_repo;
use crate::fs_walk::{collect_files, read_text_lossy, rel_posix};
use crate::models::{CheckReport, Finding};
use crate::process_util::{command_exists, run_command};

const SAST_EXTENSIONS: &[&str] = &["kt", "java", "swift", "js", "mjs", "ts", "tsx", "py"];

const COMPLIANCE_EXTENSIONS: &[&str] = &[
    "kt", "java", "swift", "js", "mjs", "ts", "tsx", "py", "xml", "plist", "gradle", "kts", "toml",
    "json",
];

const TEST_DIR_SEGMENTS: &[&str] = &[
    "test",
    "tests",
    "androidTest",
    "testFixtures",
    "__tests__",
    "spec",
];

/// Runs Check 3 (Semgrep if installed + built-in SAST + optional TwinCast compliance gate).
pub fn run(repo_path: &Path, force_twincast: bool, fail_on_warn: bool) -> CheckReport {
    let start = Instant::now();
    let mut report = CheckReport::new(3, "SAST & Code Compliance Scan");

    let compliance_enabled = force_twincast || is_twincast_repo(repo_path);
    if compliance_enabled {
        report.notes.push(
            "TwinCast compliance gate ENABLED (checking GMS, payment links, STUN/TURN)."
                .to_string(),
        );
    }

    // 1. Optional external Semgrep scan.
    if command_exists("semgrep") {
        let repo_str = repo_path.to_string_lossy().into_owned();
        report
            .notes
            .push("Semgrep detected; ran: semgrep scan --config auto --error".to_string());
        match run_command(
            "semgrep",
            &["scan", "--config", "auto", "--error", repo_str.as_str()],
            repo_path,
            &[("SEMGREP_SEND_METRICS", "off")],
        ) {
            Ok(out) if out.exit_code != 0 => {
                report.findings.push(Finding::error(
                    None,
                    None,
                    "Semgrep-SAST",
                    format!("Semgrep reported SAST issues (exit code {})", out.exit_code),
                ));
            }
            Ok(_) => {}
            Err(err) => report
                .findings
                .push(Finding::warn(None, None, "Semgrep", err)),
        }
    } else {
        report.notes.push(
            "Optional 'semgrep' not on PATH (install: pip install semgrep); running built-in Rust SAST scanner."
                .to_string(),
        );
    }

    // 2. Always run built-in SAST & optional TwinCast compliance scan.
    let files = collect_files(repo_path, true);
    let mut scanned_sources = 0usize;

    for file_path in &files {
        let rel = rel_posix(repo_path, file_path);
        if is_test_path(&rel) {
            continue;
        }

        let ext = match file_path.extension().and_then(|e| e.to_str()) {
            Some(e) => e.to_ascii_lowercase(),
            None => continue,
        };

        let is_sast_ext = SAST_EXTENSIONS.contains(&ext.as_str());
        let is_compliance_ext = compliance_enabled && COMPLIANCE_EXTENSIONS.contains(&ext.as_str());
        if !is_sast_ext && !is_compliance_ext {
            continue;
        }

        let content = match read_text_lossy(file_path) {
            Some(c) => c,
            None => continue,
        };

        if is_sast_ext {
            scanned_sources += 1;
            scan_source_sast(&rel, &ext, &content, &mut report.findings);
        }

        if is_compliance_ext {
            scan_twincast_compliance(&rel, &content, &mut report.findings);
        }
    }

    report.notes.push(format!(
        "Built-in SAST scanned {} production source file(s).",
        scanned_sources
    ));

    report.finalize(start.elapsed().as_millis(), fail_on_warn);
    report
}

/// Returns `true` if `rel` lives in a test directory or uses a test filename convention.
pub fn is_test_path(rel_posix: &str) -> bool {
    for seg in rel_posix.split('/') {
        if TEST_DIR_SEGMENTS.contains(&seg) {
            return true;
        }
    }
    let file_name = rel_posix.rsplit('/').next().unwrap_or(rel_posix);
    let lower = file_name.to_ascii_lowercase();
    lower.contains(".test.")
        || lower.contains(".spec.")
        || file_name.ends_with("Test.kt")
        || file_name.ends_with("Test.java")
        || file_name.ends_with("Tests.swift")
        || (lower.starts_with("test_") && lower.ends_with(".py"))
        || lower.ends_with("_test.py")
}

/// Runs language-specific SAST checks on a single source file.
pub fn scan_source_sast(rel_path: &str, ext: &str, content: &str, findings: &mut Vec<Finding>) {
    let lower_full = content.to_ascii_lowercase();
    let has_loopback_guard = lower_full.contains("127.0.0.1")
        || lower_full.contains("loopback")
        || lower_full.contains("::1")
        || lower_full.contains("requiredlocalendpoint");

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
        {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("sast:ignore") || lower.contains("nosemgrep") {
            continue;
        }
        let line_no = idx + 1;

        match ext {
            "js" | "mjs" | "ts" | "tsx" => {
                if has_dynamic_inner_html(line) {
                    findings.push(Finding::error(
                        Some(rel_path.to_string()),
                        Some(line_no),
                        "DOM-XSS",
                        "Unsafe .innerHTML assignment with dynamic interpolation/concatenation",
                    ));
                }
                if has_dynamic_node_exec(line) {
                    findings.push(Finding::error(
                        Some(rel_path.to_string()),
                        Some(line_no),
                        "Command-Injection",
                        "child_process.exec() invoked with dynamic interpolation/concatenation (use execFile with arg array)",
                    ));
                }
            }
            "py" => {
                if has_word_call(line, "sympify") {
                    findings.push(Finding::error(
                        Some(rel_path.to_string()),
                        Some(line_no),
                        "Python-RCE",
                        "Unsafe sympy.sympify() call (can execute arbitrary code via eval)",
                    ));
                }
                if has_raw_python_eval(line) {
                    findings.push(Finding::error(
                        Some(rel_path.to_string()),
                        Some(line_no),
                        "Python-RCE",
                        "Raw Python eval() detected (use ast.literal_eval or a safe parser)",
                    ));
                }
                if has_python_shell_true(line) {
                    findings.push(Finding::error(
                        Some(rel_path.to_string()),
                        Some(line_no),
                        "Python-Command-Injection",
                        "subprocess call with shell=True detected",
                    ));
                }
            }
            "swift" => {
                if !has_loopback_guard && has_unbound_nw_listener(line) {
                    findings.push(Finding::error(
                        Some(rel_path.to_string()),
                        Some(line_no),
                        "Unbound-Network-Listener",
                        "NWListener(using: .tcp, on:) without explicit loopback restriction",
                    ));
                }
            }
            _ => {}
        }
    }
}

/// Checks for TwinCast store/privacy compliance strings (GMS, payment links, STUN/TURN).
pub fn scan_twincast_compliance(rel_path: &str, content: &str, findings: &mut Vec<Finding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with('*')
        {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("sast:ignore") || lower.contains("compliance:ignore") {
            continue;
        }
        let line_no = idx + 1;

        if line.contains("com.google.android.gms") {
            findings.push(Finding::error(
                Some(rel_path.to_string()),
                Some(line_no),
                "Forbidden-GMS",
                "Forbidden Google Mobile Services reference (com.google.android.gms) in GMS-free repo",
            ));
        }

        for pay in ["paypal", "buymeacoffee", "razorpay"] {
            if contains_word_ci(&lower, pay) {
                findings.push(Finding::error(
                    Some(rel_path.to_string()),
                    Some(line_no),
                    "Forbidden-Payment-Link",
                    format!("Forbidden external payment link keyword '{}' detected", pay),
                ));
            }
        }

        for scheme in ["stun:", "turn:"] {
            if contains_scheme_ci(&lower, scheme) {
                findings.push(Finding::error(
                    Some(rel_path.to_string()),
                    Some(line_no),
                    "Forbidden-Cloud-WebRTC",
                    format!("Forbidden cloud WebRTC scheme '{}' detected in LAN-only repo", scheme),
                ));
            }
        }
    }
}

/// Matches `.innerHTML = ...` where the RHS uses `${...}` template interpolation or `+`.
fn has_dynamic_inner_html(line: &str) -> bool {
    let pos = match line.find(".innerHTML") {
        Some(p) => p + ".innerHTML".len(),
        None => return false,
    };
    let rest = line[pos..].trim_start();
    // Must be `=` or `+=`, not `==` or `===`.
    let rhs = if let Some(r) = rest.strip_prefix("+=") {
        r
    } else if let Some(r) = rest.strip_prefix('=') {
        if r.starts_with('=') {
            return false;
        }
        r
    } else {
        return false;
    };

    rhs.contains("${") || rhs.contains('+')
}

/// Matches Node `child_process.exec(...)` or `.exec(...)` with `${` or `+`.
fn has_dynamic_node_exec(line: &str) -> bool {
    // Check explicit `child_process.exec(` with either `${` or `+`.
    if let Some(pos) = line.find("child_process.exec") {
        let after = line[pos + "child_process.exec".len()..].trim_start();
        if let Some(args) = after.strip_prefix('(') {
            if args.contains("${") || args.contains('+') {
                return true;
            }
        }
    }

    // Check `.exec(` or bare `exec(` with template literal interpolation `` `...${ ``
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find("exec") {
        let start = offset + pos;
        let end = start + 4;
        offset = end;

        let left_ok = start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if !left_ok {
            continue;
        }
        let after = line[end..].trim_start();
        if let Some(args) = after.strip_prefix('(') {
            let trimmed_args = args.trim_start();
            if trimmed_args.starts_with('`') && trimmed_args.contains("${") {
                return true;
            }
            // `.exec(cmd + ...)` when preceded by `child_process` or `cp.`
            if start > 0 && bytes[start - 1] == b'.' && args.contains('+') && line.contains("child_process") {
                return true;
            }
        }
    }
    false
}

/// Matches `<ident>(` at a word boundary (e.g. `sympify(`).
fn has_word_call(line: &str, ident: &str) -> bool {
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find(ident) {
        let start = offset + pos;
        let end = start + ident.len();
        offset = end;

        let left_ok = start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if left_ok && line[end..].trim_start().starts_with('(') {
            return true;
        }
    }
    false
}

/// Matches raw Python `eval(` while ignoring `ast.literal_eval(` and `model.eval(`.
fn has_raw_python_eval(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find("eval") {
        let start = offset + pos;
        let end = start + 4;
        offset = end;

        let left_ok = start == 0
            || !(bytes[start - 1].is_ascii_alphanumeric()
                || bytes[start - 1] == b'_'
                || bytes[start - 1] == b'.');
        if left_ok && line[end..].trim_start().starts_with('(') {
            return true;
        }
    }
    false
}

/// Matches `shell=True` (allowing spaces around `=`).
fn has_python_shell_true(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find("shell") {
        let start = offset + pos;
        let end = start + 5;
        offset = end;

        let left_ok = start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if !left_ok {
            continue;
        }
        let rest = line[end..].trim_start();
        if let Some(after_eq) = rest.strip_prefix('=') {
            let val = after_eq.trim_start();
            if let Some(after_true) = val.strip_prefix("True") {
                let right_ok = after_true
                    .bytes()
                    .next()
                    .map(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
                    .unwrap_or(true);
                if right_ok {
                    return true;
                }
            }
        }
    }
    false
}

/// Matches Swift `NWListener(using: .tcp, on: ...)` ignoring internal whitespace.
fn has_unbound_nw_listener(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("NWListener(using:.tcp,on:")
}

fn contains_word_ci(lower: &str, word: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut offset = 0;
    while let Some(pos) = lower[offset..].find(word) {
        let start = offset + pos;
        let end = start + word.len();
        offset = end;
        let left_ok = start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let right_ok = end >= bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

fn contains_scheme_ci(lower: &str, scheme: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut offset = 0;
    while let Some(pos) = lower[offset..].find(scheme) {
        let start = offset + pos;
        offset = start + scheme.len();
        let left_ok = start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if left_ok {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_js_dom_xss_and_command_injection() {
        let js = r#"
el.innerHTML = `<div>${userInput}</div>`;
el.innerHTML = "<p>" + name + "</p>";
el.innerHTML = "<p>Static only</p>";
child_process.exec("ls " + userDir);
exec(`rm -rf ${target}`);
"#;
        let mut findings = Vec::new();
        scan_source_sast("public/app.js", "js", js, &mut findings);
        assert_eq!(findings.len(), 4);
        assert_eq!(findings[0].rule, "DOM-XSS");
        assert_eq!(findings[1].rule, "DOM-XSS");
        assert_eq!(findings[2].rule, "Command-Injection");
        assert_eq!(findings[3].rule, "Command-Injection");
    }

    #[test]
    fn detects_python_rce_but_ignores_safe_eval_methods() {
        let py = r#"
import ast
x = ast.literal_eval("123")
model.eval()
y = sympify(user_expr)
z = eval(user_expr)
subprocess.run(cmd, shell=True)
"#;
        let mut findings = Vec::new();
        scan_source_sast("api/calc.py", "py", py, &mut findings);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].line, Some(5));
        assert_eq!(findings[1].line, Some(6));
        assert_eq!(findings[2].line, Some(7));
    }

    #[test]
    fn detects_unbound_swift_listener_and_allows_loopback_guarded() {
        let bad = "let l = try NWListener(using: .tcp, on: 8080)\n";
        let good = "params.requiredInterfaceType = .loopback\nlet l = try NWListener(using: .tcp, on: 8080)\n";

        let mut f_bad = Vec::new();
        scan_source_sast("Sources/Server.swift", "swift", bad, &mut f_bad);
        assert_eq!(f_bad.len(), 1);
        assert_eq!(f_bad[0].rule, "Unbound-Network-Listener");

        let mut f_good = Vec::new();
        scan_source_sast("Sources/Server.swift", "swift", good, &mut f_good);
        assert!(f_good.is_empty());
    }

    #[test]
    fn detects_twincast_compliance_violations() {
        let kt = r#"
// compliance note mentioning paypal is ignored because it is a comment
import com.google.android.gms.ads.MobileAds
val ice = "stun:stun.l.google.com:19302"
val tip = "https://buymeacoffee.com/demo"
"#;
        let mut findings = Vec::new();
        scan_twincast_compliance("app/Main.kt", kt, &mut findings);
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].rule, "Forbidden-GMS");
        assert_eq!(findings[1].rule, "Forbidden-Cloud-WebRTC");
        assert_eq!(findings[2].rule, "Forbidden-Payment-Link");
    }

    #[test]
    fn test_path_filter_excludes_unit_tests() {
        assert!(is_test_path("core/src/test/kotlin/FooTest.kt"));
        assert!(is_test_path("src/utils.spec.ts"));
        assert!(is_test_path("tests/test_api.py"));
        assert!(!is_test_path("app/src/main/kotlin/MainActivity.kt"));
    }
}
