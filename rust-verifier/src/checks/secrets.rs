//! Check 1: Secret, Credential, and Sensitive File Scanner.
//!
//! Replaces `scripts/security/1-secret-scan.ps1` with a zero-dependency pure-Rust
//! scanner that optionally layers `gitleaks` (when installed on PATH) on top of
//! an always-on built-in detector for sensitive filenames and credential patterns.

use std::path::Path;
use std::time::Instant;

use crate::fs_walk::{collect_files, is_binary_extension, read_text_lossy, rel_posix};
use crate::models::{CheckReport, Finding};
use crate::process_util::{command_exists, run_command};

const SENSITIVE_FILENAMES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    "keystore.properties",
];

const SENSITIVE_EXTENSIONS: &[&str] = &["jks", "keystore", "p12", "pem"];

const PLACEHOLDER_PREFIXES: &[&str] = &[
    "your_",
    "your-",
    "changeme",
    "placeholder",
    "example",
    "dummy",
    "sample",
    "test",
    "fake",
    "mock",
    "redacted",
    "none",
    "null",
    "empty",
    "todo",
    "fixme",
];

const NON_SECRET_LITERALS: &[&str] = &[
    "true", "false", "enabled", "disabled", "required", "optional",
];

const PASSWORD_KEYS: &[&str] = &[
    "db_password",
    "api_secret",
    "client_secret",
    "password",
    "passwd",
    "secret",
];

/// Runs Check 1 (Gitleaks if available + built-in pure-Rust secret scanner).
pub fn run(repo_path: &Path, fail_on_warn: bool) -> CheckReport {
    let start = Instant::now();
    let mut report = CheckReport::new(1, "Secret & Sensitive File Scan");

    // 1. Optional external Gitleaks scan for full Git history coverage.
    if command_exists("gitleaks") {
        let repo_str = repo_path.to_string_lossy().into_owned();
        let mut args = vec!["detect", "--source", repo_str.as_str(), "--redact"];
        if !repo_path.join(".git").exists() {
            args.push("--no-git");
        }
        report.notes.push(format!(
            "Gitleaks detected; ran: gitleaks {}",
            args.join(" ")
        ));

        match run_command("gitleaks", &args, repo_path, &[]) {
            Ok(out) if out.exit_code != 0 => {
                let snippet = first_nonempty_line(&out.stderr)
                    .or_else(|| first_nonempty_line(&out.stdout))
                    .unwrap_or_else(|| format!("exited with code {}", out.exit_code));
                report.findings.push(Finding::error(
                    None,
                    None,
                    "Gitleaks",
                    format!("Gitleaks detected potential secrets ({})", snippet),
                ));
            }
            Ok(_) => {}
            Err(err) => {
                report.findings.push(Finding::warn(None, None, "Gitleaks", err));
            }
        }
    } else {
        report.notes.push(
            "Optional 'gitleaks' not on PATH (install: winget install Gitleaks.Gitleaks / brew install gitleaks); running built-in Rust scanner."
                .to_string(),
        );
    }

    // 2. Always run the built-in Rust secret & sensitive-file scanner.
    let files = collect_files(repo_path, false);
    let mut scanned_text_files = 0usize;

    for file_path in &files {
        let rel = rel_posix(repo_path, file_path);

        if is_sensitive_filename(file_path) {
            report.findings.push(Finding::error(
                Some(rel.clone()),
                None,
                "Sensitive-File",
                "Sensitive file present in repository (must be gitignored and never committed)",
            ));
        }

        if is_binary_extension(file_path) {
            continue;
        }

        let content = match read_text_lossy(file_path) {
            Some(c) => c,
            None => continue,
        };
        scanned_text_files += 1;

        scan_text_for_secrets(&rel, &content, &mut report.findings);
    }

    report.notes.push(format!(
        "Built-in scanner checked {} text file(s) ({} total file(s)).",
        scanned_text_files,
        files.len()
    ));

    report.finalize(start.elapsed().as_millis(), fail_on_warn);
    report
}

/// Checks if a file's name or extension is forbidden from being committed.
fn is_sensitive_filename(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if SENSITIVE_FILENAMES.contains(&lower.as_str()) {
            return true;
        }
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let lower = ext.to_ascii_lowercase();
        if SENSITIVE_EXTENSIONS.contains(&lower.as_str()) {
            return true;
        }
    }
    false
}

/// Scans file contents line-by-line using pure-Rust byte/slice matchers (zero regex crates).
// Rust concept: Passing `&mut Vec<Finding>` borrows the caller's vector mutably
// so findings can be appended in-place without allocating intermediate vectors.
pub fn scan_text_for_secrets(rel_path: &str, content: &str, findings: &mut Vec<Finding>) {
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("gitleaks:allow") || lower.contains("secret-scan:ignore") {
            continue;
        }

        let line_no = idx + 1;

        if let Some(tok) = find_google_api_key(line) {
            findings.push(Finding::error(
                Some(rel_path.to_string()),
                Some(line_no),
                "Google-API-Key",
                format!("Potential Google API key matched: {}", redact_secret(tok)),
            ));
        }

        if let Some(tok) = find_github_token(line) {
            findings.push(Finding::error(
                Some(rel_path.to_string()),
                Some(line_no),
                "GitHub-Token",
                format!("Potential GitHub token matched: {}", redact_secret(tok)),
            ));
        }

        if let Some(tok) = find_openai_or_stripe_key(line) {
            findings.push(Finding::error(
                Some(rel_path.to_string()),
                Some(line_no),
                "OpenAI-Stripe-Key",
                format!("Potential secret API key matched: {}", redact_secret(tok)),
            ));
        }

        if let Some(tok) = find_aws_access_key(line) {
            findings.push(Finding::error(
                Some(rel_path.to_string()),
                Some(line_no),
                "AWS-Access-Key",
                format!("Potential AWS access key ID matched: {}", redact_secret(tok)),
            ));
        }

        if contains_private_key_header(line) {
            findings.push(Finding::error(
                Some(rel_path.to_string()),
                Some(line_no),
                "Private-Key",
                "PEM/OpenSSH private key header detected (***REDACTED***)",
            ));
        }

        if let Some(val) = find_hardcoded_secret_assignment(line) {
            findings.push(Finding::error(
                Some(rel_path.to_string()),
                Some(line_no),
                "Hardcoded-Secret",
                format!(
                    "Hardcoded password/secret assignment matched: {}",
                    redact_secret(val)
                ),
            ));
        }
    }
}

/// Redacts a secret value so raw credentials are never echoed to CI logs.
pub fn redact_secret(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return "***REDACTED***".to_string();
    }
    let prefix: String = chars[..4].iter().collect();
    let suffix: String = chars[chars.len() - 2..].iter().collect();
    format!("{}...{}", prefix, suffix)
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn has_left_boundary(bytes: &[u8], start: usize) -> bool {
    start == 0 || !is_word_byte(bytes[start - 1])
}

fn has_right_boundary(bytes: &[u8], end: usize) -> bool {
    end >= bytes.len() || !is_word_byte(bytes[end])
}

/// Matches `AIza` followed by 35 ASCII `[0-9A-Za-z_-]` characters.
fn find_google_api_key(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find("AIza") {
        let start = offset + pos;
        let end = start + 39; // 4 ("AIza") + 35
        if has_left_boundary(bytes, start)
            && end <= bytes.len()
            && bytes[start + 4..end]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
            && has_right_boundary(bytes, end)
        {
            return Some(&line[start..end]);
        }
        offset = start + 4;
    }
    None
}

/// Matches `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_` + 36 alnum chars, or `github_pat_` + 22+ chars.
fn find_github_token(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();

    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        let mut offset = 0;
        while let Some(pos) = line[offset..].find(prefix) {
            let start = offset + pos;
            let end = start + prefix.len() + 36;
            if has_left_boundary(bytes, start)
                && end <= bytes.len()
                && bytes[start + prefix.len()..end]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric())
                && has_right_boundary(bytes, end)
            {
                return Some(&line[start..end]);
            }
            offset = start + prefix.len();
        }
    }

    let pat = "github_pat_";
    let mut offset = 0;
    while let Some(pos) = line[offset..].find(pat) {
        let start = offset + pos;
        if has_left_boundary(bytes, start) {
            let mut end = start + pat.len();
            while end < bytes.len() && is_word_byte(bytes[end]) {
                end += 1;
            }
            let payload_len = end - (start + pat.len());
            if (22..=255).contains(&payload_len) {
                return Some(&line[start..end]);
            }
        }
        offset = start + pat.len();
    }

    None
}

/// Matches `sk-` (optionally followed by `proj-`, `live-`, `test-`) + 20+ alnum chars.
fn find_openai_or_stripe_key(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find("sk-") {
        let start = offset + pos;
        if has_left_boundary(bytes, start) {
            let mut cursor = start + 3;
            for sub in ["proj-", "live-", "test-"] {
                if line[cursor..].starts_with(sub) {
                    cursor += sub.len();
                    break;
                }
            }
            let payload_start = cursor;
            while cursor < bytes.len() && bytes[cursor].is_ascii_alphanumeric() {
                cursor += 1;
            }
            if cursor - payload_start >= 20 && has_right_boundary(bytes, cursor) {
                return Some(&line[start..cursor]);
            }
        }
        offset = start + 3;
    }
    None
}

/// Matches AWS Access Key IDs (`AKIA` or `ASIA` + 16 uppercase alphanumeric characters).
fn find_aws_access_key(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    for prefix in ["AKIA", "ASIA"] {
        let mut offset = 0;
        while let Some(pos) = line[offset..].find(prefix) {
            let start = offset + pos;
            let end = start + 20;
            if has_left_boundary(bytes, start)
                && end <= bytes.len()
                && bytes[start + 4..end]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && has_right_boundary(bytes, end)
            {
                return Some(&line[start..end]);
            }
            offset = start + 4;
        }
    }
    None
}

/// Matches PEM / OpenSSH private key headers without embedding literal headers in source.
fn contains_private_key_header(line: &str) -> bool {
    const BEGIN: &str = "-----BEGIN ";
    const SUFFIX: &str = "PRIVATE KEY-----";
    const KINDS: &[&str] = &["", "RSA ", "EC ", "DSA ", "OPENSSH ", "PGP ", "ENCRYPTED "];

    let mut offset = 0;
    while let Some(pos) = line[offset..].find(BEGIN) {
        let mid_start = offset + pos + BEGIN.len();
        if let Some(end_rel) = line[mid_start..].find(SUFFIX) {
            let kind = &line[mid_start..mid_start + end_rel];
            if KINDS.contains(&kind) {
                return true;
            }
        }
        offset = mid_start;
    }
    false
}

/// Matches `password = "..."` / `secret: '...'` with a non-placeholder value (>= 6 chars).
fn find_hardcoded_secret_assignment(line: &str) -> Option<&str> {
    let lower = line.to_ascii_lowercase();
    let bytes = lower.as_bytes();

    for key in PASSWORD_KEYS {
        let mut offset = 0;
        while let Some(pos) = lower[offset..].find(key) {
            let start = offset + pos;
            let key_end = start + key.len();
            offset = key_end;

            if !has_left_boundary(bytes, start) || !has_right_boundary(bytes, key_end) {
                continue;
            }

            // Advance past whitespace and optional quotes around JSON keys, then `=` or `:`.
            let mut i = key_end;
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || (bytes[i] != b'=' && bytes[i] != b':') {
                continue;
            }
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
                continue;
            }
            let quote = bytes[i];
            let val_start = i + 1;
            let mut val_end = val_start;
            while val_end < bytes.len() && bytes[val_end] != quote {
                val_end += 1;
            }
            if val_end >= bytes.len() {
                continue;
            }

            // Slice from original `line` only if ASCII boundaries match safely.
            if !line.is_char_boundary(val_start) || !line.is_char_boundary(val_end) {
                continue;
            }
            let raw_val = line[val_start..val_end].trim();
            if raw_val.len() < 6 || is_placeholder_value(raw_val) {
                continue;
            }
            return Some(raw_val);
        }
    }

    None
}

fn is_placeholder_value(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    if lower.is_empty() || NON_SECRET_LITERALS.contains(&lower.as_str()) {
        return true;
    }
    if PLACEHOLDER_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return true;
    }
    // Template variables or angle-bracket placeholders: `${VAR}`, `$VAR`, `<secret>`, `%VAR%`
    if (val.starts_with("${") && val.ends_with('}'))
        || (val.starts_with('<') && val.ends_with('>'))
        || (val.starts_with('%') && val.ends_with('%'))
        || (val.starts_with('$')
            && val.len() > 1
            && val[1..]
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'))
    {
        return true;
    }
    // Repeated asterisks or x's (`******`, `xxxxxxxx`)
    if lower.chars().all(|c| c == '*' || c == 'x') {
        return true;
    }
    false
}

fn first_nonempty_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(120).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    // Synthetic tokens are built dynamically via `format!` so this test file itself
    // never triggers Gitleaks or our own built-in secret scanner!

    #[test]
    fn detects_google_github_aws_stripe_and_private_keys() {
        let fake_google = format!("{}{}", "AIza", "0123456789abcdef0123456789abcdef123");
        let fake_gh = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef1234");
        let fake_sk = format!("{}{}", "sk-live-", "0123456789abcdefghij1234");
        let fake_aws = format!("{}{}", "AKIA", "0123456789ABCDEF");
        let fake_pem = format!("-----BEGIN {}PRIVATE KEY-----", "RSA ");

        let sample = format!(
            "let g = \"{}\";\nlet gh = \"{}\";\nlet s = \"{}\";\nlet a = \"{}\";\n{}\n",
            fake_google, fake_gh, fake_sk, fake_aws, fake_pem
        );

        let mut findings = Vec::new();
        scan_text_for_secrets("src/config.rs", &sample, &mut findings);

        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"Google-API-Key"));
        assert!(rules.contains(&"GitHub-Token"));
        assert!(rules.contains(&"OpenAI-Stripe-Key"));
        assert!(rules.contains(&"AWS-Access-Key"));
        assert!(rules.contains(&"Private-Key"));
        // Verify raw secret is redacted in messages
        assert!(!findings[0].message.contains(&fake_google));
    }

    #[test]
    fn password_check_flags_real_values_and_ignores_placeholders() {
        let sample = [
            "password = \"example_value\"",
            "secret = \"changeme123\"",
            "password = \"<your-password>\"",
            "api_secret = \"${API_SECRET}\"",
            "password = \"SuperRealProdPass99!\"",
        ]
        .join("\n");

        let mut findings = Vec::new();
        scan_text_for_secrets("app.cfg", &sample, &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, Some(5));
        assert_eq!(findings[0].rule, "Hardcoded-Secret");
    }

    #[test]
    fn sensitive_filenames_are_flagged_on_temp_repo() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sec_verify_secrets_{}", nanos));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(".env"), "PORT=3000\n").unwrap();
        fs::write(dir.join("release.keystore"), "dummy").unwrap();

        let report = run(&dir, false);
        assert_eq!(report.status, crate::models::CheckStatus::Fail);
        assert!(report.findings.iter().any(|f| f.file.as_deref() == Some(".env")));
        assert!(report
            .findings
            .iter()
            .any(|f| f.file.as_deref() == Some("release.keystore")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redact_secret_hides_middle_characters() {
        assert_eq!(redact_secret("short"), "***REDACTED***");
        assert_eq!(redact_secret("abcdefghijkl"), "abcd...kl");
    }
}
