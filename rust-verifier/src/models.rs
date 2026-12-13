//! Core data structures shared across every security and quality check.
//!
//! Rust concept: Rust models domain states using algebraic data types (`enum`)
//! and plain data containers (`struct`). Unlike null-prone languages, optional
//! values are explicit via `Option<T>`.

use std::fmt;

/// High-level outcome of a single verification check.
// Rust concept: `#[derive(...)]` asks the compiler to auto-generate standard
// trait implementations. `Copy` lets small value types like enums be copied
// implicitly instead of moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skipped,
}

// Rust concept: Implementing `std::fmt::Display` lets a type be formatted
// cleanly with `{}` in `println!` and `format!`.
impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            CheckStatus::Pass => "PASS",
            CheckStatus::Warn => "WARN",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skipped => "SKIPPED",
        };
        f.write_str(label)
    }
}

/// Severity level for an individual finding emitted by a check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Warn,
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Error => "FAIL",
        };
        f.write_str(label)
    }
}

/// A single actionable issue or warning discovered during a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub file: Option<String>,
    pub line: Option<usize>,
    pub rule: String,
    pub message: String,
    pub severity: Severity,
}

impl Finding {
    /// Convenience constructor for a blocking error finding.
    // Rust concept: `impl Into<String>` accepts either `&str` or `String`
    // ergonomically without forcing callers to write `.to_string()` everywhere.
    pub fn error(
        file: Option<String>,
        line: Option<usize>,
        rule: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            file,
            line,
            rule: rule.into(),
            message: message.into(),
            severity: Severity::Error,
        }
    }

    /// Convenience constructor for a non-blocking warning finding.
    pub fn warn(
        file: Option<String>,
        line: Option<usize>,
        rule: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            file,
            line,
            rule: rule.into(),
            message: message.into(),
            severity: Severity::Warn,
        }
    }

    /// Convenience constructor for an informational finding (does not fail or warn).
    pub fn info(
        file: Option<String>,
        line: Option<usize>,
        rule: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            file,
            line,
            rule: rule.into(),
            message: message.into(),
            severity: Severity::Info,
        }
    }

    /// Formats `file:line` when available, or falls back to `file` or `<repo>`.
    pub fn location(&self) -> String {
        match (&self.file, self.line) {
            (Some(file), Some(line)) => format!("{}:{}", file, line),
            (Some(file), None) => file.clone(),
            (None, _) => "<repo>".to_string(),
        }
    }
}

/// Structured result returned by each of the 5 verification checks.
#[derive(Debug, Clone)]
pub struct CheckReport {
    pub id: u8,
    pub name: String,
    pub status: CheckStatus,
    pub duration_ms: u128,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
}

impl CheckReport {
    /// Creates an empty report initialized to `CheckStatus::Pass`.
    pub fn new(id: u8, name: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            status: CheckStatus::Pass,
            duration_ms: 0,
            findings: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Counts blocking (`Severity::Error`) findings in this report.
    // Rust concept: Iterator chains like `.iter().filter(...).count()` are
    // zero-cost abstractions — Rust compiles them into tight loops with no heap
    // allocation.
    pub fn error_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
            .count()
    }

    /// Counts warning (`Severity::Warn`) findings in this report.
    pub fn warn_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warn)
            .count()
    }

    /// Computes final `CheckStatus` from collected findings and `--fail-on-warn`.
    pub fn finalize(&mut self, duration_ms: u128, fail_on_warn: bool) {
        self.duration_ms = duration_ms;
        if self.status == CheckStatus::Skipped {
            return;
        }
        if self.error_count() > 0 || self.status == CheckStatus::Fail {
            self.status = CheckStatus::Fail;
        } else if self.warn_count() > 0 {
            self.status = if fail_on_warn {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            };
        } else {
            self.status = CheckStatus::Pass;
        }
    }

    /// Short one-line summary for the aligned CLI table.
    pub fn summary_line(&self) -> String {
        if self.status == CheckStatus::Skipped {
            return self
                .notes
                .first()
                .cloned()
                .unwrap_or_else(|| "Skipped".to_string());
        }
        let errors = self.error_count();
        let warns = self.warn_count();
        if errors > 0 {
            format!("{} error(s), {} warning(s)", errors, warns)
        } else if warns > 0 {
            format!("{} warning(s)", warns)
        } else {
            "Clean".to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_display_labels_match_expected() {
        assert_eq!(CheckStatus::Pass.to_string(), "PASS");
        assert_eq!(CheckStatus::Warn.to_string(), "WARN");
        assert_eq!(CheckStatus::Fail.to_string(), "FAIL");
        assert_eq!(CheckStatus::Skipped.to_string(), "SKIPPED");
    }

    #[test]
    fn report_finalize_respects_fail_on_warn() {
        let mut r1 = CheckReport::new(4, "Config Audit");
        r1.findings
            .push(Finding::warn(Some("index.html".into()), None, "CSP", "Missing CSP"));
        r1.finalize(12, false);
        assert_eq!(r1.status, CheckStatus::Warn);

        let mut r2 = CheckReport::new(4, "Config Audit");
        r2.findings
            .push(Finding::warn(Some("index.html".into()), None, "CSP", "Missing CSP"));
        r2.finalize(12, true);
        assert_eq!(r2.status, CheckStatus::Fail);
    }

    #[test]
    fn finding_location_formats_file_and_line() {
        let with_line = Finding::error(Some("src/app.js".into()), Some(42), "XSS", "bad");
        assert_eq!(with_line.location(), "src/app.js:42");

        let file_only = Finding::error(Some(".env".into()), None, "Secret", "bad");
        assert_eq!(file_only.location(), ".env");

        let repo_level = Finding::warn(None, None, "Tool", "missing");
        assert_eq!(repo_level.location(), "<repo>");
    }
}
