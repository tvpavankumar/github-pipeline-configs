//! `sec-verify` — Fast, cross-OS, zero-dependency security & quality verifier CLI.
//!
//! Runs Checks 1–4 concurrently using `std::thread::scope` (scoped threads that can
//! borrow stack data like `&Path` without `Arc` or `'static` lifetimes!), then runs
//! Check 5 (`test`) sequentially so unit test runners have exclusive workspace access.

mod checks;
mod fs_walk;
mod hooks;
mod models;
mod process_util;

use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Instant;

use hooks::HookInstallOptions;
use models::{CheckReport, CheckStatus, Severity};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Parsed CLI command and flags.
// Rust concept: Representing CLI modes as an `enum` makes invalid flag
// combinations impossible to represent and forces exhaustive `match` handling.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    All {
        repo: PathBuf,
        skip_tests: bool,
        fail_on_warn: bool,
        twincast: bool,
    },
    Secrets {
        repo: PathBuf,
        fail_on_warn: bool,
    },
    Deps {
        repo: PathBuf,
        fail_on_warn: bool,
    },
    Sast {
        repo: PathBuf,
        twincast: bool,
        fail_on_warn: bool,
    },
    Config {
        repo: PathBuf,
        fail_on_warn: bool,
    },
    Test {
        repo: PathBuf,
    },
    InstallHooks(HookInstallOptions),
    Help,
    Version,
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let cmd = match parse_args(&raw_args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("[ERROR] {}\n", msg);
            print_help();
            return ExitCode::from(1);
        }
    };

    match cmd {
        Command::Help => {
            print_help();
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("sec-verify {}", VERSION);
            ExitCode::SUCCESS
        }
        Command::InstallHooks(opts) => {
            let code = hooks::run(&opts);
            ExitCode::from(code as u8)
        }
        Command::All {
            repo,
            skip_tests,
            fail_on_warn,
            twincast,
        } => {
            let repo = match resolve_repo_path(&repo) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[FAIL] {}", e);
                    return ExitCode::from(1);
                }
            };
            run_all(&repo, skip_tests, fail_on_warn, twincast)
        }
        Command::Secrets { repo, fail_on_warn } => {
            run_single(&repo, |p| checks::secrets::run(p, fail_on_warn))
        }
        Command::Deps { repo, fail_on_warn } => {
            run_single(&repo, |p| checks::deps::run(p, fail_on_warn))
        }
        Command::Sast {
            repo,
            twincast,
            fail_on_warn,
        } => run_single(&repo, |p| checks::sast::run(p, twincast, fail_on_warn)),
        Command::Config { repo, fail_on_warn } => {
            run_single(&repo, |p| checks::config::run(p, fail_on_warn))
        }
        Command::Test { repo } => run_single(&repo, checks::tests_run::run),
    }
}

/// Runs Checks 1–4 in parallel using `std::thread::scope`, then Check 5 sequentially.
fn run_all(repo: &Path, skip_tests: bool, fail_on_warn: bool, twincast: bool) -> ExitCode {
    let overall_start = Instant::now();

    println!("======================================================================");
    println!("  sec-verify v{} — Cross-OS Security & Quality Verifier", VERSION);
    println!("======================================================================");
    println!("  Repository : {}", repo.display());
    println!("  SkipTests  : {}", skip_tests);
    println!("  FailOnWarn : {}", fail_on_warn);
    println!("  TwinCast   : {}", twincast || checks::is_twincast_repo(repo));
    println!("======================================================================");
    println!();

    // Rust concept: `std::thread::scope` guarantees all spawned threads join before
    // the scope exits, allowing them to borrow `&Path` directly from our stack with
    // zero heap cloning or `Arc` overhead ("fearless concurrency").
    let (r1, r2, r3, r4) = thread::scope(|scope| {
        let h1 = scope.spawn(|| checks::secrets::run(repo, fail_on_warn));
        let h2 = scope.spawn(|| checks::deps::run(repo, fail_on_warn));
        let h3 = scope.spawn(|| checks::sast::run(repo, twincast, fail_on_warn));
        let h4 = scope.spawn(|| checks::config::run(repo, fail_on_warn));

        (
            h1.join().expect("secrets check thread panicked"),
            h2.join().expect("deps check thread panicked"),
            h3.join().expect("sast check thread panicked"),
            h4.join().expect("config check thread panicked"),
        )
    });

    // Check 5 runs sequentially after parallel static scans finish.
    let r5 = if skip_tests {
        let mut skipped = CheckReport::new(5, "Unit Tests Check");
        skipped.status = CheckStatus::Skipped;
        skipped.notes.push("Skipped via --skip-tests".to_string());
        skipped
    } else {
        checks::tests_run::run(repo)
    };

    let reports = vec![r1, r2, r3, r4, r5];
    let total_ms = overall_start.elapsed().as_millis();

    print_detailed_reports(&reports);
    print_summary_table(&reports, total_ms);

    let failed = reports
        .iter()
        .filter(|r| r.status == CheckStatus::Fail)
        .count();

    if failed > 0 {
        println!("\n[OVERALL RESULT] FAILED ({} check(s) failed).", failed);
        ExitCode::from(1)
    } else {
        println!("\n[OVERALL RESULT] ALL CHECKS PASSED.");
        ExitCode::SUCCESS
    }
}

/// Runs a single check subcommand and prints its detailed report + summary table.
// Rust concept: `F: FnOnce(&Path) -> CheckReport` accepts any closure or function
// taking `&Path` and returning a `CheckReport`.
fn run_single<F>(repo: &Path, runner: F) -> ExitCode
where
    F: FnOnce(&Path) -> CheckReport,
{
    let resolved = match resolve_repo_path(repo) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[FAIL] {}", e);
            return ExitCode::from(1);
        }
    };
    let start = Instant::now();
    let report = runner(&resolved);
    let total_ms = start.elapsed().as_millis();
    let failed = report.status == CheckStatus::Fail;

    let reports = vec![report];
    print_detailed_reports(&reports);
    print_summary_table(&reports, total_ms);

    if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn resolve_repo_path(repo: &Path) -> Result<PathBuf, String> {
    if !repo.exists() {
        return Err(format!("Repository path does not exist: {}", repo.display()));
    }
    if !repo.is_dir() {
        return Err(format!(
            "Repository path is not a directory: {}",
            repo.display()
        ));
    }
    // Avoid `\\?\` UNC verbatim prefix on Windows when possible for cleaner output.
    let canonical = repo
        .canonicalize()
        .unwrap_or_else(|_| repo.to_path_buf());
    Ok(strip_windows_verbatim_prefix(canonical))
}

fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path
}

fn print_detailed_reports(reports: &[CheckReport]) {
    for r in reports {
        println!("=== [{}/5] {} [{}] ({} ms) ===", r.id, r.name, r.status, r.duration_ms);
        for note in &r.notes {
            println!("  [INFO] {}", note);
        }
        for f in &r.findings {
            let tag = match f.severity {
                Severity::Error => "[FAIL]",
                Severity::Warn => "[WARN]",
                Severity::Info => "[INFO]",
            };
            println!("  {} [{}] {} -- {}", tag, f.rule, f.location(), f.message);
        }
        println!();
    }
}

fn print_summary_table(reports: &[CheckReport], total_ms: u128) {
    println!("======================================================================");
    println!("  VERIFICATION SUMMARY (Total: {:.2}s / {} ms)", total_ms as f64 / 1000.0, total_ms);
    println!("======================================================================");
    println!(
        "  {:<3} {:<32} {:<8} {:<10} {}",
        "#", "Check", "Status", "Duration", "Summary"
    );
    println!(
        "  {:<3} {:<32} {:<8} {:<10} {}",
        "--", "--------------------------------", "-------", "---------", "-------"
    );
    for r in reports {
        let dur = format!("{:.2}s", r.duration_ms as f64 / 1000.0);
        println!(
            "  {:<3} {:<32} {:<8} {:<10} {}",
            r.id,
            r.name,
            r.status.to_string(),
            dur,
            r.summary_line()
        );
    }
    println!("======================================================================");
}

/// Pure-Rust manual CLI parser supporting all subcommands and flags.
fn parse_args(args: &[String]) -> Result<Command, String> {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        return Ok(Command::Help);
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        return Ok(Command::Version);
    }

    let (subcommand, rest) = match args.first().map(String::as_str) {
        Some(sub @ ("all" | "secrets" | "deps" | "sast" | "config" | "test" | "install-hooks")) => {
            (sub, &args[1..])
        }
        Some(other) if !other.starts_with('-') => {
            return Err(format!("Unknown subcommand: '{}'", other));
        }
        _ => ("all", args),
    };

    if subcommand == "install-hooks" {
        let mut opts = HookInstallOptions::default();
        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--repo" => {
                    i += 1;
                    let val = rest
                        .get(i)
                        .ok_or_else(|| "Missing path after '--repo'".to_string())?;
                    opts.repo = Some(PathBuf::from(val));
                }
                "--all-sibling-repos" => opts.all_sibling_repos = true,
                "--global" => opts.global = true,
                flag => return Err(format!("Unknown option for install-hooks: '{}'", flag)),
            }
            i += 1;
        }
        return Ok(Command::InstallHooks(opts));
    }

    let mut repo = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut skip_tests = false;
    let mut fail_on_warn = false;
    let mut twincast = false;

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--repo" => {
                i += 1;
                let val = rest
                    .get(i)
                    .ok_or_else(|| "Missing path after '--repo'".to_string())?;
                repo = PathBuf::from(val);
            }
            "--skip-tests" => skip_tests = true,
            "--fail-on-warn" => fail_on_warn = true,
            "--twincast" => twincast = true,
            flag => return Err(format!("Unknown option: '{}'", flag)),
        }
        i += 1;
    }

    match subcommand {
        "all" => Ok(Command::All {
            repo,
            skip_tests,
            fail_on_warn,
            twincast,
        }),
        "secrets" => Ok(Command::Secrets { repo, fail_on_warn }),
        "deps" => Ok(Command::Deps { repo, fail_on_warn }),
        "sast" => Ok(Command::Sast {
            repo,
            twincast,
            fail_on_warn,
        }),
        "config" => Ok(Command::Config { repo, fail_on_warn }),
        "test" => Ok(Command::Test { repo }),
        _ => unreachable!(),
    }
}

fn print_help() {
    println!(
        "sec-verify {} — Zero-dependency cross-OS security & quality verifier\n\
\n\
USAGE:\n\
  sec-verify [SUBCOMMAND] [OPTIONS]\n\
\n\
SUBCOMMANDS:\n\
  all            Run Checks 1-4 in parallel + Check 5 unit tests (default)\n\
  secrets        Check 1: Gitleaks (optional) + built-in secret & sensitive-file scan\n\
  deps           Check 2: Trivy/OSV (optional), npm/pip-audit fallback, Gradle '+' check\n\
  sast           Check 3: Semgrep (optional) + built-in SAST & TwinCast compliance gate\n\
  config         Check 4: Android/iOS/Web manifests, .gitignore, CI perms, Gradle signing\n\
  test           Check 5: Auto-detected unit tests (npm, Gradle, Cargo, pytest, SwiftPM)\n\
  install-hooks  Install LF-normalized pre-push Git hook into one, sibling, or global repos\n\
\n\
OPTIONS:\n\
  --repo <path>          Target repository path (default: current directory)\n\
  --skip-tests           Skip Check 5 (unit tests) during 'all'\n\
  --fail-on-warn         Exit non-zero when warnings are emitted\n\
  --twincast             Force-enable TwinCast store & LAN-only compliance checks\n\
  --all-sibling-repos    (install-hooks) Install pre-push hook across all sibling repos\n\
  --global               (install-hooks) Configure 'git config --global core.hooksPath'\n\
  -h, --help             Show this help message\n\
  -V, --version          Print version",
        VERSION
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn cli_parser_handles_default_all_subcommands_and_flags() {
        let c1 = parse_args(&s(&["--repo", "/tmp/demo", "--skip-tests", "--fail-on-warn", "--twincast"])).unwrap();
        assert_eq!(
            c1,
            Command::All {
                repo: PathBuf::from("/tmp/demo"),
                skip_tests: true,
                fail_on_warn: true,
                twincast: true,
            }
        );

        let c2 = parse_args(&s(&["secrets", "--repo", "/tmp/demo"])).unwrap();
        assert_eq!(
            c2,
            Command::Secrets {
                repo: PathBuf::from("/tmp/demo"),
                fail_on_warn: false,
            }
        );

        let c3 = parse_args(&s(&["install-hooks", "--all-sibling-repos", "--global"])).unwrap();
        assert_eq!(
            c3,
            Command::InstallHooks(HookInstallOptions {
                repo: None,
                all_sibling_repos: true,
                global: true,
            })
        );

        assert_eq!(parse_args(&s(&["--help"])).unwrap(), Command::Help);
        assert_eq!(parse_args(&s(&["--version"])).unwrap(), Command::Version);
        assert!(parse_args(&s(&["bogus-cmd"])).is_err());
        assert!(parse_args(&s(&["all", "--repo"])).is_err());
    }

    #[test]
    fn clean_temp_repo_passes_builtin_checks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!("sec_verify_clean_{}", nanos));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join(".gitignore"), ".env\ntarget/\n").unwrap();
        fs::write(dir.join("src/app.js"), "console.log('clean');\n").unwrap();

        let r1 = checks::secrets::run(&dir, false);
        let r3 = checks::sast::run(&dir, false, false);
        let r4 = checks::config::run(&dir, true);

        assert_eq!(r1.status, CheckStatus::Pass);
        assert_eq!(r3.status, CheckStatus::Pass);
        assert_eq!(r4.status, CheckStatus::Pass);

        let _ = fs::remove_dir_all(&dir);
    }
}
