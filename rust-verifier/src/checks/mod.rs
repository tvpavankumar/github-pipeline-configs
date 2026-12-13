//! Security, compliance, configuration, and unit-test verification modules.
//!
//! Rust concept: A `mod.rs` file inside a folder (`src/checks/`) acts as the
//! module root for that namespace and re-exports child modules (`pub mod ...`).

pub mod config;
pub mod deps;
pub mod sast;
pub mod secrets;
pub mod tests_run;

use std::fs;
use std::path::Path;

/// Auto-detects whether `repo_path` belongs to the TwinCast mirroring ecosystem
/// (strictly GMS-free, LAN-only, store-compliant apps).
pub fn is_twincast_repo(repo_path: &Path) -> bool {
    if let Some(name) = repo_path.file_name().and_then(|n| n.to_str()) {
        if contains_twincast_marker(name) {
            return true;
        }
    }

    let git_config = repo_path.join(".git").join("config");
    if let Ok(contents) = fs::read_to_string(git_config) {
        if contains_twincast_marker(&contents) {
            return true;
        }
    }

    false
}

fn contains_twincast_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("twincast")
        || lower.contains("mirror_sender")
        || lower.contains("mirror_receiver")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn detects_twincast_repo_by_folder_name() {
        assert!(is_twincast_repo(&PathBuf::from("android_mirror_sender")));
        assert!(is_twincast_repo(&PathBuf::from("TwinCast-Receiver")));
        assert!(!is_twincast_repo(&PathBuf::from("generic-web-app")));
    }
}
