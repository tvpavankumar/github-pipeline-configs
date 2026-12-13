//! Cross-OS recursive filesystem walker and text-reading utilities.
//!
//! Rust concept: `&Path` is an unsized borrowed path slice (like `&str`), while
//! `PathBuf` is an owned heap-allocated path (like `String`). Accepting `&Path`
//! in function signatures lets callers pass `&PathBuf`, `&Path`, or `Path::new(...)`
//! without cloning.

use std::fs;
use std::path::{Path, PathBuf};

/// Maximum file size (2 MiB) read into memory for text/pattern scanning.
const MAX_TEXT_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Directory names skipped during recursive traversal on all operating systems.
const EXCLUDED_DIRS: &[&str] = &[
    ".git",
    ".gradle",
    "build",
    "target",
    "node_modules",
    ".idea",
    ".vscode",
    ".kotlin",
    "__pycache__",
    ".next",
    ".venv",
    "venv",
    ".build",
    "Pods",
    "DerivedData",
    "dist",
    "out",
    ".terraform",
];

/// Binary file extensions skipped when scanning text content.
const BINARY_EXTENSIONS: &[&str] = &[
    "jar", "apk", "aab", "ipa", "exe", "dll", "png", "jpg", "jpeg", "ico", "zip", "pdf", "webp",
    "gif", "aar", "war", "so", "dylib", "class", "dex", "o", "a", "lib", "woff", "woff2", "ttf",
    "otf", "eot", "mp4", "mov", "avi", "mkv", "mp3", "wav", "ogg", "flac", "sqlite", "db", "bin",
    "dat", "pyc", "pyo", "gz", "tar", "7z", "rar", "bmp",
];

/// Returns `true` if a directory name should never be descended into.
pub fn is_excluded_dir(name: &str) -> bool {
    EXCLUDED_DIRS.contains(&name)
}

/// Returns `true` if the path's extension matches a known binary format.
pub fn is_binary_extension(path: &Path) -> bool {
    // Rust concept: `and_then` chains `Option` values without nested `if let`.
    let ext = match path.extension().and_then(|e| e.to_str()) {
        Some(e) => e.to_ascii_lowercase(),
        None => return false,
    };
    BINARY_EXTENSIONS.contains(&ext.as_str())
}

/// Recursively collects files under `root`, skipping excluded directories and symlinks.
///
/// When `skip_binaries` is `true`, files matching `BINARY_EXTENSIONS` are omitted.
/// Results are sorted for deterministic output across filesystems and OSes.
pub fn collect_files(root: &Path, skip_binaries: bool) -> Vec<PathBuf> {
    let mut results = Vec::new();
    // Rust concept: An explicit `Vec<PathBuf>` stack gives us iterative DFS,
    // preventing stack overflow on deeply nested directory trees.
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(_) => continue,
        };

        for entry in entries.flatten() {
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };

            // Avoid following symlinks so cyclic links can never hang the scanner.
            if file_type.is_symlink() {
                continue;
            }

            let path = entry.path();
            if file_type.is_dir() {
                let dir_name = entry.file_name();
                if let Some(name_str) = dir_name.to_str() {
                    if is_excluded_dir(name_str) {
                        continue;
                    }
                }
                stack.push(path);
            } else if file_type.is_file() {
                if skip_binaries && is_binary_extension(&path) {
                    continue;
                }
                results.push(path);
            }
        }
    }

    results.sort();
    results
}

/// Reads a file as UTF-8 (lossily replacing invalid sequences), skipping empty,
/// oversized (> 2 MiB), or NUL-containing binary files.
pub fn read_text_lossy(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() == 0 || meta.len() > MAX_TEXT_FILE_BYTES {
        return None;
    }

    let bytes = fs::read(path).ok()?;
    // Presence of a NUL byte in the first 8 KiB is a reliable binary-file heuristic.
    let sample_len = bytes.len().min(8192);
    if bytes[..sample_len].contains(&0) {
        return None;
    }

    // Rust concept: `String::from_utf8_lossy` returns a `Cow<str>` (Clone-on-Write).
    // Calling `.into_owned()` allocates a `String` only when needed.
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Converts `path` into a POSIX-style (`/`-separated) path relative to `root`.
pub fn rel_posix(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("sec_verify_fs_{}_{}", label, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn collect_files_skips_excluded_dirs_and_binaries() {
        let root = make_temp_dir("walk");
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();

        fs::write(root.join("src/main.rs"), "fn main() {}").unwrap();
        fs::write(root.join("src/logo.png"), [0x89, 0x50, 0x4E, 0x47]).unwrap();
        fs::write(root.join("node_modules/pkg/index.js"), "console.log(1);").unwrap();
        fs::write(root.join("target/debug/out.txt"), "build artifact").unwrap();

        let text_files = collect_files(&root, true);
        let rels: Vec<String> = text_files.iter().map(|p| rel_posix(&root, p)).collect();
        assert_eq!(rels, vec!["src/main.rs".to_string()]);

        let all_files = collect_files(&root, false);
        let all_rels: Vec<String> = all_files.iter().map(|p| rel_posix(&root, p)).collect();
        assert_eq!(
            all_rels,
            vec!["src/logo.png".to_string(), "src/main.rs".to_string()]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn read_text_lossy_skips_nul_binary_files() {
        let root = make_temp_dir("nul");
        let bin_file = root.join("data.custom");
        let txt_file = root.join("hello.txt");
        fs::write(&bin_file, b"abc\0def").unwrap();
        fs::write(&txt_file, "hello world\n").unwrap();

        assert!(read_text_lossy(&bin_file).is_none());
        assert_eq!(read_text_lossy(&txt_file).as_deref(), Some("hello world\n"));

        let _ = fs::remove_dir_all(&root);
    }
}
