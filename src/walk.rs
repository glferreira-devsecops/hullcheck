//! Read-only repository walker.
//!
//! It never writes, never follows symlinks, and never leaves the root. A size
//! cap keeps a committed bundle or lockfile from dominating the run.

use std::fs;
use std::path::{Path, PathBuf};

/// Directories we never descend into: dependencies, build output, VCS, caches.
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    ".next",
    ".nuxt",
    ".svelte-kit",
    "dist",
    "build",
    "out",
    "coverage",
    ".turbo",
    ".cache",
    "vendor",
    ".venv",
    "venv",
    ".terraform",
    "target",
];

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// A file worth scanning: its path on disk and its repo-relative path.
pub struct Entry {
    pub path: PathBuf,
    pub rel: String,
}

/// Why a file inside the tree could not be read as scannable text. Skill rules
/// use this to notice bytecode, archives, binaries, symlinks and oversized
/// files that text-only scanners silently skip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    Symlink,
    TooLarge,
    Binary,
    NonUtf8,
    Unreadable,
}

/// A file the walker saw but did not turn into a `TextFile`.
pub struct Skipped {
    pub rel: String,
    pub size: u64,
    pub reason: SkipReason,
}

/// Walk `root` and return the files worth scanning plus the entries that were
/// skipped before reading (symlinks), sorted by relative path.
pub fn walk_with_skipped(root: &Path) -> (Vec<Entry>, Vec<Skipped>) {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue, // unreadable dir: skip, do not abort the scan
        };
        for entry in entries.flatten() {
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            let path = entry.path();
            let rel = match path.strip_prefix(root) {
                Ok(r) => r.to_string_lossy().replace('\\', "/"),
                Err(_) => continue,
            };
            if ft.is_symlink() {
                // Never follow links out of the tree, but remember that the
                // skill ships one: a symlink can point at ~/.ssh or /etc.
                let size = fs::symlink_metadata(&path).map(|m| m.len()).unwrap_or(0);
                skipped.push(Skipped {
                    rel,
                    size,
                    reason: SkipReason::Symlink,
                });
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if ft.is_dir() {
                if SKIP_DIRS.contains(&name.as_ref()) {
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() {
                out.push(Entry { rel, path });
            }
        }
    }
    out.sort_by(|a, b| a.rel.cmp(&b.rel));
    skipped.sort_by(|a, b| a.rel.cmp(&b.rel));
    (out, skipped)
}

/// Walk `root` and return the files worth scanning, sorted by relative path so
/// output is deterministic across runs and platforms.
pub fn walk(root: &Path) -> Vec<Entry> {
    walk_with_skipped(root).0
}

/// Read a file as UTF-8 and explain why not when it is skipped.
pub fn read_text_detailed(path: &Path) -> Result<String, SkipReason> {
    let meta = fs::metadata(path).map_err(|_| SkipReason::Unreadable)?;
    if !meta.is_file() {
        return Err(SkipReason::Unreadable);
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(SkipReason::TooLarge);
    }
    let bytes = fs::read(path).map_err(|_| SkipReason::Unreadable)?;
    // Reject files with NUL bytes: those are binary, not source we can quote.
    if bytes.contains(&0) {
        return Err(SkipReason::Binary);
    }
    String::from_utf8(bytes).map_err(|_| SkipReason::NonUtf8)
}

/// Read a file as UTF-8, returning `None` when it is too large, binary, or
/// unreadable so a rule can skip it instead of failing the run.
pub fn read_text(path: &Path) -> Option<String> {
    read_text_detailed(path).ok()
}
