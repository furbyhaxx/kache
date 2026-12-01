//! Bounded reclamation and read-only preview for explicitly registered
//! disposable scratch directories.
//!
//! # Registration and safety contract
//!
//! Callers must only pass paths from host-level configuration (never project
//! configs or arbitrary directories named `scratch`), after verifying mount and
//! ownership at the coordinator/daemon boundary. This module re-verifies every
//! invariant locally before inspecting or removing anything:
//!
//! - `root` must be an absolute path to a real directory (never a symlink)
//!   owned by the calling effective UID (Unix), and must not be a Kache store
//!   (`index.db` / `blobs/`), Git repository (`.git`), or alternate compiler
//!   cache (`ccache.conf`).
//! - **Active-use lock protocol**: producers protect an in-use scratch file or
//!   directory by holding an advisory OS file lock (`flock` / `File::try_lock`)
//!   on the entry itself, on `<dir>/.kache-scratch.lock` (for directories), or
//!   on a sibling `<name>.lock` file. Reclamation acquires a non-blocking
//!   exclusive lock on those targets before re-checking idle age and removing;
//!   contended entries are skipped as pinned. Lock files (`*.lock` and
//!   `.kache-scratch.lock`) are never deleted as scratch payloads.
//! - **Full-subtree idle check**: a directory's own mtime is never sufficient
//!   evidence of idleness. Every file and subdirectory in the tree is walked
//!   with `symlink_metadata` (never following symlinks, bounded depth); any
//!   young or future-dated node blocks the whole tree, and any symlink, special
//!   file, foreign owner, unreadable node, or nested cache/checkout marker
//!   causes the tree to be refused rather than deleted.

use crate::store::{PressureEvictBatch, PressurePreview};
use anyhow::{Context, Result};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Explicit lock file inside a registered scratch subdirectory.
pub const SCRATCH_LOCK_FILE: &str = ".kache-scratch.lock";

/// Maximum directory nesting walked when verifying a scratch subtree's idle age.
const MAX_SCRATCH_DEPTH: usize = 64;

/// Maximum nodes inspected in a single scratch subdirectory before refusing it
/// as too deep/large to verify safely in one bounded pass.
const MAX_SCRATCH_SUBTREE_NODES: usize = 100_000;

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and always returns the process's effective UID.
    unsafe { libc::geteuid() }
}

#[cfg(unix)]
fn owned_by_current_user(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == current_euid()
}

#[cfg(not(unix))]
fn owned_by_current_user(_meta: &fs::Metadata) -> bool {
    true
}

fn is_control_lock_name(name: &str) -> bool {
    name == SCRATCH_LOCK_FILE || name.ends_with(".lock")
}

/// Refuse directories that look like a compiler cache or source checkout so an
/// alternate cache living under a scratch root is never treated as tier-1 scratch.
fn dir_has_protected_marker(dir: &Path) -> bool {
    let has_kache_store = fs::symlink_metadata(dir.join("index.db")).is_ok()
        && fs::symlink_metadata(dir.join("blobs")).is_ok();
    has_kache_store
        || fs::symlink_metadata(dir.join(".git")).is_ok()
        || fs::symlink_metadata(dir.join("ccache.conf")).is_ok()
}

fn validate_scratch_root(root: &Path) -> Result<bool> {
    if !root.is_absolute() {
        anyhow::bail!(
            "refusing non-absolute registered scratch root {}",
            root.display()
        );
    }
    let meta = match fs::symlink_metadata(root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting registered scratch root {}", root.display()));
        }
    };
    if !meta.file_type().is_dir() {
        anyhow::bail!(
            "refusing non-directory registered scratch root {}",
            root.display()
        );
    }
    if !owned_by_current_user(&meta) {
        anyhow::bail!(
            "refusing registered scratch root {} not owned by current user",
            root.display()
        );
    }
    if dir_has_protected_marker(root) {
        anyhow::bail!(
            "refusing registered scratch root {} containing protected cache or repository markers",
            root.display()
        );
    }
    Ok(true)
}

#[derive(Debug)]
enum LockCheck {
    Acquired(Vec<File>),
    Busy,
    Error,
}

fn open_nofollow_readonly(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    opts.open(path)
}

fn try_lock_path(path: &Path, optional: bool) -> Result<Option<File>, LockCheck> {
    let file = match open_nofollow_readonly(path) {
        Ok(file) => file,
        Err(err) if optional && err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(LockCheck::Error),
    };
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Err(LockCheck::Busy),
        Err(fs::TryLockError::Error(_)) => Err(LockCheck::Error),
    }
}

fn acquire_entry_locks(root: &Path, entry_path: &Path, name: &str, is_dir: bool) -> LockCheck {
    let mut guards = Vec::with_capacity(3);
    let sibling_lock = root.join(format!("{name}.lock"));
    match try_lock_path(&sibling_lock, true) {
        Ok(Some(f)) => guards.push(f),
        Ok(None) => {}
        Err(status) => return status,
    }
    if is_dir {
        let inner_lock = entry_path.join(SCRATCH_LOCK_FILE);
        match try_lock_path(&inner_lock, true) {
            Ok(Some(f)) => guards.push(f),
            Ok(None) => {}
            Err(status) => return status,
        }
    }
    // On Unix, `flock` works on read-only regular files and directory fds.
    // On Windows, directory handles cannot be locked via `File::open`, so only
    // file entries and explicit lock files are locked directly there.
    #[cfg(unix)]
    let lock_self = true;
    #[cfg(not(unix))]
    let lock_self = !is_dir;

    if lock_self {
        match try_lock_path(entry_path, false) {
            Ok(Some(f)) => guards.push(f),
            Ok(None) => {}
            Err(status) => return status,
        }
    }
    LockCheck::Acquired(guards)
}

#[derive(Debug, Clone, Copy)]
struct SubtreeSummary {
    newest_mtime: SystemTime,
    total_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
enum SubtreeInspect {
    Ok(SubtreeSummary),
    UnknownTime,
    Unsafe,
}

fn inspect_subtree(dir: &Path, root_meta: &fs::Metadata) -> SubtreeInspect {
    let Ok(mut newest_mtime) = root_meta.modified() else {
        return SubtreeInspect::UnknownTime;
    };
    if !owned_by_current_user(root_meta) || dir_has_protected_marker(dir) {
        return SubtreeInspect::Unsafe;
    }
    let mut total_bytes = 0u64;
    let mut visited = 1usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];

    while let Some((current, depth)) = stack.pop() {
        if depth > MAX_SCRATCH_DEPTH {
            return SubtreeInspect::Unsafe;
        }
        let Ok(entries) = fs::read_dir(&current) else {
            return SubtreeInspect::Unsafe;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                return SubtreeInspect::Unsafe;
            };
            visited += 1;
            if visited > MAX_SCRATCH_SUBTREE_NODES {
                return SubtreeInspect::Unsafe;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                return SubtreeInspect::Unsafe;
            };
            if !owned_by_current_user(&meta) {
                return SubtreeInspect::Unsafe;
            }
            let ft = meta.file_type();
            if ft.is_symlink() {
                return SubtreeInspect::Unsafe;
            }
            let Ok(mtime) = meta.modified() else {
                return SubtreeInspect::UnknownTime;
            };
            if mtime > newest_mtime {
                newest_mtime = mtime;
            }
            if ft.is_file() {
                total_bytes = total_bytes.saturating_add(meta.len());
            } else if ft.is_dir() {
                if dir_has_protected_marker(&path) {
                    return SubtreeInspect::Unsafe;
                }
                stack.push((path, depth + 1));
            } else {
                return SubtreeInspect::Unsafe;
            }
        }
    }

    SubtreeInspect::Ok(SubtreeSummary {
        newest_mtime,
        total_bytes,
    })
}

fn age_remaining(mtime: SystemTime, now: SystemTime, min_age: Duration) -> Option<Duration> {
    let age = now.duration_since(mtime).ok()?;
    Some(min_age.saturating_sub(age))
}

/// Remove stale, unheld entries directly inside an explicitly registered
/// disposable scratch root, bounded by `max_entries`.
///
/// Zero-length files and empty directories increment `removed_entries` even
/// when `removed_bytes` stays 0.
pub fn purge_registered_scratch_dir(
    root: &Path,
    min_age: Duration,
    max_entries: usize,
) -> Result<PressureEvictBatch> {
    if max_entries == 0 {
        return Ok(PressureEvictBatch {
            exhausted: false,
            ..Default::default()
        });
    }
    if !validate_scratch_root(root)? {
        return Ok(PressureEvictBatch {
            exhausted: true,
            ..Default::default()
        });
    }
    let entries = fs::read_dir(root)
        .with_context(|| format!("reading registered scratch root {}", root.display()))?;
    let now = SystemTime::now();
    let mut batch = PressureEvictBatch::default();
    let mut had_read_error = false;

    for entry_res in entries {
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(_) => {
                had_read_error = true;
                batch.skipped_errors += 1;
                continue;
            }
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            batch.skipped_errors += 1;
            continue;
        };
        if is_control_lock_name(name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !owned_by_current_user(&meta) {
            batch.skipped_errors += 1;
            continue;
        }
        let ft = meta.file_type();
        if ft.is_symlink() || (!ft.is_file() && !ft.is_dir()) {
            batch.skipped_errors += 1;
            continue;
        }

        if ft.is_file() {
            let Some(rem) = meta
                .modified()
                .ok()
                .and_then(|m| age_remaining(m, now, min_age))
            else {
                continue;
            };
            if !rem.is_zero() {
                continue;
            }
            if batch.removed_entries >= max_entries {
                batch.exhausted = false;
                return Ok(batch);
            }
            let _locks = match acquire_entry_locks(root, &path, name, false) {
                LockCheck::Acquired(guards) => guards,
                LockCheck::Busy => {
                    batch.skipped_pinned += 1;
                    continue;
                }
                LockCheck::Error => {
                    batch.skipped_errors += 1;
                    continue;
                }
            };
            // Re-verify mtime and ownership under lock to close TOCTOU writes.
            let Ok(locked_meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !locked_meta.file_type().is_file()
                || !owned_by_current_user(&locked_meta)
                || !locked_meta
                    .modified()
                    .ok()
                    .and_then(|m| age_remaining(m, SystemTime::now(), min_age))
                    .is_some_and(|r| r.is_zero())
            {
                batch.skipped_pinned += 1;
                continue;
            }
            let bytes = locked_meta.len();
            match fs::remove_file(&path) {
                Ok(()) => {
                    batch.removed_entries += 1;
                    batch.removed_bytes += bytes;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    batch.skipped_errors += 1;
                }
            }
        } else {
            let summary = match inspect_subtree(&path, &meta) {
                SubtreeInspect::Ok(summary) => summary,
                SubtreeInspect::UnknownTime => continue,
                SubtreeInspect::Unsafe => {
                    batch.skipped_errors += 1;
                    continue;
                }
            };
            let Some(rem) = age_remaining(summary.newest_mtime, now, min_age) else {
                continue;
            };
            if !rem.is_zero() {
                continue;
            }
            if batch.removed_entries >= max_entries {
                batch.exhausted = false;
                return Ok(batch);
            }
            let _locks = match acquire_entry_locks(root, &path, name, true) {
                LockCheck::Acquired(guards) => guards,
                LockCheck::Busy => {
                    batch.skipped_pinned += 1;
                    continue;
                }
                LockCheck::Error => {
                    batch.skipped_errors += 1;
                    continue;
                }
            };
            // Re-verify the entire subtree under lock before removing.
            let Ok(locked_meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let locked_summary = match inspect_subtree(&path, &locked_meta) {
                SubtreeInspect::Ok(s) => s,
                SubtreeInspect::UnknownTime => {
                    batch.skipped_pinned += 1;
                    continue;
                }
                SubtreeInspect::Unsafe => {
                    batch.skipped_errors += 1;
                    continue;
                }
            };
            if !age_remaining(locked_summary.newest_mtime, SystemTime::now(), min_age)
                .is_some_and(|r| r.is_zero())
            {
                batch.skipped_pinned += 1;
                continue;
            }
            match fs::remove_dir_all(&path) {
                Ok(()) => {
                    batch.removed_entries += 1;
                    batch.removed_bytes += locked_summary.total_bytes;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    batch.skipped_errors += 1;
                }
            }
        }
    }

    batch.exhausted = !had_read_error;
    Ok(batch)
}

/// Read-only preview of [`purge_registered_scratch_dir`]. Never deletes files,
/// creates lock files, or alters timestamps.
pub fn preview_registered_scratch_dir(root: &Path, min_age: Duration) -> Result<PressurePreview> {
    if !validate_scratch_root(root)? {
        return Ok(PressurePreview::default());
    }
    let entries = fs::read_dir(root)
        .with_context(|| format!("reading registered scratch root {}", root.display()))?;
    let now = SystemTime::now();
    let mut preview = PressurePreview::default();

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            preview.skipped_errors += 1;
            continue;
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            preview.skipped_errors += 1;
            continue;
        };
        if is_control_lock_name(name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !owned_by_current_user(&meta) {
            preview.skipped_errors += 1;
            continue;
        }
        let ft = meta.file_type();
        if ft.is_symlink() || (!ft.is_file() && !ft.is_dir()) {
            preview.skipped_errors += 1;
            continue;
        }

        let (mtime, bytes, is_dir) = if ft.is_file() {
            let Ok(mtime) = meta.modified() else {
                preview.skipped_young += 1;
                continue;
            };
            (mtime, meta.len(), false)
        } else {
            match inspect_subtree(&path, &meta) {
                SubtreeInspect::Ok(s) => (s.newest_mtime, s.total_bytes, true),
                SubtreeInspect::UnknownTime => {
                    preview.skipped_young += 1;
                    continue;
                }
                SubtreeInspect::Unsafe => {
                    preview.skipped_errors += 1;
                    continue;
                }
            }
        };

        match age_remaining(mtime, now, min_age) {
            Some(rem) if rem.is_zero() => match acquire_entry_locks(root, &path, name, is_dir) {
                LockCheck::Acquired(_guards) => {
                    preview.eligible_entries += 1;
                    preview.eligible_bytes += bytes;
                }
                LockCheck::Busy => {
                    preview.skipped_pinned += 1;
                }
                LockCheck::Error => {
                    preview.skipped_errors += 1;
                }
            },
            Some(rem) => {
                preview.skipped_young += 1;
                let secs = rem.as_secs().max(1);
                preview.next_eligible_in_secs = Some(
                    preview
                        .next_eligible_in_secs
                        .map_or(secs, |cur| cur.min(secs)),
                );
            }
            None => {
                preview.skipped_young += 1;
            }
        }
    }

    Ok(preview)
}

#[cfg(test)]
mod tests {
    use super::*;
    use filetime::{FileTime, set_file_mtime};

    fn set_age(path: &Path, age: Duration) {
        let ts = SystemTime::now()
            .checked_sub(age)
            .unwrap()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        set_file_mtime(path, FileTime::from_unix_time(ts, 0)).unwrap();
    }

    #[test]
    fn scratch_dir_does_not_trust_parent_mtime_when_child_is_fresh() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("scratch");
        let tree = root.join("job-1");
        let nested = tree.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let fresh_child = nested.join("active.o");
        fs::write(&fresh_child, b"fresh-output").unwrap();

        // Backdate parent and nested dir mtimes to 24h ago, leaving child fresh.
        set_age(&nested, Duration::from_secs(24 * 3600));
        set_age(&tree, Duration::from_secs(24 * 3600));

        let min_age = Duration::from_secs(12 * 3600);
        let preview = preview_registered_scratch_dir(&root, min_age).unwrap();
        assert_eq!(preview.eligible_entries, 0);
        assert_eq!(preview.skipped_young, 1);
        assert!(preview.next_eligible_in_secs.is_some());

        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 0);
        assert!(batch.exhausted);
        assert!(fresh_child.exists());

        // Age the child past 12h as well -> now eligible and purged.
        set_age(&fresh_child, Duration::from_secs(13 * 3600));
        set_age(&nested, Duration::from_secs(13 * 3600));
        set_age(&tree, Duration::from_secs(13 * 3600));

        let preview = preview_registered_scratch_dir(&root, min_age).unwrap();
        assert_eq!(preview.eligible_entries, 1);
        assert_eq!(preview.eligible_bytes, b"fresh-output".len() as u64);

        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 1);
        assert_eq!(batch.removed_bytes, b"fresh-output".len() as u64);
        assert!(batch.exhausted);
        assert!(!tree.exists());
    }

    #[test]
    fn scratch_respects_active_lock_and_distinguishes_zero_byte_removal() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("scratch");
        let locked_dir = root.join("locked-job");
        let zero_file = root.join("empty.tmp");
        fs::create_dir_all(&locked_dir).unwrap();
        let lock_path = locked_dir.join(SCRATCH_LOCK_FILE);
        let lock_file = File::create(&lock_path).unwrap();
        lock_file.try_lock().unwrap();
        fs::write(&zero_file, b"").unwrap();

        set_age(&lock_path, Duration::from_secs(24 * 3600));
        set_age(&locked_dir, Duration::from_secs(24 * 3600));
        set_age(&zero_file, Duration::from_secs(24 * 3600));

        let min_age = Duration::from_secs(12 * 3600);
        let preview = preview_registered_scratch_dir(&root, min_age).unwrap();
        assert_eq!(preview.eligible_entries, 1);
        assert_eq!(preview.eligible_bytes, 0);
        assert_eq!(preview.skipped_pinned, 1);

        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 1);
        assert_eq!(batch.removed_bytes, 0);
        assert_eq!(batch.skipped_pinned, 1);
        assert!(batch.exhausted);
        assert!(!zero_file.exists());
        assert!(locked_dir.exists());

        drop(lock_file);
        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 1);
        assert!(batch.exhausted);
        assert!(!locked_dir.exists());
    }

    #[test]
    fn scratch_refuses_nested_kache_store_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("scratch");
        let alt_cache = root.join("alt-kache");
        fs::create_dir_all(alt_cache.join("blobs")).unwrap();
        fs::write(alt_cache.join("index.db"), b"sqlite").unwrap();
        set_age(&alt_cache.join("index.db"), Duration::from_secs(24 * 3600));
        set_age(&alt_cache.join("blobs"), Duration::from_secs(24 * 3600));
        set_age(&alt_cache, Duration::from_secs(24 * 3600));

        let min_age = Duration::from_secs(12 * 3600);
        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 0);
        assert_eq!(batch.skipped_errors, 1);
        assert!(alt_cache.exists());

        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside");
            fs::create_dir_all(&outside).unwrap();
            let link = root.join("escape");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
            assert_eq!(batch.removed_entries, 0);
            assert!(outside.exists());
            assert!(fs::symlink_metadata(&link).is_ok());
        }
    }

    #[test]
    fn scratch_respects_max_entries_and_reports_non_exhausted() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("scratch");
        fs::create_dir_all(&root).unwrap();
        for i in 0..3 {
            let file = root.join(format!("old-{i}.bin"));
            fs::write(&file, b"abcd").unwrap();
            set_age(&file, Duration::from_secs(24 * 3600));
        }

        let min_age = Duration::from_secs(12 * 3600);
        let zero = purge_registered_scratch_dir(&root, min_age, 0).unwrap();
        assert_eq!(zero.removed_entries, 0);
        assert!(!zero.exhausted);

        let first = purge_registered_scratch_dir(&root, min_age, 2).unwrap();
        assert_eq!(first.removed_entries, 2);
        assert_eq!(first.removed_bytes, 8);
        assert!(!first.exhausted);

        let second = purge_registered_scratch_dir(&root, min_age, 2).unwrap();
        assert_eq!(second.removed_entries, 1);
        assert_eq!(second.removed_bytes, 4);
        assert!(second.exhausted);
    }
}
