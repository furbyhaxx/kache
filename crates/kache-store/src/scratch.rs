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
//! - **Pinned, fd-relative operations (Unix)**: `root` is opened with
//!   `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, verified to be owned by
//!   the calling effective UID, and every child inspection and removal runs
//!   strictly fd-relative (`openat`, `fstatat(..., AT_SYMLINK_NOFOLLOW)`,
//!   `unlinkat`) on the same filesystem (`st_dev`), skipping nested mounts and
//!   symlinks and never following a renamed entry.
//! - **Protected markers**: `root` and every descendant directory must not be a
//!   Kache store (`index.db` + `blobs/`), Git repository (`.git`), or alternate
//!   compiler cache (`ccache.conf`).
//! - **Mandatory producer lock protocol**: an absent advisory lock is NOT proof
//!   that a user file is idle or disposable. Every disposable scratch entry
//!   must carry an explicit producer lock file owned by the current user on the
//!   same filesystem:
//!   - For a directory `<root>/<name>`: `<dir>/.kache-scratch.lock` or sibling
//!   - For a regular file `<root>/<name>`: sibling `<root>/<name>.lock`.
//!
//!   Entries without a producer lock file are treated as unmanaged/unleased
//!   user files and skipped (`skipped_pinned`). Producers hold an advisory OS
//!   lock (`File::try_lock`) on the lock file (and optionally the entry) while
//!   active; reclamation requires acquiring a non-blocking exclusive lock on
//!   the lock file(s) and entry before deletion. Lock files (`*.lock` and
//!   `.kache-scratch.lock`) are never deleted as scratch payloads.
//!   producer lock, all `(dev, ino)` identities in the entry/subtree are
//!   checked against `/proc/<pid>/{fd,cwd,map_files}` (excluding our own pinned
//!   and lock fds). Any live open handle, cwd, or mmap defers removal
//!   (`skipped_pinned`). Unreadable `/proc` fails closed.
//! - **Full-subtree idle check**: a directory's own mtime is never sufficient
//!   evidence of idleness. Every file and subdirectory in the tree is walked
//!   fd-relatively (bounded depth and node count); any young or future-dated
//!   node blocks the whole tree, and original `(dev, ino)` identities are
//!   re-verified immediately before every `unlinkat`.

use crate::filesystem::PathIdentity;
use crate::store::{PressureEvictBatch, PressurePreview};
use anyhow::Result;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// Explicit lock file inside a registered scratch subdirectory.
pub const SCRATCH_LOCK_FILE: &str = ".kache-scratch.lock";

/// Maximum directory nesting walked when verifying a scratch subtree's idle age.
const MAX_SCRATCH_DEPTH: usize = 64;

/// Maximum nodes inspected in a single scratch subdirectory before refusing it
/// as too deep/large to verify safely in one bounded pass.
const MAX_SCRATCH_SUBTREE_NODES: usize = 100_000;

fn is_control_lock_name(name: &str) -> bool {
    name == SCRATCH_LOCK_FILE || name.ends_with(".lock")
}

fn age_remaining(mtime: SystemTime, now: SystemTime, min_age: Duration) -> Option<Duration> {
    let age = now.duration_since(mtime).ok()?;
    Some(min_age.saturating_sub(age))
}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use crate::safe_dir::{EntryKind, PinnedDir, procfs_inodes_in_use};
    use std::collections::HashSet;
    use std::ffi::{CStr, CString};
    use std::fs::{self, File};
    use std::os::unix::io::AsRawFd;

    fn current_euid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and always returns the process's effective UID.
        unsafe { libc::geteuid() }
    }

    fn dir_has_protected_marker(dir: &PinnedDir) -> bool {
        let has_kache_store = dir.has_entry(c"index.db") && dir.has_entry(c"blobs");
        has_kache_store || dir.has_entry(c".git") || dir.has_entry(c"ccache.conf")
    }

    fn open_validated_root(root: &Path) -> Result<Option<PinnedDir>> {
        if !root.is_absolute() {
            anyhow::bail!(
                "refusing non-absolute registered scratch root {}",
                root.display()
            );
        }
        let Some(pinned) = PinnedDir::open_chain(root, &[])? else {
            return Ok(None);
        };
        if pinned.uid() != current_euid() {
            anyhow::bail!(
                "refusing registered scratch root {} not owned by current user",
                root.display()
            );
        }
        if dir_has_protected_marker(&pinned) {
            anyhow::bail!(
                "refusing registered scratch root {} containing protected cache or repository markers",
                root.display()
            );
        }
        Ok(Some(pinned))
    }

    enum LockCheck {
        Acquired(Vec<File>),
        /// Absent producer lock file or contended lock -> active/unleased, must skip.
        Pinned,
        Error,
    }

    fn try_lock_child_file(
        parent: &PinnedDir,
        name: &CStr,
        euid: u32,
    ) -> std::result::Result<Option<File>, LockCheck> {
        let st = match parent.fstatat_nofollow(name) {
            Ok(st) => st,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(LockCheck::Error),
        };
        if st.kind != EntryKind::File
            || st.uid != euid
            || st.identity.device != parent.identity().device
        {
            return Err(LockCheck::Error);
        }
        let file = parent
            .open_child_file_nofollow(name)
            .map_err(|_| LockCheck::Error)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(fs::TryLockError::WouldBlock) => Err(LockCheck::Pinned),
            Err(fs::TryLockError::Error(_)) => Err(LockCheck::Error),
        }
    }

    /// Require at least one explicit producer lock file (`<dir>/.kache-scratch.lock`
    /// or `<root>/<name>.lock`) to exist and be acquirable, plus lock the entry itself.
    fn acquire_entry_locks(
        root: &PinnedDir,
        entry_name: &CStr,
        entry_dir: Option<&PinnedDir>,
        name_str: &str,
        euid: u32,
    ) -> LockCheck {
        let mut guards = Vec::with_capacity(3);
        let mut has_producer_lock = false;

        if let Ok(sibling_c) = CString::new(format!("{name_str}.lock")) {
            match try_lock_child_file(root, &sibling_c, euid) {
                Ok(Some(f)) => {
                    has_producer_lock = true;
                    guards.push(f);
                }
                Ok(None) => {}
                Err(status) => return status,
            }
        }

        if let Some(dir) = entry_dir {
            match try_lock_child_file(dir, c".kache-scratch.lock", euid) {
                Ok(Some(f)) => {
                    has_producer_lock = true;
                    guards.push(f);
                }
                Ok(None) => {}
                Err(status) => return status,
            }
        }

        // Absent producer lock is NOT proof of idleness or disposability:
        // unmanaged/unleased user files are never silently deleted.
        if !has_producer_lock {
            return LockCheck::Pinned;
        }

        if let Some(dir) = entry_dir {
            match dir.try_lock() {
                Ok(()) => {}
                Err(fs::TryLockError::WouldBlock) => return LockCheck::Pinned,
                Err(fs::TryLockError::Error(_)) => return LockCheck::Error,
            }
        } else {
            match try_lock_child_file(root, entry_name, euid) {
                Ok(Some(f)) => guards.push(f),
                Ok(None) => return LockCheck::Error,
                Err(status) => return status,
            }
        }

        LockCheck::Acquired(guards)
    }

    struct SubtreeSummary {
        newest_mtime: SystemTime,
        total_bytes: u64,
        inodes: HashSet<PathIdentity>,
    }

    enum SubtreeInspect {
        Ok(SubtreeSummary),
        UnknownTime,
        Unsafe,
    }

    /// Walk a pinned directory subtree strictly fd-relatively (`openat` /
    /// `fstatat(..., AT_SYMLINK_NOFOLLOW)`), refusing symlinks, nested mounts,
    /// foreign owners, special files, and protected markers.
    fn inspect_subtree_pinned(root_dir: &PinnedDir, euid: u32) -> SubtreeInspect {
        let Some(mut newest_mtime) = root_dir.modified() else {
            return SubtreeInspect::UnknownTime;
        };
        if root_dir.uid() != euid || dir_has_protected_marker(root_dir) {
            return SubtreeInspect::Unsafe;
        }
        let expected_dev = root_dir.identity().device;
        let mut total_bytes = 0u64;
        let mut visited = 1usize;
        let mut inodes = HashSet::new();
        inodes.insert(root_dir.identity());

        let mut stack: Vec<(Option<PinnedDir>, usize)> = vec![(None, 0)];
        while let Some((owned_dir, depth)) = stack.pop() {
            if depth > MAX_SCRATCH_DEPTH {
                return SubtreeInspect::Unsafe;
            }
            let current = owned_dir.as_ref().unwrap_or(root_dir);
            let Ok(names) = current.read_dir_names() else {
                return SubtreeInspect::Unsafe;
            };
            for name in names {
                visited += 1;
                if visited > MAX_SCRATCH_SUBTREE_NODES {
                    return SubtreeInspect::Unsafe;
                }
                let Ok(st) = current.fstatat_nofollow(&name) else {
                    return SubtreeInspect::Unsafe;
                };
                if st.uid != euid || st.identity.device != expected_dev {
                    return SubtreeInspect::Unsafe;
                }
                let Some(mtime) = st.modified else {
                    return SubtreeInspect::UnknownTime;
                };
                if mtime > newest_mtime {
                    newest_mtime = mtime;
                }
                inodes.insert(st.identity);
                match st.kind {
                    EntryKind::File => {
                        total_bytes = total_bytes.saturating_add(st.size);
                    }
                    EntryKind::Dir => {
                        let Ok(Some(child_dir)) = current.open_child_dir(&name) else {
                            return SubtreeInspect::Unsafe;
                        };
                        if child_dir.identity() != st.identity
                            || child_dir.uid() != euid
                            || dir_has_protected_marker(&child_dir)
                        {
                            return SubtreeInspect::Unsafe;
                        }
                        stack.push((Some(child_dir), depth + 1));
                    }
                    EntryKind::Symlink | EntryKind::Other => {
                        return SubtreeInspect::Unsafe;
                    }
                }
            }
        }

        SubtreeInspect::Ok(SubtreeSummary {
            newest_mtime,
            total_bytes,
            inodes,
        })
    }

    /// Recursively delete the contents of a pinned directory strictly
    /// fd-relatively (`unlinkat`), verifying every entry's `(dev, ino)` is in
    /// `allowed_inodes` and refusing symlinks or nested mounts.
    fn clear_pinned_subtree(
        dir: &PinnedDir,
        allowed_inodes: &HashSet<PathIdentity>,
        euid: u32,
        depth: usize,
    ) -> Result<bool> {
        if depth > MAX_SCRATCH_DEPTH {
            return Ok(false);
        }
        let names = dir.read_dir_names()?;
        let mut all_ok = true;
        for name in names {
            let st = match dir.fstatat_nofollow(&name) {
                Ok(st) => st,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    all_ok = false;
                    continue;
                }
            };
            if st.uid != euid
                || st.identity.device != dir.identity().device
                || !allowed_inodes.contains(&st.identity)
            {
                all_ok = false;
                continue;
            }
            match st.kind {
                EntryKind::File => {
                    if !dir.unlink_file_checked(&name, st.identity)? {
                        all_ok = false;
                    }
                }
                EntryKind::Dir => {
                    let Some(child) = dir.open_child_dir(&name)? else {
                        continue;
                    };
                    if child.identity() != st.identity {
                        all_ok = false;
                        continue;
                    }
                    let cleared = clear_pinned_subtree(&child, allowed_inodes, euid, depth + 1)?;
                    drop(child);
                    if !cleared || !dir.remove_empty_dir_checked(&name, st.identity)? {
                        all_ok = false;
                    }
                }
                EntryKind::Symlink | EntryKind::Other => {
                    all_ok = false;
                }
            }
        }
        Ok(all_ok)
    }

    pub(super) fn purge(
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
        let Some(pinned_root) = open_validated_root(root)? else {
            return Ok(PressureEvictBatch {
                exhausted: true,
                ..Default::default()
            });
        };
        let euid = current_euid();
        let names = pinned_root.read_dir_names()?;
        let now = SystemTime::now();
        let mut batch = PressureEvictBatch::default();

        for c_name in names {
            let Ok(name) = c_name.to_str() else {
                batch.skipped_errors += 1;
                continue;
            };
            if is_control_lock_name(name) {
                continue;
            }
            let st = match pinned_root.fstatat_nofollow(&c_name) {
                Ok(st) => st,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    batch.skipped_errors += 1;
                    continue;
                }
            };
            if st.uid != euid || st.identity.device != pinned_root.identity().device {
                batch.skipped_errors += 1;
                continue;
            }

            match st.kind {
                EntryKind::File => {
                    let Some(rem) = st.modified.and_then(|m| age_remaining(m, now, min_age)) else {
                        continue;
                    };
                    if !rem.is_zero() {
                        continue;
                    }
                    if batch.removed_entries >= max_entries {
                        batch.exhausted = false;
                        return Ok(batch);
                    }
                    let locks = match acquire_entry_locks(&pinned_root, &c_name, None, name, euid) {
                        LockCheck::Acquired(guards) => guards,
                        LockCheck::Pinned => {
                            batch.skipped_pinned += 1;
                            continue;
                        }
                        LockCheck::Error => {
                            batch.skipped_errors += 1;
                            continue;
                        }
                    };
                    let mut exclude_fds: Vec<_> = locks.iter().map(AsRawFd::as_raw_fd).collect();
                    exclude_fds.push(pinned_root.raw_fd());
                    let targets: HashSet<_> = [st.identity].into_iter().collect();
                    match procfs_inodes_in_use(&targets, &exclude_fds) {
                        Ok(in_use) if !in_use.is_empty() => {
                            batch.skipped_pinned += 1;
                            continue;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            batch.skipped_errors += 1;
                            batch.exhausted = false;
                            continue;
                        }
                    }
                    // Re-verify identity and idle age under lock before fd-relative unlink.
                    let Ok(re_st) = pinned_root.fstatat_nofollow(&c_name) else {
                        continue;
                    };
                    if re_st.kind != EntryKind::File
                        || re_st.identity != st.identity
                        || re_st.uid != euid
                        || !re_st
                            .modified
                            .and_then(|m| age_remaining(m, SystemTime::now(), min_age))
                            .is_some_and(|r| r.is_zero())
                    {
                        batch.skipped_pinned += 1;
                        continue;
                    }
                    let bytes = re_st.size;
                    match pinned_root.unlink_file_checked(&c_name, st.identity) {
                        Ok(true) => {
                            batch.removed_entries += 1;
                            batch.removed_bytes += bytes;
                        }
                        Ok(false) => {}
                        Err(_) => batch.skipped_errors += 1,
                    }
                }
                EntryKind::Dir => {
                    let child_dir = match pinned_root.open_child_dir(&c_name) {
                        Ok(Some(d)) => d,
                        Ok(None) => continue,
                        Err(_) => {
                            batch.skipped_errors += 1;
                            continue;
                        }
                    };
                    if child_dir.identity() != st.identity {
                        batch.skipped_errors += 1;
                        continue;
                    }
                    let summary = match inspect_subtree_pinned(&child_dir, euid) {
                        SubtreeInspect::Ok(s) => s,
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
                    let locks = match acquire_entry_locks(
                        &pinned_root,
                        &c_name,
                        Some(&child_dir),
                        name,
                        euid,
                    ) {
                        LockCheck::Acquired(guards) => guards,
                        LockCheck::Pinned => {
                            batch.skipped_pinned += 1;
                            continue;
                        }
                        LockCheck::Error => {
                            batch.skipped_errors += 1;
                            continue;
                        }
                    };
                    let locked_summary = match inspect_subtree_pinned(&child_dir, euid) {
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
                    let mut exclude_fds: Vec<_> = locks.iter().map(AsRawFd::as_raw_fd).collect();
                    exclude_fds.push(pinned_root.raw_fd());
                    exclude_fds.push(child_dir.raw_fd());
                    match procfs_inodes_in_use(&locked_summary.inodes, &exclude_fds) {
                        Ok(in_use) if !in_use.is_empty() => {
                            batch.skipped_pinned += 1;
                            continue;
                        }
                        Ok(_) => {}
                        Err(_) => {
                            batch.skipped_errors += 1;
                            batch.exhausted = false;
                            continue;
                        }
                    }
                    let cleared =
                        clear_pinned_subtree(&child_dir, &locked_summary.inodes, euid, 0)?;
                    drop(child_dir);
                    if cleared && pinned_root.remove_empty_dir_checked(&c_name, st.identity)? {
                        batch.removed_entries += 1;
                        batch.removed_bytes += locked_summary.total_bytes;
                    } else {
                        batch.skipped_errors += 1;
                    }
                }
                EntryKind::Symlink | EntryKind::Other => {
                    batch.skipped_errors += 1;
                }
            }
        }

        batch.exhausted = true;
        Ok(batch)
    }

    pub(super) fn preview(root: &Path, min_age: Duration) -> Result<PressurePreview> {
        let Some(pinned_root) = open_validated_root(root)? else {
            return Ok(PressurePreview::default());
        };
        let euid = current_euid();
        let names = pinned_root.read_dir_names()?;
        let now = SystemTime::now();
        let mut preview = PressurePreview::default();

        for c_name in names {
            let Ok(name) = c_name.to_str() else {
                preview.skipped_errors += 1;
                continue;
            };
            if is_control_lock_name(name) {
                continue;
            }
            let st = match pinned_root.fstatat_nofollow(&c_name) {
                Ok(st) => st,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    preview.skipped_errors += 1;
                    continue;
                }
            };
            if st.uid != euid || st.identity.device != pinned_root.identity().device {
                preview.skipped_errors += 1;
                continue;
            }

            match st.kind {
                EntryKind::File => {
                    let Some(mtime) = st.modified else {
                        preview.skipped_young += 1;
                        continue;
                    };
                    match age_remaining(mtime, now, min_age) {
                        Some(rem) if rem.is_zero() => {
                            let locks = match acquire_entry_locks(
                                &pinned_root,
                                &c_name,
                                None,
                                name,
                                euid,
                            ) {
                                LockCheck::Acquired(guards) => guards,
                                LockCheck::Pinned => {
                                    preview.skipped_pinned += 1;
                                    continue;
                                }
                                LockCheck::Error => {
                                    preview.skipped_errors += 1;
                                    continue;
                                }
                            };
                            let mut exclude_fds: Vec<_> =
                                locks.iter().map(AsRawFd::as_raw_fd).collect();
                            exclude_fds.push(pinned_root.raw_fd());
                            let targets: HashSet<_> = [st.identity].into_iter().collect();
                            match procfs_inodes_in_use(&targets, &exclude_fds) {
                                Ok(in_use) if !in_use.is_empty() => preview.skipped_pinned += 1,
                                Ok(_) => {
                                    preview.eligible_entries += 1;
                                    preview.eligible_bytes += st.size;
                                }
                                Err(_) => preview.skipped_errors += 1,
                            }
                        }
                        Some(rem) => {
                            preview.skipped_young += 1;
                            let secs = rem.as_secs().max(1);
                            preview.next_eligible_in_secs = Some(
                                preview
                                    .next_eligible_in_secs
                                    .map_or(secs, |cur| cur.min(secs)),
                            );
                        }
                        None => preview.skipped_young += 1,
                    }
                }
                EntryKind::Dir => {
                    let child_dir = match pinned_root.open_child_dir(&c_name) {
                        Ok(Some(d)) => d,
                        Ok(None) => continue,
                        Err(_) => {
                            preview.skipped_errors += 1;
                            continue;
                        }
                    };
                    let summary = match inspect_subtree_pinned(&child_dir, euid) {
                        SubtreeInspect::Ok(s) => s,
                        SubtreeInspect::UnknownTime => {
                            preview.skipped_young += 1;
                            continue;
                        }
                        SubtreeInspect::Unsafe => {
                            preview.skipped_errors += 1;
                            continue;
                        }
                    };
                    match age_remaining(summary.newest_mtime, now, min_age) {
                        Some(rem) if rem.is_zero() => {
                            let locks = match acquire_entry_locks(
                                &pinned_root,
                                &c_name,
                                Some(&child_dir),
                                name,
                                euid,
                            ) {
                                LockCheck::Acquired(guards) => guards,
                                LockCheck::Pinned => {
                                    preview.skipped_pinned += 1;
                                    continue;
                                }
                                LockCheck::Error => {
                                    preview.skipped_errors += 1;
                                    continue;
                                }
                            };
                            let mut exclude_fds: Vec<_> =
                                locks.iter().map(AsRawFd::as_raw_fd).collect();
                            exclude_fds.push(pinned_root.raw_fd());
                            exclude_fds.push(child_dir.raw_fd());
                            match procfs_inodes_in_use(&summary.inodes, &exclude_fds) {
                                Ok(in_use) if !in_use.is_empty() => preview.skipped_pinned += 1,
                                Ok(_) => {
                                    preview.eligible_entries += 1;
                                    preview.eligible_bytes += summary.total_bytes;
                                }
                                Err(_) => preview.skipped_errors += 1,
                            }
                        }
                        Some(rem) => {
                            preview.skipped_young += 1;
                            let secs = rem.as_secs().max(1);
                            preview.next_eligible_in_secs = Some(
                                preview
                                    .next_eligible_in_secs
                                    .map_or(secs, |cur| cur.min(secs)),
                            );
                        }
                        None => preview.skipped_young += 1,
                    }
                }
                EntryKind::Symlink | EntryKind::Other => {
                    preview.skipped_errors += 1;
                }
            }
        }

        Ok(preview)
    }
}

/// Remove stale, explicitly lock-protocol-enrolled entries inside a registered
/// disposable scratch root, bounded by `max_entries`.
///
/// Zero-length files and empty directories increment `removed_entries` even
/// when `removed_bytes` stays 0.
pub fn purge_registered_scratch_dir(
    root: &Path,
    min_age: Duration,
    max_entries: usize,
) -> Result<PressureEvictBatch> {
    #[cfg(unix)]
    {
        unix_impl::purge(root, min_age, max_entries)
    }
    #[cfg(not(unix))]
    {
        let _ = (root, min_age, max_entries);
        anyhow::bail!("registered scratch reclamation requires Unix fd-relative operations")
    }
}

/// Read-only preview of [`purge_registered_scratch_dir`]. Never deletes files,
/// creates lock files, or alters timestamps.
pub fn preview_registered_scratch_dir(root: &Path, min_age: Duration) -> Result<PressurePreview> {
    #[cfg(unix)]
    {
        unix_impl::preview(root, min_age)
    }
    #[cfg(not(unix))]
    {
        let _ = (root, min_age);
        anyhow::bail!("registered scratch preview requires Unix fd-relative operations")
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use filetime::{FileTime, set_file_mtime};
    use std::fs::{self, File};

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
    fn scratch_refuses_unmanaged_user_files_without_producer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("scratch");
        let unleased_dir = root.join("user-work");
        let unleased_file = root.join("notes.txt");
        fs::create_dir_all(&unleased_dir).unwrap();
        fs::write(unleased_dir.join("a.txt"), b"keep").unwrap();
        fs::write(&unleased_file, b"keep-too").unwrap();

        let old = Duration::from_secs(24 * 3600);
        set_age(&unleased_dir.join("a.txt"), old);
        set_age(&unleased_dir, old);
        set_age(&unleased_file, old);

        let min_age = Duration::from_secs(12 * 3600);
        let preview = preview_registered_scratch_dir(&root, min_age).unwrap();
        assert_eq!(preview.eligible_entries, 0);
        assert_eq!(preview.skipped_pinned, 2);

        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 0);
        assert_eq!(batch.skipped_pinned, 2);
        assert!(batch.exhausted);
        assert!(unleased_dir.exists());
        assert!(unleased_file.exists());
    }

    #[test]
    fn scratch_dir_does_not_trust_parent_mtime_when_child_is_fresh() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("scratch");
        let tree = root.join("job-1");
        let nested = tree.join("sub");
        fs::create_dir_all(&nested).unwrap();
        let lock_path = tree.join(SCRATCH_LOCK_FILE);
        fs::write(&lock_path, b"").unwrap();
        let fresh_child = nested.join("active.o");
        fs::write(&fresh_child, b"fresh-output").unwrap();

        set_age(&lock_path, Duration::from_secs(24 * 3600));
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
        let zero_lock = root.join("empty.tmp.lock");
        fs::create_dir_all(&locked_dir).unwrap();
        let lock_path = locked_dir.join(SCRATCH_LOCK_FILE);
        let lock_file = File::create(&lock_path).unwrap();
        lock_file.try_lock().unwrap();
        fs::write(&zero_file, b"").unwrap();
        fs::write(&zero_lock, b"").unwrap();

        let old = Duration::from_secs(24 * 3600);
        set_age(&lock_path, old);
        set_age(&locked_dir, old);
        set_age(&zero_file, old);
        set_age(&zero_lock, old);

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

    #[cfg(target_os = "linux")]
    #[test]
    fn scratch_defers_entry_with_open_fd_even_when_lock_is_unheld() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("scratch");
        let tree = root.join("job-open");
        fs::create_dir_all(&tree).unwrap();
        let lock_path = tree.join(SCRATCH_LOCK_FILE);
        let data_path = tree.join("blob.bin");
        fs::write(&lock_path, b"").unwrap();
        fs::write(&data_path, b"in-use-data").unwrap();

        let old = Duration::from_secs(24 * 3600);
        set_age(&lock_path, old);
        set_age(&data_path, old);
        set_age(&tree, old);

        let open_handle = File::open(&data_path).unwrap();
        let min_age = Duration::from_secs(12 * 3600);

        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 0);
        assert_eq!(batch.skipped_pinned, 1);
        assert!(data_path.exists());

        drop(open_handle);
        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 1);
        assert_eq!(batch.removed_bytes, b"in-use-data".len() as u64);
        assert!(!tree.exists());
    }

    #[test]
    fn scratch_refuses_nested_kache_store_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("scratch");
        let alt_cache = root.join("alt-kache");
        fs::create_dir_all(alt_cache.join("blobs")).unwrap();
        fs::write(alt_cache.join("index.db"), b"sqlite").unwrap();
        fs::write(alt_cache.join(SCRATCH_LOCK_FILE), b"").unwrap();
        let old = Duration::from_secs(24 * 3600);
        set_age(&alt_cache.join("index.db"), old);
        set_age(&alt_cache.join("blobs"), old);
        set_age(&alt_cache.join(SCRATCH_LOCK_FILE), old);
        set_age(&alt_cache, old);

        let min_age = Duration::from_secs(12 * 3600);
        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 0);
        assert_eq!(batch.skipped_errors, 1);
        assert!(alt_cache.exists());

        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let link = root.join("escape");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let batch = purge_registered_scratch_dir(&root, min_age, 16).unwrap();
        assert_eq!(batch.removed_entries, 0);
        assert!(outside.exists());
        assert!(fs::symlink_metadata(&link).is_ok());
    }

    #[test]
    fn scratch_respects_max_entries_and_reports_non_exhausted() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("scratch");
        fs::create_dir_all(&root).unwrap();
        for i in 0..3 {
            let file = root.join(format!("old-{i}.bin"));
            let lock = root.join(format!("old-{i}.bin.lock"));
            fs::write(&file, b"abcd").unwrap();
            fs::write(&lock, b"").unwrap();
            set_age(&file, Duration::from_secs(24 * 3600));
            set_age(&lock, Duration::from_secs(24 * 3600));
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
