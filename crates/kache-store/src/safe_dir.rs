//! Pinned, fd-relative directory traversal and Linux procfs active-use checks.
//!
//! All directory operations avoid path-based resolution under shared or
//! group-writable parents: each directory component is opened with
//! `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, validated to stay on the
//! same filesystem (`st_dev`, refusing nested mounts), and all child stats,
//! opens, and unlinks run strictly fd-relative (`fstatat`, `openat`,
//! `unlinkat`) after re-verifying original `(dev, ino)` identity.

use crate::filesystem::PathIdentity;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// File type reported by `fstatat(..., AT_SYMLINK_NOFOLLOW)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// Non-following metadata for one directory entry obtained fd-relatively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryStat {
    pub identity: PathIdentity,
    pub uid: u32,
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub kind: EntryKind,
}

#[cfg(unix)]
fn stat_to_entry(st: &libc::stat) -> EntryStat {
    let kind = match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => EntryKind::File,
        libc::S_IFDIR => EntryKind::Dir,
        libc::S_IFLNK => EntryKind::Symlink,
        _ => EntryKind::Other,
    };
    let modified = if st.st_mtime >= 0 {
        let secs = st.st_mtime as u64;
        let nsecs = st.st_mtime_nsec.clamp(0, 999_999_999) as u32;
        UNIX_EPOCH.checked_add(Duration::new(secs, nsecs))
    } else {
        None
    };
    EntryStat {
        // `dev_t`/`ino_t` widths vary across Unix targets (e.g. macOS `i32` vs Linux `u64`).
        #[allow(clippy::unnecessary_cast)]
        identity: PathIdentity {
            device: st.st_dev as u64,
            inode: st.st_ino as u64,
        },
        uid: st.st_uid,
        size: st.st_size.max(0) as u64,
        modified,
        kind,
    }
}

#[cfg(unix)]
fn path_to_cstring(path: &Path) -> Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path contains interior NUL: {}", path.display()))
}

#[cfg(unix)]
fn fstat_fd(fd: std::os::unix::io::RawFd) -> std::io::Result<EntryStat> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `fd` is a valid open descriptor and `st` points to writable `stat` storage.
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    Ok(stat_to_entry(&st))
}

/// An open directory pinned by file descriptor and `(dev, ino)` identity.
#[cfg(unix)]
#[derive(Debug)]
pub struct PinnedDir {
    file: File,
    stat: EntryStat,
}

#[cfg(unix)]
impl PinnedDir {
    /// Open `root` with `O_DIRECTORY | O_NOFOLLOW`, then descend each relative
    /// component in `subcomponents` via `openat(..., O_DIRECTORY | O_NOFOLLOW)`
    /// while verifying every hop stays on the same `st_dev` (no nested mounts).
    ///
    /// Returns `Ok(None)` if `root` or any subcomponent does not exist.
    /// Returns `Err` if any component is a symlink, non-directory, or mount
    /// boundary crossing.
    pub fn open_chain(root: &Path, subcomponents: &[&str]) -> Result<Option<Self>> {
        use std::os::unix::io::FromRawFd;

        let c_root = path_to_cstring(root)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `c_root` is a valid NUL-terminated path string.
        let fd = unsafe { libc::open(c_root.as_ptr(), flags) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err).with_context(|| format!("opening directory {}", root.display()));
        }
        // SAFETY: `fd` was just returned by `open` and is uniquely owned here.
        let file = unsafe { File::from_raw_fd(fd) };
        let stat = fstat_fd(fd).with_context(|| format!("fstat directory {}", root.display()))?;
        if stat.kind != EntryKind::Dir {
            anyhow::bail!("refusing non-directory {}", root.display());
        }
        let mut current = Self { file, stat };
        for comp in subcomponents {
            let c_comp = CString::new(*comp)
                .with_context(|| format!("invalid directory component {comp:?}"))?;
            let Some(next) = current
                .open_child_dir(&c_comp)
                .with_context(|| format!("descending into {comp} under {}", root.display()))?
            else {
                return Ok(None);
            };
            current = next;
        }
        Ok(Some(current))
    }

    /// Open a direct child directory without following symlinks and refusing
    /// mount crossings (`st_dev != self.device`).
    pub fn open_child_dir(&self, name: &CStr) -> Result<Option<Self>> {
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `self.file` is an open directory fd and `name` is NUL-terminated.
        let fd = unsafe { libc::openat(self.file.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err).with_context(|| format!("openat child dir {:?}", name));
        }
        // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
        let file = unsafe { File::from_raw_fd(fd) };
        let stat = fstat_fd(fd).with_context(|| format!("fstat child dir {:?}", name))?;
        if stat.kind != EntryKind::Dir {
            anyhow::bail!("child {:?} is not a directory", name);
        }
        if stat.identity.device != self.stat.identity.device {
            anyhow::bail!(
                "refusing nested mount at {:?} (dev {} != {})",
                name,
                stat.identity.device,
                self.stat.identity.device
            );
        }
        Ok(Some(Self { file, stat }))
    }

    /// Open a direct child regular file read-only without following symlinks.
    pub fn open_child_file_nofollow(&self, name: &CStr) -> std::io::Result<File> {
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: `self.file` is an open directory fd and `name` is NUL-terminated.
        let fd = unsafe { libc::openat(self.file.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by `openat` and is uniquely owned here.
        let file = unsafe { File::from_raw_fd(fd) };
        let stat = fstat_fd(fd)?;
        if stat.kind != EntryKind::File || stat.identity.device != self.stat.identity.device {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "not a regular file on same filesystem",
            ));
        }
        Ok(file)
    }

    /// Non-following `fstatat` for a direct child entry.
    pub fn fstatat_nofollow(&self, name: &CStr) -> std::io::Result<EntryStat> {
        use std::os::unix::io::AsRawFd;

        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `self.file` is open, `name` is NUL-terminated, `st` is writable.
        let rc = unsafe {
            libc::fstatat(
                self.file.as_raw_fd(),
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fstatat` succeeded and initialized `st`.
        let st = unsafe { st.assume_init() };
        Ok(stat_to_entry(&st))
    }

    /// Whether a direct child entry exists (without following symlinks).
    pub fn has_entry(&self, name: &CStr) -> bool {
        self.fstatat_nofollow(name).is_ok()
    }

    /// List direct child entry names (excluding `.` and `..`) strictly from the
    /// pinned directory descriptor via `fdopendir`.
    pub fn read_dir_names(&self) -> Result<Vec<CString>> {
        use std::os::unix::io::AsRawFd;

        // Duplicate so `closedir` closes only the duplicate and leaves `self.file` intact.
        // SAFETY: `self.file` is a valid open directory fd.
        let dup_fd = unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(std::io::Error::last_os_error()).context("duplicating directory fd");
        }
        // Rewind the duplicated directory stream offset to the start.
        // SAFETY: `dup_fd` is a valid directory fd.
        unsafe {
            libc::lseek(dup_fd, 0, libc::SEEK_SET);
        }
        // SAFETY: `dup_fd` is a freshly duplicated directory fd; `fdopendir` takes ownership on success.
        let dirp = unsafe { libc::fdopendir(dup_fd) };
        if dirp.is_null() {
            let err = std::io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so we still own `dup_fd`.
            unsafe {
                libc::close(dup_fd);
            }
            return Err(err).context("fdopendir on pinned directory");
        }

        struct DirGuard(*mut libc::DIR);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                // SAFETY: `self.0` is a live `DIR*` returned by `fdopendir`.
                unsafe {
                    libc::closedir(self.0);
                }
            }
        }
        let guard = DirGuard(dirp);

        let mut names = Vec::new();
        loop {
            // Clear errno before `readdir` to distinguish EOF from error.
            // SAFETY: `errno` location is valid for the current thread.
            #[cfg(target_os = "linux")]
            unsafe {
                *libc::__errno_location() = 0;
            }
            #[cfg(target_os = "macos")]
            unsafe {
                *libc::__error() = 0;
            }
            // SAFETY: `guard.0` is a valid `DIR*`.
            let entry = unsafe { libc::readdir(guard.0) };
            if entry.is_null() {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error().unwrap_or(0) != 0 {
                    return Err(err).context("readdir on pinned directory");
                }
                break;
            }
            // SAFETY: `d_name` is a NUL-terminated C string within the dirent returned by `readdir`.
            let c_name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if c_name.to_bytes() == b"." || c_name.to_bytes() == b".." {
                continue;
            }
            names.push(c_name.to_owned());
        }
        Ok(names)
    }

    /// Unlink a direct child regular file only if its current non-following
    /// `(dev, ino)` still matches `expected` on the same filesystem.
    pub fn unlink_file_checked(&self, name: &CStr, expected: PathIdentity) -> Result<bool> {
        use std::os::unix::io::AsRawFd;

        let cur = match self.fstatat_nofollow(name) {
            Ok(st) => st,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err).with_context(|| format!("re-stating {:?}", name)),
        };
        if cur.kind != EntryKind::File
            || cur.identity != expected
            || cur.identity.device != self.stat.identity.device
        {
            return Ok(false);
        }
        // SAFETY: `self.file` is open and `name` is NUL-terminated.
        let rc = unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), 0) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(false);
            }
            return Err(err).with_context(|| format!("unlinkat file {:?}", name));
        }
        Ok(true)
    }

    /// Remove an empty direct child directory only if its current non-following
    /// `(dev, ino)` still matches `expected` on the same filesystem.
    pub fn remove_empty_dir_checked(&self, name: &CStr, expected: PathIdentity) -> Result<bool> {
        use std::os::unix::io::AsRawFd;

        let cur = match self.fstatat_nofollow(name) {
            Ok(st) => st,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err).with_context(|| format!("re-stating dir {:?}", name)),
        };
        if cur.kind != EntryKind::Dir
            || cur.identity != expected
            || cur.identity.device != self.stat.identity.device
        {
            return Ok(false);
        }
        // SAFETY: `self.file` is open and `name` is NUL-terminated.
        let rc =
            unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(false);
            }
            return Err(err).with_context(|| format!("unlinkat dir {:?}", name));
        }
        Ok(true)
    }

    pub fn identity(&self) -> PathIdentity {
        self.stat.identity
    }

    pub fn uid(&self) -> u32 {
        self.stat.uid
    }

    pub fn modified(&self) -> Option<SystemTime> {
        self.stat.modified
    }

    pub fn raw_fd(&self) -> std::os::unix::io::RawFd {
        use std::os::unix::io::AsRawFd;
        self.file.as_raw_fd()
    }

    pub fn try_lock(&self) -> std::result::Result<(), std::fs::TryLockError> {
        self.file.try_lock()
    }
}

/// On Linux, return the subset of `targets` currently referenced by any
/// readable process's open file descriptors (`/proc/<pid>/fd`), working
/// directory (`/proc/<pid>/cwd`), or memory mappings (`/proc/<pid>/map_files`).
///
/// `exclude_self_fds` lists raw file descriptors held by the current process
/// for pinning/locking during this inspection so they do not self-trigger.
/// Fails closed (`Err`) if `/proc` itself is unreadable.
#[cfg(target_os = "linux")]
pub fn procfs_inodes_in_use(
    targets: &HashSet<PathIdentity>,
    exclude_self_fds: &[std::os::unix::io::RawFd],
) -> Result<HashSet<PathIdentity>> {
    use std::os::unix::fs::MetadataExt;

    let mut in_use = HashSet::new();
    if targets.is_empty() {
        return Ok(in_use);
    }
    let my_pid = std::process::id();
    let proc_entries =
        std::fs::read_dir("/proc").context("reading /proc for active-use verification")?;

    for entry_res in proc_entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        let proc_dir = entry.path();

        // Check process cwd.
        if let Ok(meta) = std::fs::metadata(proc_dir.join("cwd")) {
            let id = PathIdentity {
                device: meta.dev(),
                inode: meta.ino(),
            };
            if targets.contains(&id) {
                in_use.insert(id);
                if in_use.len() == targets.len() {
                    return Ok(in_use);
                }
            }
        }

        // Check open file descriptors.
        if let Ok(fd_entries) = std::fs::read_dir(proc_dir.join("fd")) {
            for fd_entry in fd_entries.flatten() {
                if pid == my_pid
                    && let Some(fd_num) = fd_entry
                        .file_name()
                        .to_str()
                        .and_then(|s| s.parse::<std::os::unix::io::RawFd>().ok())
                    && exclude_self_fds.contains(&fd_num)
                {
                    continue;
                }
                if let Ok(meta) = std::fs::metadata(fd_entry.path()) {
                    let id = PathIdentity {
                        device: meta.dev(),
                        inode: meta.ino(),
                    };
                    if targets.contains(&id) {
                        in_use.insert(id);
                        if in_use.len() == targets.len() {
                            return Ok(in_use);
                        }
                    }
                }
            }
        }

        // Check memory-mapped files.
        if let Ok(map_entries) = std::fs::read_dir(proc_dir.join("map_files")) {
            for map_entry in map_entries.flatten() {
                if let Ok(meta) = std::fs::metadata(map_entry.path()) {
                    let id = PathIdentity {
                        device: meta.dev(),
                        inode: meta.ino(),
                    };
                    if targets.contains(&id) {
                        in_use.insert(id);
                        if in_use.len() == targets.len() {
                            return Ok(in_use);
                        }
                    }
                }
            }
        }
    }

    Ok(in_use)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn procfs_inodes_in_use(
    _targets: &HashSet<PathIdentity>,
    _exclude_self_fds: &[std::os::unix::io::RawFd],
) -> Result<HashSet<PathIdentity>> {
    Ok(HashSet::new())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    #[test]
    fn open_chain_rejects_symlink_in_subcomponent() {
        let tmp = tempfile::tempdir().unwrap();
        let store = tmp.path().join("store");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, store.join("staging")).unwrap();

        let err = PinnedDir::open_chain(tmp.path(), &["store", "staging"]);
        assert!(err.is_err(), "symlinked staging component must be refused");
    }

    #[test]
    fn unlink_file_checked_refuses_swapped_inode() {
        let tmp = tempfile::tempdir().unwrap();
        let pinned = PinnedDir::open_chain(tmp.path(), &[]).unwrap().unwrap();
        let file_path = tmp.path().join("victim.tmp");
        std::fs::write(&file_path, b"first").unwrap();
        let name = CString::new("victim.tmp").unwrap();
        let first_stat = pinned.fstatat_nofollow(&name).unwrap();

        // Replace the name with a brand-new inode (simulating a group-writer swap).
        std::fs::remove_file(&file_path).unwrap();
        std::fs::write(&file_path, b"replacement").unwrap();

        let removed = pinned
            .unlink_file_checked(&name, first_stat.identity)
            .unwrap();
        assert!(!removed, "must not unlink a replaced inode");
        assert_eq!(std::fs::read(&file_path).unwrap(), b"replacement");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn procfs_detects_open_file_and_excludes_self_pinned_fd() {
        let tmp = tempfile::tempdir().unwrap();
        let pinned = PinnedDir::open_chain(tmp.path(), &[]).unwrap().unwrap();
        let file_path = tmp.path().join("held.bin");
        std::fs::write(&file_path, b"data").unwrap();
        let name = CString::new("held.bin").unwrap();
        let stat = pinned.fstatat_nofollow(&name).unwrap();

        let held = File::open(&file_path).unwrap();
        let targets: HashSet<_> = [stat.identity, pinned.identity()].into_iter().collect();

        // Excluding our pinned dir fd still detects `held`, while ignoring `pinned`.
        let in_use = procfs_inodes_in_use(&targets, &[pinned.raw_fd()]).unwrap();
        assert!(in_use.contains(&stat.identity));
        assert!(!in_use.contains(&pinned.identity()));

        // Excluding `held`'s fd too (or closing it) reports idle.
        let in_use_excl =
            procfs_inodes_in_use(&targets, &[pinned.raw_fd(), held.as_raw_fd()]).unwrap();
        assert!(in_use_excl.is_empty());
        drop(held);
        let in_use_after = procfs_inodes_in_use(&targets, &[pinned.raw_fd()]).unwrap();
        assert!(in_use_after.is_empty());
    }
}
