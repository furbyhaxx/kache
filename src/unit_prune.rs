//! Build units a live target directory no longer uses.
//!
//! Cargo keeps every unit it ever built under a profile: a lockfile update, a
//! feature change or a new toolchain moves the build on to new units and
//! leaves the old ones behind. Cargo reads the fingerprint of every unit a
//! build uses, even when nothing needs compiling.
//!
//! A read shows up only if the filesystem records it. Linux's `relatime` and
//! macOS both refresh an access time on a read when it is older than the
//! file's modification time, and otherwise at most daily (Linux) or never
//! (macOS). So the fingerprints are armed: each file's access time is set
//! just below its modification time, and the moment is recorded. Any build
//! that uses the unit afterwards reads the fingerprint and moves the access
//! time past that moment. Cargo judges freshness by modification times only,
//! so arming changes nothing it looks at.
//!
//! [`prune`] arms a target directory the first time it sees it. Once the
//! configured window has passed, it removes every unit whose fingerprint was
//! neither read nor written since, and arms the rest again. It does nothing
//! on a filesystem where reads never move an access time (`noatime`), or on
//! one that is not local, where Cargo does not lock its build directories.
//! When the probe for reads cannot run, as on a full volume, the target
//! keeps its arming and waits for the next pass.
//!
//! Both of Cargo's layouts are handled (see [`crate::cargo_layout`]):
//!
//! - From Cargo 1.100, a unit is `<profile>/build/<pkg>/<hash>/`, with its
//!   fingerprint in `fingerprint/`.
//! - Before, a unit's fingerprint is `<profile>/.fingerprint/<pkg>-<hash>/`,
//!   a build script's directory `<profile>/build/<pkg>-<hash>/`, and its
//!   outputs are named `<crate>-<hash>…` in `deps/` and `examples/`. A file
//!   there goes only when both its hash and its crate name match the unit.
//!
//! Every lock Cargo takes in a profile directory is held while its units are
//! removed, so a build waits rather than lose a unit it just found fresh. The
//! fingerprint goes first, so a removal cut short leaves outputs Cargo
//! rebuilds rather than a fingerprint it trusts. A unit that is needed after
//! all is restored from the cache or compiled again.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The locks Cargo takes in a profile directory: `.cargo-lock` in every
/// version, and the build and artifact locks from 1.100.
const LOCKS: [&str; 3] = [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];

/// Name of the file [`probe_reads`] reads.
const PROBE: &str = ".kache-atime-probe";

/// Directory under the cache dir holding when each target was armed.
const ARMED_DIR: &str = "unit-prune";

/// What [`prune`] removed from one target directory.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Pruned {
    pub(crate) units: usize,
    pub(crate) bytes: u64,
    /// Units kept because a build read or wrote them since the last arming.
    #[serde(skip)]
    pub(crate) used: usize,
}

/// Whether reading a file in `dir` whose access time is older than its
/// modification time moves the access time, which is what arming relies on.
/// An error means the probe could not run: a full volume refuses its file,
/// which says nothing about reads.
fn probe_reads(dir: &Path) -> std::io::Result<bool> {
    let probe = dir.join(format!("{PROBE}-{}", std::process::id()));
    let moved = (|| -> std::io::Result<bool> {
        std::fs::write(&probe, b"probe")?;
        let armed = arm_file(&probe)?;
        std::fs::read(&probe)?;
        let accessed = filetime::FileTime::from_last_access_time(&std::fs::metadata(&probe)?);
        Ok(moved_past(accessed, armed))
    })();
    let _ = std::fs::remove_file(&probe);
    moved
}

/// [`probe_reads`], counting a probe that could not run as no.
#[cfg(test)]
pub(crate) fn reads_visible(dir: &Path) -> bool {
    probe_reads(dir).unwrap_or(false)
}

/// Whether `accessed` is later than the `armed` access time: a read moved it.
fn moved_past(accessed: filetime::FileTime, armed: filetime::FileTime) -> bool {
    accessed > armed
}

/// Set `file`'s access time a second below its modification time, and
/// return it.
fn arm_file(file: &Path) -> std::io::Result<filetime::FileTime> {
    let modified = filetime::FileTime::from_last_modification_time(&std::fs::metadata(file)?);
    let armed = filetime::FileTime::from_unix_time(modified.unix_seconds() - 1, 0);
    filetime::set_file_atime(file, armed)?;
    Ok(armed)
}

/// Arm every file of `fingerprint`.
fn arm(fingerprint: &Path) {
    for file in entries(fingerprint) {
        let _ = arm_file(&file);
    }
}

/// Whether any file of `fingerprint` was read or written after `armed`. An
/// unreadable file counts as used.
pub(crate) fn used_since(fingerprint: &Path, armed: SystemTime) -> bool {
    let files = entries(fingerprint);
    if files.is_empty() {
        return std::fs::metadata(fingerprint)
            .and_then(|metadata| metadata.modified())
            .map_or(true, |modified| modified > armed);
    }
    files.iter().any(|file| {
        std::fs::metadata(file).map_or(true, |metadata| {
            [metadata.accessed(), metadata.modified()]
                .into_iter()
                .any(|time| time.map_or(true, |time| time > armed))
        })
    })
}

/// One unit of a profile directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unit {
    /// `build/<pkg>/<hash>/`, fingerprint in `fingerprint/`.
    PerUnit { dir: PathBuf },
    /// `.fingerprint/<pkg>-<hash>/` and the files named by its hash.
    Shared {
        profile: PathBuf,
        package: String,
        hash: String,
    },
}

impl Unit {
    pub(crate) fn fingerprint(&self) -> PathBuf {
        match self {
            Unit::PerUnit { dir } => dir.join("fingerprint"),
            Unit::Shared {
                profile,
                package,
                hash,
            } => profile
                .join(".fingerprint")
                .join(format!("{package}-{hash}")),
        }
    }

    /// Everything the unit owns, fingerprint first. `outputs` indexes a
    /// shared layout's `deps/` and `examples/` by hash.
    pub(crate) fn parts(&self, outputs: &Outputs) -> Vec<PathBuf> {
        match self {
            Unit::PerUnit { dir } => vec![dir.join("fingerprint"), dir.clone()],
            Unit::Shared {
                profile,
                package,
                hash,
            } => {
                let named = format!("{package}-{hash}");
                let mut parts = vec![
                    profile.join(".fingerprint").join(&named),
                    profile.join("build").join(&named),
                ];
                let crate_name = package.replace('-', "_");
                for (stem, path) in outputs.get(hash).into_iter().flatten() {
                    if stem.strip_prefix("lib").unwrap_or(stem) == crate_name || *stem == crate_name
                    {
                        parts.push(path.clone());
                    }
                }
                parts
            }
        }
    }
}

/// A shared layout's `deps/` and `examples/` entries by the hash in their
/// name, each with the name before the hash.
pub(crate) type Outputs = HashMap<String, Vec<(String, PathBuf)>>;

/// Split `name` at its `-<16 hex>` unit hash, the hash followed by the end
/// or a `.`: `libserde-0123456789abcdef.rlib` is `("libserde", hash)`.
pub(crate) fn hashed_name(name: &str) -> Option<(&str, &str)> {
    name.match_indices('-').find_map(|(at, _)| {
        let (stem, rest) = name.split_at(at);
        let (hash, after) = rest.get(1..)?.split_at_checked(16)?;
        let ends = after.is_empty() || after.starts_with('.');
        (crate::cargo_layout::is_unit_hash(hash) && ends).then_some((stem, hash))
    })
}

pub(crate) fn outputs(profile: &Path) -> Outputs {
    let mut outputs = Outputs::new();
    for dir in ["deps", "examples"] {
        for entry in entries(&profile.join(dir)) {
            let name = file_name(&entry);
            if let Some((stem, hash)) = hashed_name(&name) {
                outputs
                    .entry(hash.to_owned())
                    .or_default()
                    .push((stem.to_owned(), entry.clone()));
            }
        }
    }
    outputs
}

/// The units of one profile directory, in either layout.
pub(crate) fn units(profile: &Path) -> Vec<Unit> {
    let mut units = Vec::new();
    for fingerprint in subdirectories(&profile.join(".fingerprint")) {
        let name = file_name(&fingerprint);
        if let Some(package) = crate::cargo_layout::legacy_unit_package(&name) {
            units.push(Unit::Shared {
                profile: profile.to_path_buf(),
                package: package.to_owned(),
                hash: name[package.len() + 1..].to_owned(),
            });
        }
    }
    for package in subdirectories(&profile.join("build")) {
        for dir in subdirectories(&package) {
            let per_unit = crate::cargo_layout::is_unit_hash(&file_name(&dir))
                && dir.join("fingerprint").is_dir();
            if per_unit {
                units.push(Unit::PerUnit { dir });
            }
        }
    }
    units
}

/// The profile directories of a target directory: `<target>/<profile>` and
/// `<target>/<triple>/<profile>`, those holding any unit.
pub(crate) fn profiles(target_dir: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    for dir in subdirectories(target_dir) {
        if dir
            .file_name()
            .is_some_and(crate::external_reaper::is_quarantine_name)
        {
            continue;
        }
        if !units(&dir).is_empty() {
            profiles.push(dir);
            continue;
        }
        for nested in subdirectories(&dir) {
            if !units(&nested).is_empty() {
                profiles.push(nested);
            }
        }
    }
    profiles
}

/// Since when no build has used `target_dir`, as kache has watched it: the
/// moment [`watch`] or [`prune`] last armed it, when no unit's fingerprint has
/// been read or written since. Cargo reads the fingerprint of every unit a
/// build uses, even one that compiles nothing. `None` when it was never
/// armed, holds no unit, or a unit was used since. Reads only.
pub(crate) fn unused_since(cache_dir: &Path, target_dir: &Path) -> Option<SystemTime> {
    let armed = read_armed(&armed_record(cache_dir, target_dir))?;
    let units: Vec<Unit> = profiles(target_dir)
        .iter()
        .flat_map(|profile| units(profile))
        .collect();
    let unused = !units.is_empty()
        && !units
            .iter()
            .any(|unit| used_since(&unit.fingerprint(), armed));
    unused.then_some(armed)
}

/// Watch `target_dir` so a later [`unused_since`] shows whether a build used
/// it: arm it at `now`, but no earlier than `not_before`, unless it has gone
/// unused since an arming at or after `not_before`. Every profile is armed
/// under Cargo's locks, and the arming is recorded only when none was held.
/// The earlier record goes first ([`forget_armed`]); where it cannot, nothing
/// is armed. Like [`prune`], it needs a local filesystem that shows reads;
/// elsewhere it forgets any earlier watch, so the target never counts as
/// unused.
pub(crate) fn watch(cache_dir: &Path, target_dir: &Path, now: SystemTime, not_before: SystemTime) {
    watch_with(
        cache_dir,
        target_dir,
        now,
        not_before,
        shows_reads,
        write_armed,
    );
}

/// [`watch`], asking `shows_reads` whether arming works in `target_dir` and
/// recording the arming with `write`.
fn watch_with(
    cache_dir: &Path,
    target_dir: &Path,
    now: SystemTime,
    not_before: SystemTime,
    shows_reads: impl FnOnce(&Path) -> std::io::Result<bool>,
    write: impl FnOnce(&Path, SystemTime) -> anyhow::Result<()>,
) {
    let Ok(Some(_reservation)) = crate::target_use::try_exclusive(cache_dir) else {
        return;
    };
    let record = armed_record(cache_dir, target_dir);
    if !can_arm(&record, target_dir, shows_reads) {
        return;
    }
    if unused_since(cache_dir, target_dir).is_some_and(|since| since >= not_before) {
        return;
    }
    let mut held = Vec::new();
    for profile in profiles(target_dir) {
        let Some(locks) = hold(&profile) else {
            return;
        };
        held.push((profile, locks));
    }
    if !forget_armed(&record) {
        return;
    }
    for (profile, _locks) in &held {
        for unit in units(profile) {
            arm(&unit.fingerprint());
        }
    }
    if let Err(error) = write(&record, now.max(not_before)) {
        tracing::debug!(
            "could not record when {} was armed: {error:#}",
            target_dir.display()
        );
    }
}

/// An idle observation holding the backing directory, Cargo profile locks,
/// and kache reservation until the caller finishes its final deletion checks.
#[allow(dead_code)]
pub(crate) struct VerifiedIdle {
    since: SystemTime,
    _reservation: crate::target_use::Reservation,
    #[cfg(target_os = "linux")]
    target: VerifiedTarget,
    #[cfg(target_os = "linux")]
    profiles: Vec<VerifiedHeld>,
    #[cfg(target_os = "linux")]
    practical: bool,
}

#[allow(dead_code)]
impl VerifiedIdle {
    #[cfg(target_os = "linux")]
    pub(crate) fn descriptors(&self) -> Vec<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        std::iter::once(self.target.0.as_raw_fd())
            .chain(
                self.profiles
                    .iter()
                    .flat_map(|profile| profile.locks.0.iter().map(AsRawFd::as_raw_fd)),
            )
            .collect()
    }

    /// Recheck held locks after profile entries move into a quarantine.
    #[cfg(target_os = "linux")]
    pub(crate) fn locks_match_quarantined(&self, root: &Path, quarantine: &Path) -> bool {
        verified_locks_match(
            root,
            quarantine,
            &self.target,
            &self.profiles,
            self.practical,
            || true,
        )
    }

    /// Preserve a best-effort idle record after an intact quarantine rollback.
    #[cfg(target_os = "linux")]
    pub(crate) fn preserve_idle_after_restore(
        &self,
        cache_dir: &Path,
        root: &Path,
        limits: VerifiedWatchBudget,
    ) -> Option<()> {
        if !self.practical || !self.locks_match(root) {
            return None;
        }
        let mut budget = VerifiedBudget::new(limits);
        let path = verified_record(cache_dir, root);
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .ok()?;
        let mut record = verified_read_record(file, &mut budget)??;
        let identity = verified_identity(root, &self.target)?;
        let (mount, mount_text) = verified_mount(root, &mut budget)?;
        let profiles = verified_profiles_with(root, &mut budget, true)?;
        if record.since != self.since
            || record.boot != linux_boot_id()?
            || record.target.dev != identity.dev
            || record.target.ino != identity.ino
            || record.target.canonical != identity.canonical
            || record.mount != mount_text
            || profiles.len() != self.profiles.len()
            || profiles.iter().zip(&self.profiles).any(|(profile, held)| {
                profile.path.strip_prefix(root).ok() != Some(held.relative.as_path())
                    || profile.dev != held.dev
                    || profile.ino != held.ino
            })
            || verified_fingerprints_with(&profiles, mount, &mut budget, true)?.1
                != record.fingerprints
        {
            return None;
        }
        record.target = identity;
        write_verified(&path, &record).ok()
    }

    pub(crate) fn since(&self) -> SystemTime {
        self.since
    }

    /// Recheck pinned root, profile directories and locks under a possibly renamed root.
    /// The root must not be a symlink or contain `..`. This point-in-time check
    /// cannot detect a replacement restored between checks, prevent later
    /// replacement, or protect consumers that do not take Cargo locks.
    pub(crate) fn locks_match(&self, root: &Path) -> bool {
        #[cfg(target_os = "linux")]
        {
            verified_locks_match(
                root,
                root,
                &self.target,
                &self.profiles,
                self.practical,
                || true,
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = root;
            false
        }
    }
}

#[cfg(target_os = "linux")]
struct VerifiedHeld {
    relative: PathBuf,
    dev: u64,
    ino: u64,
    locks: Held,
}

#[cfg(target_os = "linux")]
struct VerifiedTarget(std::fs::File);

#[cfg(target_os = "linux")]
impl Drop for VerifiedTarget {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[cfg(target_os = "linux")]
fn verified_target(target: &Path) -> Option<VerifiedTarget> {
    use std::os::unix::fs::OpenOptionsExt;

    if target
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return None;
    }
    let target: PathBuf = target.components().collect();
    if !std::fs::symlink_metadata(&target).ok()?.is_dir() {
        return None;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(target)
        .ok()?;
    file.try_lock().ok()?;
    Some(VerifiedTarget(file))
}

#[cfg(target_os = "linux")]
fn verified_locks_match(
    root: &Path,
    profiles_root: &Path,
    target: &VerifiedTarget,
    profiles: &[VerifiedHeld],
    allow_empty: bool,
    mut tick: impl FnMut() -> bool,
) -> bool {
    use std::os::unix::fs::MetadataExt;

    if [root, profiles_root].into_iter().any(|path| {
        path.components()
            .any(|component| component == std::path::Component::ParentDir)
    }) || !std::fs::symlink_metadata(profiles_root).is_ok_and(|metadata| metadata.is_dir())
    {
        return false;
    }
    let root: PathBuf = root.components().collect();
    let Ok(path) = std::fs::symlink_metadata(&root) else {
        return false;
    };
    let Ok(descriptor) = target.0.metadata() else {
        return false;
    };
    if (!allow_empty && profiles.is_empty())
        || !tick()
        || !path.is_dir()
        || !descriptor.is_dir()
        || path.dev() != descriptor.dev()
        || path.ino() != descriptor.ino()
    {
        return false;
    }
    profiles.iter().all(|held| {
        let relative = &held.relative;
        let mut profile = profiles_root.to_path_buf();
        if relative.as_os_str().is_empty() || held.locks.0.len() != LOCKS.len() {
            return false;
        }
        for component in relative.components() {
            if !tick() {
                return false;
            }
            let std::path::Component::Normal(name) = component else {
                return false;
            };
            profile.push(name);
            if !std::fs::symlink_metadata(&profile).is_ok_and(|m| m.is_dir()) {
                return false;
            }
        }
        if !tick()
            || !std::fs::symlink_metadata(&profile).is_ok_and(|metadata| {
                metadata.is_dir() && metadata.dev() == held.dev && metadata.ino() == held.ino
            })
        {
            return false;
        }
        LOCKS.iter().zip(&held.locks.0).all(|(name, file)| {
            if !tick() {
                return false;
            }
            let Ok(path) = std::fs::symlink_metadata(profile.join(name)) else {
                return false;
            };
            let Ok(descriptor) = file.metadata() else {
                return false;
            };
            path.is_file()
                && descriptor.is_file()
                && path.dev() == descriptor.dev()
                && path.ino() == descriptor.ino()
        })
    })
}

/// Work and elapsed-time limits for a verified watch stage.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct VerifiedWatchBudget {
    /// Maximum work units, charged for paths, rechecks and metadata input chunks.
    pub(crate) max_entries: usize,
    /// Monotonic elapsed-time limit, checked throughout each stage.
    pub(crate) max_duration: Duration,
}

/// Independent limits for observation and final revalidation.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub(crate) struct VerifiedWatchLimits {
    /// Cumulative observation and arming work, including repeated scans.
    pub(crate) observation: VerifiedWatchBudget,
    /// Cumulative final revalidation work, while the global lease is held.
    pub(crate) final_check: VerifiedWatchBudget,
}

/// Revalidate a boot-bound watch, returning a lock guard only after `window`.
/// This observes Cargo activity; it establishes neither ownership nor permission
/// to delete. Callers must separately approve the whole target and account for
/// every applicable Cargo build directory, which may differ from the target.
/// The caller must keep a nonempty epoch stable throughout a watch, replacing it
/// on daemon restart or any mount-change event, and synchronize changes with
/// the returned guard. A probe cannot detect unobserved temporary remounts, so
/// mount read-observation options must remain unchanged throughout the window.
/// Uncooperative processes and split build-directory aliases are not protected;
/// the caller must prevent concurrent mount events and new profiles. Watch records
/// are keyed by path, so the caller must deduplicate all paths and bind aliases of
/// each backing directory for the entire watch; the lock only serializes passes.
/// Both stages fail closed on budget exhaustion, but cannot interrupt a stuck
/// filesystem syscall.
#[allow(dead_code)]
pub(crate) fn verified_watch(
    cache_dir: &Path,
    target_dir: &Path,
    now: SystemTime,
    not_before: SystemTime,
    window: Duration,
    epoch: &[u8],
    limits: VerifiedWatchLimits,
) -> Option<VerifiedIdle> {
    watch_with_policy(
        cache_dir, target_dir, now, not_before, window, epoch, limits, false,
    )
}

/// Observe adopted contents without requiring fingerprints or visible file reads.
/// Cargo activity between observations may go undetected.
#[cfg(target_os = "linux")]
pub(crate) fn best_effort_watch(
    cache_dir: &Path,
    target_dir: &Path,
    now: SystemTime,
    not_before: SystemTime,
    window: Duration,
    epoch: &[u8],
    limits: VerifiedWatchLimits,
) -> Option<VerifiedIdle> {
    watch_with_policy(
        cache_dir, target_dir, now, not_before, window, epoch, limits, true,
    )
}

#[allow(clippy::too_many_arguments)]
fn watch_with_policy(
    cache_dir: &Path,
    target_dir: &Path,
    now: SystemTime,
    not_before: SystemTime,
    window: Duration,
    epoch: &[u8],
    limits: VerifiedWatchLimits,
    practical: bool,
) -> Option<VerifiedIdle> {
    #[cfg(target_os = "linux")]
    {
        let ops = VerifiedOps {
            epoch,
            limits,
            boot: &linux_boot_id,
            uptime: &linux_boot_time,
            probe: &verified_shows_reads,
            arm: &verified_arm_file,
            read: &verified_read_file,
            write: &write_verified,
        };
        verified_watch_with_policy(
            cache_dir, target_dir, now, not_before, window, &ops, practical,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            cache_dir, target_dir, now, not_before, window, epoch, limits, practical,
        );
        None
    }
}

#[cfg(target_os = "linux")]
#[derive(serde::Serialize, serde::Deserialize)]
struct VerifiedRecord {
    version: u8,
    boot: String,
    epoch: String,
    since: SystemTime,
    uptime: Duration,
    target: VerifiedIdentity,
    mount: String,
    fingerprints: String,
}

#[cfg(target_os = "linux")]
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct VerifiedIdentity {
    dev: u64,
    ino: u64,
    ctime: i64,
    ctime_nsec: i64,
    canonical: PathBuf,
}

#[cfg(target_os = "linux")]
struct VerifiedOps<'a> {
    epoch: &'a [u8],
    limits: VerifiedWatchLimits,
    boot: &'a dyn Fn() -> Option<String>,
    uptime: &'a dyn Fn() -> Option<Duration>,
    probe: &'a dyn Fn(&Path) -> std::io::Result<bool>,
    arm: &'a dyn Fn(&Path, &std::fs::Metadata) -> std::io::Result<filetime::FileTime>,
    read: &'a dyn Fn(&Path, &std::fs::Metadata) -> std::io::Result<()>,
    write: &'a dyn Fn(&Path, &VerifiedRecord) -> anyhow::Result<()>,
}

#[cfg(target_os = "linux")]
fn verified_open_file(path: &Path, expected: &std::fs::Metadata) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.dev() != expected.dev() || metadata.ino() != expected.ino() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidData));
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn verified_arm_file(
    path: &Path,
    expected: &std::fs::Metadata,
) -> std::io::Result<filetime::FileTime> {
    let file = verified_open_file(path, expected)?;
    let modified = filetime::FileTime::from_last_modification_time(&file.metadata()?);
    let seconds = modified
        .unix_seconds()
        .checked_sub(1)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
    let armed = filetime::FileTime::from_unix_time(seconds, 0);
    filetime::set_file_handle_times(&file, Some(armed), None)?;
    Ok(armed)
}

#[cfg(target_os = "linux")]
fn verified_read_file(path: &Path, expected: &std::fs::Metadata) -> std::io::Result<()> {
    use std::io::Read;
    let read = verified_open_file(path, expected)?.read(&mut [0])?;
    if (read == 0) != (expected.len() == 0) {
        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn verified_shows_reads(target: &Path) -> std::io::Result<bool> {
    if !matches!(
        crate::cache_fs::classify(&crate::cache_fs::probe(target)),
        crate::cache_fs::CacheFsVerdict::Local
    ) {
        return Ok(false);
    }
    let probe = tempfile::Builder::new().prefix(PROBE).tempfile_in(target)?;
    let result = (|| {
        std::fs::write(probe.path(), b"probe")?;
        let armed = arm_file(probe.path())?;
        std::fs::read(probe.path())?;
        let accessed = filetime::FileTime::from_last_access_time(&std::fs::metadata(probe.path())?);
        Ok(moved_past(accessed, armed))
    })();
    probe.close()?;
    result
}

#[cfg(target_os = "linux")]
fn linux_boot_id() -> Option<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    let id = text.trim();
    let valid = id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        });
    valid.then(|| id.to_owned())
}

#[cfg(target_os = "linux")]
fn linux_boot_time() -> Option<Duration> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: time is a valid writable timespec and CLOCK_BOOTTIME is supported on Linux.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) } != 0 {
        return None;
    }
    let seconds = u64::try_from(time.tv_sec).ok()?;
    let nanos = u32::try_from(time.tv_nsec).ok()?;
    (nanos < 1_000_000_000).then(|| Duration::new(seconds, nanos))
}

#[cfg(target_os = "linux")]
fn verified_record(cache_dir: &Path, target_dir: &Path) -> PathBuf {
    let digest = blake3::hash(target_dir.as_os_str().as_encoded_bytes()).to_hex();
    cache_dir.join("unit-watch-verified").join(&digest[..16])
}

#[cfg(target_os = "linux")]
fn write_verified(path: &Path, record: &VerifiedRecord) -> anyhow::Result<()> {
    crate::atomic::atomic_replace(path, &serde_json::to_vec(record)?)?;
    crate::atomic::fsync_dir(
        path.parent()
            .ok_or_else(|| anyhow::anyhow!("missing record directory"))?,
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn verified_identity(target: &Path, pinned: &VerifiedTarget) -> Option<VerifiedIdentity> {
    use std::os::unix::fs::MetadataExt;
    let target: PathBuf = target.components().collect();
    let metadata = std::fs::symlink_metadata(&target).ok()?;
    let descriptor = pinned.0.metadata().ok()?;
    if !metadata.is_dir()
        || !descriptor.is_dir()
        || metadata.dev() != descriptor.dev()
        || metadata.ino() != descriptor.ino()
        || metadata.ctime() != descriptor.ctime()
        || metadata.ctime_nsec() != descriptor.ctime_nsec()
    {
        return None;
    }
    Some(VerifiedIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
        ctime: metadata.ctime(),
        ctime_nsec: metadata.ctime_nsec(),
        canonical: std::fs::canonicalize(target).ok()?,
    })
}

#[cfg(target_os = "linux")]
fn verified_mount_id(path: &Path) -> Option<u64> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).ok()?;
    info.lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
}

#[cfg(target_os = "linux")]
struct VerifiedBudget {
    remaining: usize,
    started: std::time::Instant,
    duration: Duration,
}

#[cfg(target_os = "linux")]
impl VerifiedBudget {
    fn new(limit: VerifiedWatchBudget) -> Self {
        Self {
            remaining: limit.max_entries,
            started: std::time::Instant::now(),
            duration: limit.max_duration,
        }
    }

    fn check(&self) -> Option<()> {
        (self.started.elapsed() < self.duration).then_some(())
    }

    fn step(&mut self) -> Option<()> {
        self.check()?;
        self.remaining = self.remaining.checked_sub(1)?;
        Some(())
    }
}

#[cfg(target_os = "linux")]
fn verified_mount(target: &Path, budget: &mut VerifiedBudget) -> Option<(u64, String)> {
    use std::io::BufRead;

    budget.step()?;
    let id = verified_mount_id(target)?;
    let file = std::fs::File::open("/proc/self/mountinfo").ok()?;
    let mut reader = std::io::BufReader::new(file);
    let mut line = Vec::new();
    loop {
        budget.step()?;
        let available = reader.fill_buf().ok()?;
        if available.is_empty() {
            return None;
        }
        let count = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |index| index + 1);
        let complete = available[count - 1] == b'\n';
        line.extend_from_slice(&available[..count]);
        reader.consume(count);
        if !complete {
            continue;
        }
        let text = std::str::from_utf8(&line).ok()?;
        if text.split_whitespace().next()?.parse::<u64>().ok() == Some(id) {
            budget.check()?;
            return Some((
                id,
                blake3::hash(&line[..line.len() - 1]).to_hex().to_string(),
            ));
        }
        line.clear();
    }
}

#[cfg(target_os = "linux")]
#[derive(PartialEq, Eq)]
struct VerifiedProfile {
    path: PathBuf,
    dev: u64,
    ino: u64,
    fingerprints: Vec<PathBuf>,
}

#[cfg(target_os = "linux")]
fn verified_entries(dir: &Path, budget: &mut VerifiedBudget) -> Option<Vec<PathBuf>> {
    budget.check()?;
    let mut entries = std::fs::read_dir(dir).ok()?;
    let mut result = Vec::new();
    loop {
        budget.check()?;
        let Some(entry) = entries.next() else { break };
        budget.step()?;
        result.push(entry.ok()?.path());
    }
    result.sort();
    budget.check()?;
    Some(result)
}

#[cfg(target_os = "linux")]
fn verified_directory(path: &Path) -> Option<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Some(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
        _ => None,
    }
}

#[cfg(target_os = "linux")]
fn verified_unrecognized_build_entry(
    path: &Path,
    mount: u64,
    budget: &mut VerifiedBudget,
) -> Option<()> {
    let mut pending = vec![path.to_path_buf()];
    while let Some(path) = pending.pop() {
        budget.step()?;
        if matches!(
            path.file_name()?.to_str(),
            Some("fingerprint" | ".fingerprint")
        ) {
            return None;
        }
        let metadata = std::fs::symlink_metadata(&path).ok()?;
        if !(metadata.is_dir() || metadata.is_file()) || verified_mount_id(&path)? != mount {
            return None;
        }
        if metadata.is_dir() {
            pending.extend(verified_entries(&path, budget)?);
        }
    }
    Some(())
}

#[cfg(target_os = "linux")]
fn verified_profile(
    profile: &Path,
    budget: &mut VerifiedBudget,
    practical: bool,
) -> Option<Option<VerifiedProfile>> {
    use std::os::unix::fs::MetadataExt;

    budget.step()?;
    let metadata = std::fs::symlink_metadata(profile).ok()?;
    if !metadata.is_dir() {
        return None;
    }
    let shared = profile.join(".fingerprint");
    let build = profile.join("build");
    let deps = profile.join("deps");
    let examples = profile.join("examples");
    let directory = |path: &Path| {
        if practical {
            Some(std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()))
        } else {
            verified_directory(path)
        }
    };
    let has_shared = directory(&shared)?;
    let has_build = directory(&build)?;
    let has_deps = directory(&deps)?;
    let has_examples = directory(&examples)?;
    let has_incremental = directory(&profile.join("incremental"))?;
    let mut has_lock = false;
    for name in LOCKS {
        match std::fs::symlink_metadata(profile.join(name)) {
            Ok(metadata) if metadata.is_file() => has_lock = true,
            Ok(_) if practical => return Some(None),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return None,
        }
    }
    if !has_shared && !has_build && !has_deps && !has_examples && !has_incremental && !has_lock {
        return Some(None);
    }
    let mut fingerprints = Vec::new();
    let mut legacy = std::collections::HashSet::new();
    if has_shared {
        for dir in verified_entries(&shared, budget)? {
            budget.check()?;
            if !std::fs::symlink_metadata(&dir).ok()?.is_dir()
                || dir
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(crate::cargo_layout::legacy_unit_package)
                    .is_none()
            {
                if practical {
                    continue;
                }
                return None;
            }
            legacy.insert(dir.file_name()?.to_os_string());
            fingerprints.push(dir);
        }
    }
    if has_build {
        let mount = verified_mount_id(profile)?;
        if verified_mount_id(&build)? != mount {
            return None;
        }
        for package in verified_entries(&build, budget)? {
            budget.check()?;
            let metadata = std::fs::symlink_metadata(&package).ok()?;
            if !metadata.is_dir() {
                if !practical {
                    verified_unrecognized_build_entry(&package, mount, budget)?;
                }
                continue;
            }
            if verified_mount_id(&package)? != mount {
                return None;
            }
            let name = package.file_name()?;
            if matches!(name.to_str(), Some("fingerprint" | ".fingerprint")) {
                if practical {
                    continue;
                }
                return None;
            }
            if name
                .to_str()
                .and_then(crate::cargo_layout::legacy_unit_package)
                .is_some()
            {
                if !legacy.contains(name) && !practical {
                    return None;
                }
                continue;
            }
            for unit in verified_entries(&package, budget)? {
                budget.check()?;
                let metadata = std::fs::symlink_metadata(&unit).ok()?;
                let hash = unit
                    .file_name()?
                    .to_str()
                    .is_some_and(crate::cargo_layout::is_unit_hash);
                if !metadata.is_dir() || !hash {
                    if !practical {
                        verified_unrecognized_build_entry(&unit, mount, budget)?;
                    }
                    continue;
                }
                let fingerprint = unit.join("fingerprint");
                if !directory(&fingerprint)? {
                    if practical {
                        continue;
                    }
                    return None;
                }
                fingerprints.push(fingerprint);
            }
        }
    }
    if !practical {
        for (present, dir) in [(has_deps, deps), (has_examples, examples)] {
            if present {
                for output in verified_entries(&dir, budget)? {
                    budget.check()?;
                    let metadata = std::fs::symlink_metadata(&output).ok()?;
                    if metadata.is_symlink() {
                        return None;
                    }
                }
            }
        }
    }
    if fingerprints.is_empty() && !practical {
        return None;
    }
    fingerprints.sort();
    budget.check()?;
    Some(Some(VerifiedProfile {
        path: profile.to_path_buf(),
        dev: metadata.dev(),
        ino: metadata.ino(),
        fingerprints,
    }))
}

#[cfg(all(target_os = "linux", test))]
fn verified_profiles(target: &Path, budget: &mut VerifiedBudget) -> Option<Vec<VerifiedProfile>> {
    verified_profiles_with(target, budget, false)
}

#[cfg(target_os = "linux")]
fn verified_profiles_with(
    target: &Path,
    budget: &mut VerifiedBudget,
    practical: bool,
) -> Option<Vec<VerifiedProfile>> {
    let mut profiles = Vec::new();
    for dir in verified_entries(target, budget)? {
        budget.check()?;
        if dir
            .file_name()
            .is_some_and(crate::external_reaper::is_quarantine_name)
        {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&dir).ok()?;
        if metadata.is_symlink() && !practical {
            return None;
        }
        if !metadata.is_dir() {
            continue;
        }
        if let Some(profile) = verified_profile(&dir, budget, practical)? {
            profiles.push(profile);
            continue;
        }
        for nested in verified_entries(&dir, budget)? {
            budget.check()?;
            let metadata = std::fs::symlink_metadata(&nested).ok()?;
            if metadata.is_symlink() && !practical {
                return None;
            }
            if metadata.is_dir()
                && let Some(profile) = verified_profile(&nested, budget, practical)?
            {
                profiles.push(profile);
            }
        }
    }
    (practical || !profiles.is_empty()).then_some(profiles)
}

#[cfg(target_os = "linux")]
fn verified_fingerprint_marker(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    let name = name
        .strip_prefix("test-")
        .or_else(|| name.strip_prefix("doc-"))
        .or_else(|| name.strip_prefix("run-"))
        .unwrap_or(name);
    [
        "integration-test-",
        "build-script-",
        "example-",
        "bench-",
        "lib-",
        "bin-",
    ]
    .into_iter()
    .filter_map(|prefix| name.strip_prefix(prefix))
    .any(|target| {
        !target.is_empty()
            && target
                .chars()
                .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-'))
    })
}

#[cfg(all(target_os = "linux", test))]
fn verified_fingerprints(
    profiles: &[VerifiedProfile],
    mount: u64,
    budget: &mut VerifiedBudget,
) -> Option<(Vec<PathBuf>, String)> {
    verified_fingerprints_with(profiles, mount, budget, false)
}

#[cfg(target_os = "linux")]
fn verified_fingerprints_with(
    profiles: &[VerifiedProfile],
    mount: u64,
    budget: &mut VerifiedBudget,
    practical: bool,
) -> Option<(Vec<PathBuf>, String)> {
    use std::os::unix::fs::MetadataExt;
    let mut files = Vec::new();
    let mut digest = blake3::Hasher::new();
    for profile in profiles {
        if practical && profile.fingerprints.is_empty() {
            let metadata = std::fs::symlink_metadata(&profile.path).ok()?;
            digest.update(&metadata.dev().to_le_bytes());
            digest.update(&metadata.ino().to_le_bytes());
            digest.update(&metadata.mtime().to_le_bytes());
            digest.update(&metadata.mtime_nsec().to_le_bytes());
        }
        for fingerprint in &profile.fingerprints {
            budget.step()?;
            let mut has_marker = false;
            for path in
                std::iter::once(fingerprint.clone()).chain(verified_entries(fingerprint, budget)?)
            {
                budget.step()?;
                let metadata = std::fs::symlink_metadata(&path).ok()?;
                if path == *fingerprint {
                    if !metadata.is_dir() {
                        return None;
                    }
                } else if metadata.is_file() {
                    has_marker |= verified_fingerprint_marker(path.file_name()?);
                } else if practical {
                    continue;
                } else {
                    return None;
                }
                match verified_mount_id(&path) {
                    Some(id) if id == mount => {
                        if metadata.is_file() {
                            files.push(path.clone());
                        }
                    }
                    None if practical && metadata.is_file() => {}
                    _ => return None,
                }
                let name = path.as_os_str().as_encoded_bytes();
                digest.update(&(name.len() as u64).to_le_bytes());
                digest.update(name);
                for field in [
                    metadata.dev(),
                    metadata.ino(),
                    metadata.ctime() as u64,
                    metadata.ctime_nsec() as u64,
                    metadata.mtime() as u64,
                    metadata.mtime_nsec() as u64,
                ] {
                    digest.update(&field.to_le_bytes());
                }
                if metadata.is_file() {
                    digest.update(&metadata.atime().to_le_bytes());
                    digest.update(&metadata.atime_nsec().to_le_bytes());
                }
            }
            // Diagnostics and dependency files alone do not establish a Cargo freshness hash.
            if !has_marker && !practical {
                return None;
            }
        }
    }
    budget.check()?;
    Some((files, digest.finalize().to_hex().to_string()))
}

#[cfg(target_os = "linux")]
fn verified_read_record(
    mut file: std::fs::File,
    budget: &mut VerifiedBudget,
) -> Option<Option<VerifiedRecord>> {
    use std::io::Read;

    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        budget.step()?;
        let count = file.read(&mut chunk).ok()?;
        if count == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    budget.check()?;
    Some(serde_json::from_slice(&bytes).ok())
}

#[cfg(target_os = "linux")]
struct VerifiedEvidence<'a> {
    root: &'a Path,
    target: &'a VerifiedTarget,
    profiles: &'a [VerifiedProfile],
    locks: &'a [VerifiedHeld],
    mount_id: u64,
    record: &'a VerifiedRecord,
    practical: bool,
}

#[cfg(target_os = "linux")]
impl VerifiedEvidence<'_> {
    fn revalidate(&self, budget: &mut VerifiedBudget, ops: &VerifiedOps<'_>) -> Option<()> {
        budget.check()?;
        if (ops.boot)().as_ref() != Some(&self.record.boot)
            || verified_identity(self.root, self.target)? != self.record.target
            || verified_mount(self.root, budget)? != (self.mount_id, self.record.mount.clone())
            || verified_profiles_with(self.root, budget, self.practical)? != self.profiles
            || verified_fingerprints_with(self.profiles, self.mount_id, budget, self.practical)?.1
                != self.record.fingerprints
            || !verified_locks_match(
                self.root,
                self.root,
                self.target,
                self.locks,
                self.practical,
                || budget.step().is_some(),
            )
            || verified_identity(self.root, self.target)? != self.record.target
            || verified_mount(self.root, budget)? != (self.mount_id, self.record.mount.clone())
            || (ops.boot)().as_ref() != Some(&self.record.boot)
        {
            return None;
        }
        budget.check()
    }
}

#[cfg(all(target_os = "linux", test))]
fn verified_watch_with(
    cache_dir: &Path,
    target_dir: &Path,
    now: SystemTime,
    not_before: SystemTime,
    window: Duration,
    ops: &VerifiedOps<'_>,
) -> Option<VerifiedIdle> {
    verified_watch_with_policy(cache_dir, target_dir, now, not_before, window, ops, false)
}

#[cfg(target_os = "linux")]
pub(crate) fn forget_verified_watch(cache_dir: &Path, target_dir: &Path) {
    let _ = forget_armed(&verified_record(cache_dir, target_dir));
}

#[cfg(target_os = "linux")]
fn verified_watch_with_policy(
    cache_dir: &Path,
    target_dir: &Path,
    now: SystemTime,
    not_before: SystemTime,
    window: Duration,
    ops: &VerifiedOps<'_>,
    practical: bool,
) -> Option<VerifiedIdle> {
    let mut budget = VerifiedBudget::new(ops.limits.observation);
    let Some(target) = verified_target(target_dir) else {
        forget_verified_watch(cache_dir, target_dir);
        return None;
    };
    let path = verified_record(cache_dir, target_dir);
    let parent = path.parent()?;
    std::fs::create_dir_all(parent).ok()?;
    use std::os::unix::fs::OpenOptionsExt;
    let old = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path);
    if !forget_armed(&path) || crate::atomic::fsync_dir(parent).is_err() {
        return None;
    }
    let old = match old {
        Ok(file) => verified_read_record(file, &mut budget)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return None,
    };
    budget.check()?;
    if window.is_zero() || ops.epoch.is_empty() {
        return None;
    }
    let boot = (ops.boot)()?;
    let uptime = (ops.uptime)()?;
    if now < not_before {
        return None;
    }
    let target_before = verified_identity(target_dir, &target)?;
    let (mount_id, mount) = verified_mount(target_dir, &mut budget)?;
    let profiles = verified_profiles_with(target_dir, &mut budget, practical)?;
    let mut locks = Vec::new();
    for profile in &profiles {
        budget.step()?;
        let relative = profile.path.strip_prefix(target_dir).ok()?.to_path_buf();
        locks.push(VerifiedHeld {
            relative,
            dev: profile.dev,
            ino: profile.ino,
            locks: hold_with(&profile.path, true)?,
        });
    }
    if !verified_locks_match(target_dir, target_dir, &target, &locks, practical, || {
        budget.step().is_some()
    }) || verified_profiles_with(target_dir, &mut budget, practical)? != profiles
    {
        return None;
    }
    let (files, fingerprints) =
        verified_fingerprints_with(&profiles, mount_id, &mut budget, practical)?;
    let shows_reads = if practical && files.is_empty() {
        false
    } else {
        (ops.probe)(target_dir).unwrap_or(false)
    };
    if !practical && !shows_reads {
        return None;
    }
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no arguments or memory preconditions.
    let uid = unsafe { libc::geteuid() };
    let arm_reads = shows_reads
        && (!practical
            || files.iter().all(|file| {
                std::fs::symlink_metadata(file).is_ok_and(|metadata| {
                    metadata.uid() == uid
                        && metadata.nlink() == 1
                        && metadata.modified().is_ok_and(|modified| {
                            now.checked_sub(Duration::from_secs(2))
                                .is_some_and(|cutoff| modified <= cutoff)
                        })
                })
            }));
    let epoch = if practical {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ops.epoch);
        hasher.update(&[u8::from(arm_reads)]);
        hasher.finalize().to_hex().to_string()
    } else {
        blake3::hash(ops.epoch).to_hex().to_string()
    };
    budget.check()?;
    let after_probe = verified_identity(target_dir, &target)?;
    if target_before.dev != after_probe.dev
        || target_before.ino != after_probe.ino
        || target_before.canonical != after_probe.canonical
        || verified_mount(target_dir, &mut budget)? != (mount_id, mount.clone())
        || (ops.boot)().as_ref() != Some(&boot)
    {
        return None;
    }
    let valid = old.filter(|record| {
        record.version == 2
            && record.boot == boot
            && record.epoch == epoch
            && record.target == target_before
            && record.mount == mount
            && record.fingerprints == fingerprints
            && record.since >= not_before
            && record.since <= now
            && record.uptime <= uptime
    });
    let (since, started, final_fingerprints) = if let Some(record) = valid {
        (record.since, record.uptime, fingerprints)
    } else {
        let legacy = armed_record(cache_dir, target_dir);
        if !forget_armed(&legacy) {
            return None;
        }
        if let Some(parent) = legacy.parent().filter(|parent| parent.exists()) {
            crate::atomic::fsync_dir(parent).ok()?;
        }
        let mut armed_files = Vec::new();
        for file in files.iter().filter(|_| arm_reads) {
            budget.step()?;
            let metadata = std::fs::symlink_metadata(file).ok()?;
            if metadata.modified().ok()? > now.checked_sub(Duration::from_secs(2))? {
                return None;
            }
            if metadata.nlink() != 1 {
                return None;
            }
            let armed = (ops.arm)(file, &metadata).ok()?;
            (ops.read)(file, &metadata).ok()?;
            let read = std::fs::symlink_metadata(file).ok()?;
            if !read.is_file()
                || metadata.dev() != read.dev()
                || metadata.ino() != read.ino()
                || metadata.modified().ok()? != read.modified().ok()?
                || !moved_past(filetime::FileTime::from_last_access_time(&read), armed)
            {
                return None;
            }
            let armed = (ops.arm)(file, &metadata).ok()?;
            let after = std::fs::symlink_metadata(file).ok()?;
            if metadata.dev() != after.dev()
                || metadata.ino() != after.ino()
                || metadata.modified().ok()? != after.modified().ok()?
                || filetime::FileTime::from_last_access_time(&after) != armed
                || filetime::FileTime::from_last_modification_time(&after) <= armed
            {
                return None;
            }
            armed_files.push((file, armed));
        }
        if verified_profiles_with(target_dir, &mut budget, practical)? != profiles {
            return None;
        }
        let (after_files, fingerprint_hash) =
            verified_fingerprints_with(&profiles, mount_id, &mut budget, practical)?;
        if after_files != files {
            return None;
        }
        for (file, armed) in armed_files {
            budget.step()?;
            let metadata = std::fs::symlink_metadata(file).ok()?;
            if filetime::FileTime::from_last_access_time(&metadata) != armed {
                return None;
            }
        }
        (now, (ops.uptime)()?, fingerprint_hash)
    };
    let record = VerifiedRecord {
        version: 2,
        boot,
        epoch,
        since,
        uptime: started,
        target: after_probe,
        mount,
        fingerprints: final_fingerprints,
    };
    let evidence = VerifiedEvidence {
        root: target_dir,
        target: &target,
        profiles: &profiles,
        locks: &locks,
        mount_id,
        record: &record,
        practical,
    };
    evidence.revalidate(&mut budget, ops)?;
    if (ops.write)(&path, &record).is_err() || evidence.revalidate(&mut budget, ops).is_none() {
        let _ = forget_armed(&path);
        let _ = crate::atomic::fsync_dir(parent);
        return None;
    }
    let elapsed = (ops.uptime)()?.checked_sub(started)?;
    budget.check()?;
    if elapsed < window {
        return None;
    }

    let mut final_budget = VerifiedBudget::new(ops.limits.final_check);
    final_budget.check()?;
    let reservation = crate::target_use::try_exclusive_unrecorded(cache_dir).ok()??;
    let final_valid = evidence.revalidate(&mut final_budget, ops).is_some()
        && (ops.uptime)()
            .and_then(|uptime| uptime.checked_sub(started))
            .is_some_and(|elapsed| elapsed >= window)
        && final_budget.check().is_some();
    if !final_valid {
        drop(reservation);
        let _ = forget_armed(&path);
        let _ = crate::atomic::fsync_dir(parent);
        return None;
    }
    Some(VerifiedIdle {
        since,
        _reservation: reservation,
        target,
        profiles: locks,
        practical,
    })
}

/// Where the moment `target_dir` was armed is recorded.
fn armed_record(cache_dir: &Path, target_dir: &Path) -> PathBuf {
    let digest = blake3::hash(target_dir.as_os_str().as_encoded_bytes()).to_hex();
    cache_dir.join(ARMED_DIR).join(&digest[..16])
}

fn read_armed(record: &Path) -> Option<SystemTime> {
    let seconds = std::fs::read_to_string(record)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
}

fn write_armed(record: &Path, at: SystemTime) -> anyhow::Result<()> {
    let seconds = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    std::fs::create_dir_all(record.parent().unwrap_or(record))?;
    crate::atomic::atomic_replace(record, seconds.to_string().as_bytes())
}

/// Remove `record` before the units it vouches for are armed again. Arming
/// erases the reads that show a unit was used since the recorded moment, so
/// a record that outlived it would count those units as unused. Writing the
/// new record can fail where removing the old one works: a full APFS volume
/// refuses to rename onto an existing file. `false` when it stays, and then
/// nothing may be armed.
fn forget_armed(record: &Path) -> bool {
    match std::fs::remove_file(record) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => {
            tracing::debug!("cannot replace {}: {error}", record.display());
            false
        }
    }
}

/// What to do with a target armed at `armed`, at `now`, for `window`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Never armed, or armed in the future by a clock set back: arm now.
    Arm,
    /// Armed less than `window` ago: nothing to judge yet.
    Wait,
    /// Remove what was not used since the moment given, then arm again.
    Judge(SystemTime),
}

pub(crate) fn step(armed: Option<SystemTime>, now: SystemTime, window: Duration) -> Step {
    let Some(armed) = armed else {
        return Step::Arm;
    };
    match now.duration_since(armed) {
        Ok(elapsed) if elapsed >= window => Step::Judge(armed),
        Ok(_) => Step::Wait,
        Err(_) => Step::Arm,
    }
}

/// Remove the units of `target_dir` not used within `window`, arming it first
/// if needed; see the module documentation. `cache_dir` keeps when it was
/// armed.
pub(crate) fn prune(
    cache_dir: &Path,
    target_dir: &Path,
    window: Duration,
    now: SystemTime,
) -> Pruned {
    prune_with(cache_dir, target_dir, window, now, shows_reads)
}

/// [`prune`], asking `shows_reads` whether arming works in `target_dir`.
fn prune_with(
    cache_dir: &Path,
    target_dir: &Path,
    window: Duration,
    now: SystemTime,
    shows_reads: impl FnOnce(&Path) -> std::io::Result<bool>,
) -> Pruned {
    let Ok(Some(_reservation)) = crate::target_use::try_exclusive(cache_dir) else {
        return Pruned::default();
    };
    if !can_arm(
        &armed_record(cache_dir, target_dir),
        target_dir,
        shows_reads,
    ) {
        return Pruned::default();
    }
    judge(cache_dir, target_dir, window, now)
}

/// Whether this pass may arm `target_dir`, by `shows_reads`. Where reads do
/// not show, an arming would no longer vouch for anything, so its `record`
/// is forgotten. A probe that could not run, as on a full volume, says
/// nothing about reads: the target waits for the next pass with its record.
fn can_arm(
    record: &Path,
    target_dir: &Path,
    shows_reads: impl FnOnce(&Path) -> std::io::Result<bool>,
) -> bool {
    match shows_reads(target_dir) {
        Ok(true) => true,
        Ok(false) => {
            let _ = std::fs::remove_file(record);
            false
        }
        Err(error) => {
            tracing::debug!(
                "skipping {} this pass: cannot tell whether reads show there: {error}",
                target_dir.display()
            );
            false
        }
    }
}

/// [`can_prune`] for `target_dir`: the filesystem's locality, then the probe.
/// An error means the probe could not run.
fn shows_reads(target_dir: &Path) -> std::io::Result<bool> {
    let local = matches!(
        crate::cache_fs::classify(&crate::cache_fs::probe(target_dir)),
        crate::cache_fs::CacheFsVerdict::Local
    );
    can_prune(local, || probe_reads(target_dir))
}

/// Pruning needs a local filesystem, where Cargo locks its build
/// directories, that also shows reads. `reads` is only asked when local.
fn can_prune(local: bool, reads: impl FnOnce() -> std::io::Result<bool>) -> std::io::Result<bool> {
    Ok(local && reads()?)
}

/// Arm `target_dir`, wait out `window`, then remove what was not used; the
/// part of [`prune`] after the filesystem was found to show reads.
fn judge(cache_dir: &Path, target_dir: &Path, window: Duration, now: SystemTime) -> Pruned {
    judge_with(cache_dir, target_dir, window, now, write_armed)
}

/// [`judge`], recording the arming with `write`.
fn judge_with(
    cache_dir: &Path,
    target_dir: &Path,
    window: Duration,
    now: SystemTime,
    write: impl FnOnce(&Path, SystemTime) -> anyhow::Result<()>,
) -> Pruned {
    let record = armed_record(cache_dir, target_dir);
    let armed = match step(read_armed(&record), now, window) {
        Step::Wait => return Pruned::default(),
        Step::Arm => None,
        Step::Judge(armed) => Some(armed),
    };
    // The old record goes before anything is armed again. A profile a build
    // held was neither judged nor armed, and with an old record that would
    // not go, nothing was armed: recording now would vouch for units never
    // armed, so the next check tries again.
    let (pruned, complete) = sweep(target_dir, armed, || forget_armed(&record));
    if !complete {
        return pruned;
    }
    // On failure no record is left, and the next check arms from scratch.
    if let Err(error) = write(&record, now) {
        tracing::debug!(
            "could not record when {} was armed: {error:#}",
            target_dir.display()
        );
    }
    pruned
}

/// What [`prune`] would remove from `target_dir` at `now` for `window`. Reads
/// only: nothing is removed or armed, and no lock is taken.
pub(crate) fn preview(
    cache_dir: &Path,
    target_dir: &Path,
    window: Duration,
    now: SystemTime,
) -> Pruned {
    let Step::Judge(armed) = step(
        read_armed(&armed_record(cache_dir, target_dir)),
        now,
        window,
    ) else {
        return Pruned::default();
    };
    let mut unused = Pruned::default();
    for profile in profiles(target_dir) {
        let outputs = outputs(&profile);
        for unit in units(&profile) {
            if let Some((_, bytes)) = stale(&unit, &outputs, armed) {
                unused.units += 1;
                unused.bytes += bytes;
            } else {
                unused.used += 1;
            }
        }
    }
    unused
}

/// The parts of `unit` and their bytes, when no build used it since `armed`.
fn stale(unit: &Unit, outputs: &Outputs, armed: SystemTime) -> Option<(Vec<PathBuf>, u64)> {
    if used_since(&unit.fingerprint(), armed) {
        return None;
    }
    let parts = unit.parts(outputs);
    let bytes = parts.iter().map(|part| size(part)).sum();
    Some((parts, bytes))
}

/// Hold every profile before removing or re-arming units. A partial pass must
/// not reset a used unit's access time while keeping the old arming record.
/// `false` when any profile is busy, with every unit left untouched. The
/// unused units go next; then `before_arming` decides whether the rest are
/// armed again, and `false` from it leaves them as they are.
fn sweep(
    target_dir: &Path,
    armed: Option<SystemTime>,
    before_arming: impl FnOnce() -> bool,
) -> (Pruned, bool) {
    let mut pruned = Pruned::default();
    let mut held = Vec::new();
    for profile in profiles(target_dir) {
        let Some(locks) = hold(&profile) else {
            return (pruned, false);
        };
        held.push((profile, locks));
    }
    let mut kept = Vec::new();
    for (profile, _locks) in &held {
        let outputs = outputs(profile);
        for unit in units(profile) {
            if let Some((parts, bytes)) = armed.and_then(|armed| stale(&unit, &outputs, armed)) {
                if remove(&parts).is_ok() {
                    pruned.units += 1;
                    pruned.bytes += bytes;
                }
                continue;
            }
            if armed.is_some() {
                pruned.used += 1;
            }
            kept.push(unit.fingerprint());
        }
    }
    if !before_arming() {
        return (pruned, false);
    }
    for fingerprint in kept {
        arm(&fingerprint);
    }
    (pruned, true)
}

/// Cargo locks this process holds, released when dropped.
pub(crate) struct Held(Vec<std::fs::File>);

impl Drop for Held {
    fn drop(&mut self) {
        // Closing our descriptor is insufficient if a concurrent fork still
        // holds a duplicate. Release ownership before that child reaches exec.
        for file in &self.0 {
            let _ = file.unlock();
        }
    }
}

/// Take every Cargo lock of `profile` without waiting, creating any that is
/// missing. `None` while a build holds one.
pub(crate) fn hold(profile: &Path) -> Option<Held> {
    hold_with(profile, false)
}

fn hold_with(profile: &Path, verified: bool) -> Option<Held> {
    #[cfg(not(target_os = "linux"))]
    if verified {
        return None;
    }
    let mut held = Held(Vec::new());
    for name in LOCKS {
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(target_os = "linux")]
        if verified {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(profile.join(name)).ok()?;
        if verified && !file.metadata().ok()?.is_file() {
            return None;
        }
        file.try_lock().ok()?;
        held.0.push(file);
    }
    Some(held)
}

/// Remove `parts` in order, stopping at the first failure.
fn remove(parts: &[PathBuf]) -> std::io::Result<()> {
    for part in parts {
        let removed = match std::fs::symlink_metadata(part) {
            Ok(metadata) if metadata.is_dir() => std::fs::remove_dir_all(part),
            Ok(_) => std::fs::remove_file(part),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        };
        removed?;
    }
    Ok(())
}

/// Bytes under `path`, symbolic links not followed.
fn size(path: &Path) -> u64 {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => entries(path).iter().map(|entry| size(entry)).sum(),
        Ok(metadata) => metadata.len(),
        Err(_) => 0,
    }
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
        .unwrap_or_default();
    paths.sort();
    paths
}

fn subdirectories(dir: &Path) -> Vec<PathBuf> {
    entries(dir)
        .into_iter()
        .filter(|path| std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()))
        .collect()
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "0123456789abcdef";
    const NEW: &str = "fedcba9876543210";
    const DAY: u64 = 86_400;

    fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn ago(days: u64) -> SystemTime {
        SystemTime::now() - Duration::from_secs(days * DAY)
    }

    /// Set every file under `dir` to have been read and written at `at`.
    fn set_times(dir: &Path, at: SystemTime) {
        let time = filetime::FileTime::from_system_time(at);
        for entry in entries(dir) {
            if entry.is_dir() {
                set_times(&entry, at);
            } else {
                filetime::set_file_times(&entry, time, time).unwrap();
            }
        }
    }

    /// A shared-layout profile with units `OLD` and `NEW` of `serde`, and an
    /// output of another crate that happens to carry `OLD`.
    fn shared_profile(profile: &Path) {
        for hash in [OLD, NEW] {
            let name = format!("serde-{hash}");
            write(
                &profile.join(".fingerprint").join(&name).join("lib-serde"),
                "fp",
            );
            write(&profile.join("build").join(&name).join("output"), "");
            write(
                &profile.join("deps").join(format!("libserde-{hash}.rlib")),
                "rlib",
            );
            write(&profile.join("deps").join(format!("serde-{hash}.d")), "d");
        }
        write(&profile.join(format!("deps/libother-{OLD}.rlib")), "keep");
        write(&profile.join("deps/libplain.rlib"), "keep");
    }

    fn per_unit_profile(profile: &Path) {
        for hash in [OLD, NEW] {
            let unit = profile.join("build/serde").join(hash);
            write(&unit.join("fingerprint/lib-serde"), "fp");
            write(&unit.join("out/libserde.rlib"), "rlib-bytes");
        }
    }

    #[cfg(target_os = "linux")]
    fn simulated_read(path: &Path) -> std::io::Result<()> {
        filetime::set_file_atime(path, filetime::FileTime::now())
    }

    #[cfg(target_os = "linux")]
    fn test_limits() -> VerifiedWatchLimits {
        let limit = VerifiedWatchBudget {
            max_entries: 200_000,
            max_duration: Duration::from_secs(120),
        };
        VerifiedWatchLimits {
            observation: limit,
            final_check: limit,
        }
    }

    #[cfg(target_os = "linux")]
    fn verified_test_watch(
        cache: &Path,
        target: &Path,
        now: SystemTime,
        boot: Option<&str>,
    ) -> Option<VerifiedIdle> {
        verified_test_watch_with_limits(cache, target, now, boot, test_limits())
    }

    #[cfg(target_os = "linux")]
    fn verified_test_watch_with_limits(
        cache: &Path,
        target: &Path,
        now: SystemTime,
        boot: Option<&str>,
        limits: VerifiedWatchLimits,
    ) -> Option<VerifiedIdle> {
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            limits,
            boot: &|| boot.map(str::to_owned),
            uptime: &|| now.duration_since(SystemTime::UNIX_EPOCH).ok(),
            probe: &|_| Ok(true),
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &write_verified,
        };
        verified_watch_with(
            cache,
            target,
            now,
            SystemTime::UNIX_EPOCH,
            Duration::from_secs(12 * 3600),
            &ops,
        )
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn practical_watch_can_observe_without_access_times() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        shared_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let uptime = std::cell::Cell::new(Duration::from_secs(DAY));
        let ops = VerifiedOps {
            epoch: b"practical",
            limits: test_limits(),
            boot: &|| Some("boot-a".into()),
            uptime: &|| Some(uptime.get()),
            probe: &|_| Ok(false),
            arm: &verified_arm_file,
            read: &verified_read_file,
            write: &write_verified,
        };
        let window = Duration::from_secs(12 * 3600);
        assert!(
            verified_watch_with(&cache, &target, start, SystemTime::UNIX_EPOCH, window, &ops)
                .is_none()
        );
        assert!(
            verified_watch_with_policy(
                &cache,
                &target,
                start,
                SystemTime::UNIX_EPOCH,
                window,
                &ops,
                true
            )
            .is_none()
        );
        uptime.set(uptime.get() + window);
        assert!(
            verified_watch_with_policy(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops,
                true
            )
            .is_some()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn practical_watch_arms_large_output_directories_within_budget() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let deps = target.join("debug/deps");
        std::fs::create_dir(&deps).unwrap();
        for index in 0..45_000 {
            std::fs::write(deps.join(format!("output-{index}")), []).unwrap();
        }
        let start = SystemTime::now();
        let uptime = std::cell::Cell::new(Duration::from_secs(DAY));
        let limit = VerifiedWatchBudget {
            max_entries: 200_000,
            max_duration: Duration::from_secs(5),
        };
        let ops = VerifiedOps {
            epoch: b"adoption",
            limits: VerifiedWatchLimits {
                observation: limit,
                final_check: limit,
            },
            boot: &|| Some("boot-a".into()),
            uptime: &|| Some(uptime.get()),
            probe: &|_| Ok(true),
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &write_verified,
        };
        let window = Duration::from_secs(1);
        assert!(
            verified_watch_with_policy(
                &cache,
                &target,
                start,
                SystemTime::UNIX_EPOCH,
                window,
                &ops,
                true
            )
            .is_none()
        );
        assert!(
            verified_record(&cache, &target).exists(),
            "watch was not armed"
        );
        uptime.set(uptime.get() + window);
        assert!(
            verified_watch_with_policy(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops,
                true
            )
            .is_some()
        );
    }

    #[cfg(target_os = "linux")]
    fn assert_lock_in_child(path: &Path, available: bool) {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("unit_prune::tests::verified_lock_child")
            .env("KACHE_TEST_LOCK_PATH", path)
            .env("KACHE_TEST_LOCK_AVAILABLE", available.to_string())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("running 1 test"),
            "child failed: {}\n{}",
            stdout,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_lock_child() {
        let Some(path) = std::env::var_os("KACHE_TEST_LOCK_PATH") else {
            return;
        };
        let mut options = std::fs::OpenOptions::new();
        if Path::new(&path).is_dir() {
            options.read(true);
        } else {
            options.write(true);
        }
        let file = options.open(path).unwrap();
        let available = std::env::var("KACHE_TEST_LOCK_AVAILABLE").unwrap() == "true";
        match file.try_lock() {
            Ok(()) => {
                assert!(available, "lock was unexpectedly available");
                file.unlock().unwrap();
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                assert!(!available, "lock was unexpectedly held");
            }
            Err(error) => panic!("could not test lock: {error}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_does_not_block_an_unrelated_cargo_lease_during_observation() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let now = SystemTime::now() - Duration::from_secs(2 * DAY);
        let alias_parent = dir.path().join("alias");
        std::os::unix::fs::symlink(dir.path(), &alias_parent).unwrap();
        let alias = alias_parent.join("target");
        let other_cache = dir.path().join("other-cache");
        let (paused_tx, paused_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let (acquired_tx, acquired_rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let cache = &cache;
            let target = &target;
            scope.spawn(move || {
                let first = std::cell::Cell::new(true);
                let ops = VerifiedOps {
                    epoch: b"epoch-a",
                    limits: test_limits(),
                    boot: &|| Some("boot-a".to_owned()),
                    uptime: &|| {
                        if first.replace(false) {
                            paused_tx.send(()).unwrap();
                            resume_rx.recv().unwrap();
                        }
                        now.duration_since(SystemTime::UNIX_EPOCH).ok()
                    },
                    probe: &|_| Ok(true),
                    arm: &verified_arm_file,
                    read: &|file, _| simulated_read(file),
                    write: &write_verified,
                };
                verified_watch_with(
                    cache,
                    target,
                    now,
                    SystemTime::UNIX_EPOCH,
                    Duration::from_secs(12 * 3600),
                    &ops,
                )
            });
            paused_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            scope.spawn(move || {
                let _lease =
                    crate::target_use::shared(cache, "unrelated Cargo", &mut std::io::sink())
                        .unwrap();
                acquired_tx.send(()).unwrap();
            });
            let acquired_while_paused = acquired_rx.recv_timeout(Duration::from_secs(2)).is_ok();
            let competing_watcher = verified_test_watch(&other_cache, &alias, now, Some("boot-a"));
            let competing_record = verified_record(&other_cache, &alias).exists();
            resume_tx.send(()).unwrap();
            assert!(
                acquired_while_paused,
                "observation blocked an unrelated Cargo lease"
            );
            assert!(competing_watcher.is_none());
            assert!(!competing_record, "competing watcher reached record I/O");
        });
        assert!(verified_test_watch(&other_cache, &alias, now, Some("boot-a")).is_none());
        assert!(verified_record(&other_cache, &alias).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_and_waiting_cargo_do_not_block_on_holder_fifo() {
        use std::io::Read;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::FileTypeExt;

        let Some(fixture) = std::env::var_os("KACHE_TEST_WATCH_FIFO_DIR") else {
            let dir = tempfile::tempdir().unwrap();
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("unit_prune::tests::verified_watch_and_waiting_cargo_do_not_block_on_holder_fifo")
                .arg("--nocapture")
                .env("KACHE_TEST_WATCH_FIFO_DIR", dir.path())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    let output = child.wait_with_output().unwrap();
                    panic!(
                        "watch or waiting Cargo blocked on the holder FIFO: {} {}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "child failed: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        };

        let cache = Path::new(&fixture).join("cache");
        let target = Path::new(&fixture).join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        let fifo = cache.join("target-use.holder");
        let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: path is a NUL-terminated name inside the isolated test directory.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let guard = verified_test_watch(&cache, &target, start + window, Some("boot-a"))
            .expect("an idle target should produce a guard");
        assert!(
            std::fs::symlink_metadata(&fifo)
                .unwrap()
                .file_type()
                .is_fifo()
        );

        let (mut reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        reader
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let cache_for_thread = cache.clone();
        let cargo = std::thread::spawn(move || {
            crate::target_use::shared(&cache_for_thread, "cargo build", &mut writer).unwrap()
        });
        let expected = b"kache: waiting for target cleanup to finish\n";
        let mut notice = vec![0; expected.len()];
        reader
            .read_exact(&mut notice)
            .expect("Cargo notice blocked on the FIFO");
        assert_eq!(&notice, expected);
        assert!(!cargo.is_finished());
        drop(guard);
        let lease = cargo.join().unwrap();
        assert!(crate::target_use::try_exclusive(&cache).unwrap().is_none());
        drop(lease);
        assert!(
            std::fs::symlink_metadata(&fifo)
                .unwrap()
                .file_type()
                .is_fifo()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_enumeration_stops_at_the_caller_budget() {
        let dir = tempfile::tempdir().unwrap();
        let unknown = dir.path().join("unknown/nested");
        for index in 0..80 {
            write(&unknown.join(format!("file-{index}")), "data");
        }
        let mut small = VerifiedBudget::new(VerifiedWatchBudget {
            max_entries: 10,
            max_duration: Duration::from_secs(10),
        });
        assert!(verified_entries(&unknown, &mut small).is_none());
        let mount = verified_mount_id(dir.path()).unwrap();
        let mut small = VerifiedBudget::new(VerifiedWatchBudget {
            max_entries: 10,
            max_duration: Duration::from_secs(10),
        });
        assert!(
            verified_unrecognized_build_entry(&dir.path().join("unknown"), mount, &mut small)
                .is_none()
        );
        let mut ample = VerifiedBudget::new(test_limits().observation);
        assert!(
            verified_unrecognized_build_entry(&dir.path().join("unknown"), mount, &mut ample)
                .is_some()
        );

        let fingerprint = dir.path().join("fingerprint");
        write(&fingerprint.join("lib-package"), "marker");
        for index in 0..80 {
            write(&fingerprint.join(format!("extra-{index}")), "data");
        }
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::metadata(dir.path()).unwrap();
        let profiles = [VerifiedProfile {
            path: dir.path().to_path_buf(),
            dev: metadata.dev(),
            ino: metadata.ino(),
            fingerprints: vec![fingerprint],
        }];
        let mut small = VerifiedBudget::new(VerifiedWatchBudget {
            max_entries: 10,
            max_duration: Duration::from_secs(10),
        });
        assert!(verified_fingerprints(&profiles, mount, &mut small).is_none());
        let mut ample = VerifiedBudget::new(test_limits().observation);
        assert_eq!(
            verified_fingerprints(&profiles, mount, &mut ample)
                .unwrap()
                .0
                .len(),
            81
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_bounds_record_input_before_scanning() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        let record = verified_record(&cache, &target);
        write(&record, &"x".repeat(32_768));
        let boot_called = std::cell::Cell::new(false);
        let mut limits = test_limits();
        limits.observation.max_entries = 2;
        let now = SystemTime::now();
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            limits,
            boot: &|| {
                boot_called.set(true);
                Some("boot-a".to_owned())
            },
            uptime: &|| now.duration_since(SystemTime::UNIX_EPOCH).ok(),
            probe: &|_| Ok(true),
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &write_verified,
        };
        assert!(
            verified_watch_with(
                &cache,
                &target,
                now,
                SystemTime::UNIX_EPOCH,
                Duration::from_secs(1),
                &ops
            )
            .is_none()
        );
        assert!(!boot_called.get());
        assert!(!record.exists());
        assert_verified_locks_released(&cache, &target);
    }

    #[cfg(target_os = "linux")]
    fn assert_verified_locks_released(cache: &Path, target: &Path) {
        assert_lock_in_child(target, true);
        let locks = hold_with(&target.join("debug"), true).unwrap();
        let reservation = crate::target_use::try_exclusive(cache).unwrap().unwrap();
        drop((locks, reservation));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_observes_while_busy_and_releases_locks_on_budget_exhaustion() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        let shared =
            crate::target_use::shared(&cache, "unrelated Cargo", &mut std::io::sink()).unwrap();
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        assert!(verified_record(&cache, &target).exists());
        assert!(verified_test_watch(&cache, &target, start + window, Some("boot-a")).is_none());
        assert!(verified_record(&cache, &target).exists());
        assert_lock_in_child(&target, true);
        drop(shared);

        let mut limits = test_limits();
        limits.final_check.max_entries = 1;
        assert!(
            verified_test_watch_with_limits(
                &cache,
                &target,
                start + window,
                Some("boot-a"),
                limits
            )
            .is_none()
        );
        assert!(!verified_record(&cache, &target).exists());
        assert_verified_locks_released(&cache, &target);

        assert!(verified_test_watch(&cache, &target, start + window, Some("boot-a")).is_none());
        let mut limits = test_limits();
        limits.observation.max_entries = 1;
        assert!(
            verified_test_watch_with_limits(
                &cache,
                &target,
                start + 2 * window,
                Some("boot-a"),
                limits
            )
            .is_none()
        );
        assert!(!verified_record(&cache, &target).exists());
        assert_verified_locks_released(&cache, &target);
        assert!(verified_test_watch(&cache, &target, start + 2 * window, Some("boot-a")).is_none());
        assert!(verified_test_watch(&cache, &target, start + 3 * window, Some("boot-a")).is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_rechecks_changed_fingerprints_after_reservation() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        let fingerprint = unit_named(&target.join("debug"), NEW)
            .fingerprint()
            .join("lib-serde");
        let changed = std::cell::Cell::new(false);
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            limits: test_limits(),
            boot: &|| {
                if crate::target_use::try_exclusive(&cache).unwrap().is_none()
                    && !changed.replace(true)
                {
                    simulated_read(&fingerprint).unwrap();
                }
                Some("boot-a".to_owned())
            },
            uptime: &|| (start + window).duration_since(SystemTime::UNIX_EPOCH).ok(),
            probe: &|_| Ok(true),
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &write_verified,
        };
        assert!(
            verified_watch_with(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_none()
        );
        assert!(changed.get(), "did not reach the final reservation");
        assert!(!verified_record(&cache, &target).exists());
        assert_verified_locks_released(&cache, &target);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_releases_reservation_when_final_time_budget_expires() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        let observed = std::cell::Cell::new(false);
        let mut limits = test_limits();
        limits.final_check.max_duration = Duration::from_millis(20);
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            limits,
            boot: &|| {
                if crate::target_use::try_exclusive(&cache).unwrap().is_none() {
                    observed.set(true);
                    std::thread::sleep(Duration::from_millis(40));
                }
                Some("boot-a".to_owned())
            },
            uptime: &|| (start + window).duration_since(SystemTime::UNIX_EPOCH).ok(),
            probe: &|_| Ok(true),
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &write_verified,
        };
        assert!(
            verified_watch_with(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_none()
        );
        assert!(observed.get(), "did not reach the final reservation");
        assert!(!verified_record(&cache, &target).exists());
        assert_verified_locks_released(&cache, &target);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "synthetic filesystem benchmark"]
    fn verified_watch_benchmark_synthetic_fingerprints() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        for index in 0..1_000_u64 {
            let name = format!("package-{index:016x}");
            let fingerprint = profile.join(".fingerprint").join(&name);
            for file in [
                "lib-package",
                "lib-package.json",
                "dep-lib-package",
                "invoked.timestamp",
            ] {
                write(&fingerprint.join(file), "fingerprint");
            }
            write(&profile.join("build").join(&name).join("output"), "output");
            write(
                &profile
                    .join("deps")
                    .join(format!("libpackage-{index:016x}.rlib")),
                "output",
            );
            write(
                &profile.join("deps").join(format!("package-{index:016x}.d")),
                "output",
            );
        }
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        let timer = std::time::Instant::now();
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        let arming = timer.elapsed();
        let final_started = std::cell::Cell::new(None);
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            limits: test_limits(),
            boot: &|| {
                if crate::target_use::try_exclusive(&cache).unwrap().is_none()
                    && final_started.get().is_none()
                {
                    final_started.set(Some(std::time::Instant::now()));
                }
                Some("boot-a".to_owned())
            },
            uptime: &|| (start + window).duration_since(SystemTime::UNIX_EPOCH).ok(),
            probe: &|_| Ok(true),
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &write_verified,
        };
        let timer = std::time::Instant::now();
        let guard = verified_watch_with(
            &cache,
            &target,
            start + window,
            SystemTime::UNIX_EPOCH,
            window,
            &ops,
        )
        .unwrap();
        let verification = timer.elapsed();
        let final_revalidation = final_started.get().unwrap().elapsed();
        eprintln!(
            "synthetic: 1000 fingerprints, 4000 fingerprint files, 1000 build dirs, 2000 outputs; arming={arming:?}, verification={verification:?}, final-revalidation={final_revalidation:?}"
        );
        drop(guard);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_rejects_a_lock_replaced_during_the_probe() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        let lock = profile.join(LOCKS[0]);
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            boot: &|| Some("boot-a".to_owned()),
            limits: test_limits(),
            uptime: &|| (start + window).duration_since(SystemTime::UNIX_EPOCH).ok(),
            probe: &|_| {
                assert_lock_in_child(&lock, false);
                std::fs::rename(&lock, dir.path().join("old-lock"))?;
                std::fs::write(&lock, "replacement")?;
                assert_lock_in_child(&lock, true);
                Ok(true)
            },
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &write_verified,
        };
        assert!(
            verified_watch_with(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_none()
        );
        assert!(!verified_record(&cache, &target).exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_guard_rechecks_every_lock_under_a_renamed_root() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        for profile in ["debug", "triple/release"] {
            per_unit_profile(&target.join(profile));
        }
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        let guard = verified_test_watch(&cache, &target, start + window, Some("boot-a")).unwrap();
        assert!(guard.locks_match(&target));
        assert!(guard.locks_match(&target.join(".")));
        assert_lock_in_child(&target, false);

        for profile in ["debug", "triple/release"] {
            for name in LOCKS {
                let lock = target.join(profile).join(name);
                let old_lock = dir.path().join("old-lock");
                assert_lock_in_child(&lock, false);
                std::fs::rename(&lock, &old_lock).unwrap();
                assert!(!guard.locks_match(&target), "missing {profile}/{name}");
                symlink(&old_lock, &lock).unwrap();
                assert!(!guard.locks_match(&target), "symlink {profile}/{name}");
                std::fs::remove_file(&lock).unwrap();
                std::fs::create_dir(&lock).unwrap();
                assert!(!guard.locks_match(&target), "directory {profile}/{name}");
                std::fs::remove_dir(&lock).unwrap();
                write(&lock, "replacement");
                assert_lock_in_child(&old_lock, false);
                assert_lock_in_child(&lock, true);
                assert!(!guard.locks_match(&target), "replaced {profile}/{name}");
                std::fs::remove_file(&lock).unwrap();
                std::fs::rename(&old_lock, &lock).unwrap();
                assert!(guard.locks_match(&target), "restored {profile}/{name}");
            }
        }

        let profile = target.join("triple/release");
        let moved_profile = dir.path().join("old-profile");
        std::fs::rename(&profile, &moved_profile).unwrap();
        std::fs::create_dir(&profile).unwrap();
        for name in LOCKS {
            std::fs::hard_link(moved_profile.join(name), profile.join(name)).unwrap();
        }
        assert!(
            !guard.locks_match(&target),
            "replacement profile with original locks"
        );
        for name in LOCKS {
            std::fs::remove_file(profile.join(name)).unwrap();
        }
        std::fs::remove_dir(&profile).unwrap();
        std::fs::rename(&moved_profile, &profile).unwrap();
        assert!(guard.locks_match(&target));

        let triple = target.join("triple");
        let moved_triple = dir.path().join("old-triple");
        std::fs::rename(&triple, &moved_triple).unwrap();
        symlink(&moved_triple, &triple).unwrap();
        assert!(!guard.locks_match(&target), "symlinked profile ancestor");
        std::fs::remove_file(&triple).unwrap();
        std::fs::rename(&moved_triple, &triple).unwrap();
        assert!(guard.locks_match(&target));

        let renamed = dir.path().join("renamed-target");
        std::fs::rename(&target, &renamed).unwrap();
        assert!(!guard.locks_match(&target));
        assert!(guard.locks_match(&renamed));
        symlink(&renamed, &target).unwrap();
        assert!(!guard.locks_match(&target), "symlinked target root");
        assert!(
            !guard.locks_match(&target.join(".")),
            "symlinked target root with trailing dot"
        );
        assert!(
            !guard.locks_match(&target.join("../renamed-target")),
            "target root containing parent traversal"
        );
        std::fs::remove_file(&target).unwrap();
        for profile in ["debug", "triple/release"] {
            per_unit_profile(&target.join(profile));
            drop(hold(&target.join(profile)).unwrap());
        }
        for profile in ["debug", "triple/release"] {
            for name in LOCKS {
                let replacement = target.join(profile).join(name);
                std::fs::remove_file(&replacement).unwrap();
                std::fs::hard_link(renamed.join(profile).join(name), replacement).unwrap();
            }
        }
        assert!(
            !guard.locks_match(&target),
            "replacement target root with original locks"
        );
        assert_lock_in_child(&renamed, false);
        assert_lock_in_child(&renamed.join("debug").join(LOCKS[0]), false);
        drop(guard);
        assert_lock_in_child(&renamed, true);
        for profile in ["debug", "triple/release"] {
            for name in LOCKS {
                assert_lock_in_child(&renamed.join(profile).join(name), true);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_lock_acquisition_refuses_symlinks_and_nonregular_files() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{OpenOptionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("profile");
        std::fs::create_dir(&profile).unwrap();
        let original = dir.path().join("original");
        write(&original, "lock");
        let lock = profile.join(LOCKS[0]);
        symlink(&original, &lock).unwrap();
        assert!(hold_with(&profile, true).is_none());
        assert!(hold(&profile).is_some());
        std::fs::remove_file(&lock).unwrap();
        std::fs::create_dir(&lock).unwrap();
        assert!(hold_with(&profile, true).is_none());
        std::fs::remove_dir(&lock).unwrap();
        let path = std::ffi::CString::new(lock.as_os_str().as_bytes()).unwrap();
        // SAFETY: path is NUL-terminated and names a file in the test directory.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let _reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&lock)
            .unwrap();
        assert!(hold_with(&profile, true).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_forgets_a_record_if_a_lock_changes_while_writing_it() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        let lock = profile.join(LOCKS[0]);
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            boot: &|| Some("boot-a".to_owned()),
            limits: test_limits(),
            uptime: &|| (start + window).duration_since(SystemTime::UNIX_EPOCH).ok(),
            probe: &|_| Ok(true),
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &|path, record| {
                write_verified(path, record)?;
                std::fs::rename(&lock, dir.path().join("old-lock"))?;
                std::fs::write(&lock, "replacement")?;
                Ok(())
            },
        };
        assert!(
            verified_watch_with(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_none()
        );
        assert!(!verified_record(&cache, &target).exists());
        assert!(verified_test_watch(&cache, &target, start + window, Some("boot-a")).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_restarts_the_twelve_hour_window_after_a_read() {
        for layout in [shared_profile as fn(&Path), per_unit_profile] {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            let target = dir.path().join("target");
            layout(&target.join("debug"));
            set_times(&target, ago(40));
            let start = SystemTime::now() - Duration::from_secs(20 * 3600);
            let hours = |n: u64| Duration::from_secs(n * 3600);
            assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
            assert!(
                verified_test_watch(&cache, &target, start + hours(11), Some("boot-a")).is_none()
            );
            let guard =
                verified_test_watch(&cache, &target, start + hours(12), Some("boot-a")).unwrap();
            assert_eq!(guard.since(), start);
            assert!(crate::target_use::try_exclusive(&cache).unwrap().is_none());
            assert!(hold(&target.join("debug")).is_none());
            drop(guard);
            let fingerprint = unit_named(&target.join("debug"), NEW).fingerprint();
            simulated_read(entries(&fingerprint).first().unwrap()).unwrap();
            assert!(
                verified_test_watch(&cache, &target, start + hours(13), Some("boot-a")).is_none()
            );
            assert!(
                verified_test_watch(&cache, &target, start + hours(24), Some("boot-a")).is_none()
            );
            let guard =
                verified_test_watch(&cache, &target, start + hours(25), Some("boot-a")).unwrap();
            assert_eq!(guard.since(), start + hours(13));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_uses_boot_time_for_the_idle_window() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let now = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        let uptime = std::cell::Cell::new(Duration::from_secs(DAY));
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            boot: &|| Some("boot-a".to_owned()),
            limits: test_limits(),
            uptime: &|| Some(uptime.get()),
            probe: &|_| Ok(true),
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &write_verified,
        };
        assert!(
            verified_watch_with(&cache, &target, now, SystemTime::UNIX_EPOCH, window, &ops)
                .is_none()
        );
        uptime.set(uptime.get() + Duration::from_secs(3600));
        assert!(
            verified_watch_with(
                &cache,
                &target,
                now + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_none()
        );
        uptime.set(Duration::from_secs(DAY) + window);
        assert!(
            verified_watch_with(
                &cache,
                &target,
                now + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_some()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_restarts_after_an_observation_epoch_change() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        let watch = |epoch: &[u8], now: SystemTime| {
            let ops = VerifiedOps {
                epoch,
                limits: test_limits(),
                boot: &|| Some("boot-a".to_owned()),
                uptime: &|| now.duration_since(SystemTime::UNIX_EPOCH).ok(),
                probe: &|_| Ok(true),
                arm: &verified_arm_file,
                read: &|file, _| simulated_read(file),
                write: &write_verified,
            };
            verified_watch_with(&cache, &target, now, SystemTime::UNIX_EPOCH, window, &ops)
        };
        assert!(watch(b"epoch-a", start).is_none());
        assert!(watch(b"epoch-a", start + window).is_some());
        assert!(watch(b"epoch-b", start + window).is_none());
        assert!(watch(b"epoch-b", start + 2 * window).is_some());
        assert!(watch(b"", start + 2 * window).is_none());
        assert!(watch(b"epoch-b", start + 2 * window).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_never_carries_evidence_across_boots() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let later = start + Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        assert!(verified_test_watch(&cache, &target, later, Some("boot-b")).is_none());
        let after_window = later + Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, after_window, Some("boot-b")).is_some());
        assert!(verified_test_watch(&cache, &target, after_window, None).is_none());
        assert!(verified_test_watch(&cache, &target, after_window, Some("boot-b")).is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_fails_closed_on_probe_arming_and_record_errors() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        let now = start + window;
        let boot = || Some("boot-a".to_owned());
        let uptime = || now.duration_since(SystemTime::UNIX_EPOCH).ok();
        let good_probe = |_: &Path| Ok(true);
        let bad_probe = |_: &Path| Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        let no_reads = |_: &Path| Ok(false);
        let bad_arm = |_: &Path, _: &std::fs::Metadata| {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        let bad_read = |_: &Path, _: &std::fs::Metadata| {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        let hidden_read = |_: &Path, _: &std::fs::Metadata| Ok(());
        let fake_read = |file: &Path, _: &std::fs::Metadata| simulated_read(file);
        let bad_write = |_: &Path, _: &VerifiedRecord| Err(anyhow::anyhow!("write failed"));
        for (probe, arm, read, write) in [
            (
                &bad_probe as &dyn Fn(&Path) -> _,
                &verified_arm_file as &dyn Fn(&Path, &std::fs::Metadata) -> _,
                &fake_read as &dyn Fn(&Path, &std::fs::Metadata) -> _,
                &write_verified as &dyn Fn(&Path, &VerifiedRecord) -> _,
            ),
            (&no_reads, &verified_arm_file, &fake_read, &write_verified),
            (&good_probe, &bad_arm, &fake_read, &write_verified),
            (&good_probe, &verified_arm_file, &bad_read, &write_verified),
            (
                &good_probe,
                &verified_arm_file,
                &hidden_read,
                &write_verified,
            ),
            (&good_probe, &verified_arm_file, &fake_read, &bad_write),
        ] {
            assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
            read_now(&unit_named(&target.join("debug"), NEW));
            let ops = VerifiedOps {
                epoch: b"epoch-a",
                limits: test_limits(),
                boot: &boot,
                uptime: &uptime,
                probe,
                arm,
                read,
                write,
            };
            assert!(
                verified_watch_with(&cache, &target, now, SystemTime::UNIX_EPOCH, window, &ops)
                    .is_none()
            );
            assert!(verified_test_watch(&cache, &target, now, Some("boot-a")).is_none());
            std::fs::remove_file(verified_record(&cache, &target)).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_detects_rearming_set_changes_and_target_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        let mut now = SystemTime::now() - Duration::from_secs(4 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, now, Some("boot-a")).is_none());
        for change in 0..3 {
            now += window;
            match change {
                0 => {
                    read_now(&unit_named(&target.join("debug"), NEW));
                    sweep(&target, None, || true);
                }
                1 => {
                    let fingerprint = unit_named(&target.join("debug"), NEW).fingerprint();
                    write(&fingerprint.join("new"), "new");
                    set_times(&fingerprint, ago(40));
                }
                _ => {
                    std::fs::rename(&target, dir.path().join("old-target")).unwrap();
                    per_unit_profile(&target.join("debug"));
                    set_times(&target, ago(40));
                }
            }
            assert!(
                verified_test_watch(&cache, &target, now, Some("boot-a")).is_none(),
                "change {change}"
            );
            assert_eq!(
                verified_test_watch(&cache, &target, now + window, Some("boot-a"))
                    .unwrap()
                    .since(),
                now
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_rejects_missing_empty_and_unknown_fingerprints() {
        for per_unit in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            let target = dir.path().join("target");
            let profile = target.join("debug");
            if per_unit {
                per_unit_profile(&profile);
            } else {
                shared_profile(&profile);
            }
            set_times(&target, ago(40));
            let now = SystemTime::now() - Duration::from_secs(2 * DAY);
            let window = Duration::from_secs(12 * 3600);
            assert!(verified_test_watch(&cache, &target, now, Some("boot-a")).is_none());
            let fingerprint = unit_named(&profile, NEW).fingerprint();
            let file = fingerprint.join("lib-serde");
            std::fs::remove_file(&file).unwrap();
            assert!(verified_test_watch(&cache, &target, now + window, Some("boot-a")).is_none());
            assert!(!verified_record(&cache, &target).exists());
            std::fs::remove_dir(&fingerprint).unwrap();
            assert!(verified_test_watch(&cache, &target, now + window, Some("boot-a")).is_none());
            assert!(!verified_record(&cache, &target).exists());
            write(&file, "restored");
            set_times(&fingerprint, ago(40));
            assert!(verified_test_watch(&cache, &target, now + window, Some("boot-a")).is_none());
            let unknown = profile.join("build/unknown");
            write(&unknown.join("not-a-hash/fingerprint/file"), "unknown");
            assert!(
                verified_test_watch(&cache, &target, now + 2 * window, Some("boot-a")).is_none()
            );
            std::fs::remove_dir_all(unknown).unwrap();
            assert!(
                verified_test_watch(&cache, &target, now + 2 * window, Some("boot-a")).is_none()
            );
            assert!(
                verified_test_watch(&cache, &target, now + 3 * window, Some("boot-a")).is_some()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_accepts_disposable_contents_without_matching_output_names() {
        for layout in [shared_profile as fn(&Path), per_unit_profile] {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            let target = dir.path().join("target");
            let profile = target.join("debug");
            layout(&profile);
            let arbitrary = [
                target.join("notes.txt"),
                target.join("unrelated/nested/notes.txt"),
                profile.join("arbitrary-file"),
                profile.join(format!("deps/unrelated-{NEW}.unrecognized")),
                profile.join(format!("examples/renamed_example-{OLD}.d")),
                profile.join("build/unrelated-file"),
                profile.join("build/unrelated-dir/nested/file.txt"),
            ];
            for path in &arbitrary {
                write(path, "disposable");
            }
            let dest = profile.join(format!("deps/librenamed-{NEW}.rlib"));
            let staged =
                crate::prestage::staged_path(&dest, "0123456789abcdef0123456789abcdef").unwrap();
            write(&staged, "staged");
            set_times(&target, ago(40));
            let start = SystemTime::now() - Duration::from_secs(2 * DAY);
            let window = Duration::from_secs(12 * 3600);
            assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
            let guard =
                verified_test_watch(&cache, &target, start + window, Some("boot-a")).unwrap();
            assert_eq!(guard.since(), start);
            drop(guard);
            assert!(arbitrary.iter().all(|path| path.exists()));
            assert!(staged.exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_monitors_every_file_in_multiple_doc_markers() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        shared_profile(&profile);
        let fingerprint = profile.join(format!(".fingerprint/docs-{OLD}"));
        let markers = ["doc-lib-renamed", "doc-bin-different", "unrecognized-file"];
        for name in markers {
            write(&fingerprint.join(name), "marker");
        }
        set_times(&target, ago(40));
        let mut budget = VerifiedBudget::new(test_limits().observation);
        let profiles = verified_profiles(&target, &mut budget).unwrap();
        let (files, _) =
            verified_fingerprints(&profiles, verified_mount_id(&target).unwrap(), &mut budget)
                .unwrap();
        assert!(
            markers
                .iter()
                .all(|name| files.contains(&fingerprint.join(name)))
        );
        let mut start = SystemTime::now() - Duration::from_secs(4 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        for name in markers {
            assert!(verified_test_watch(&cache, &target, start + window, Some("boot-a")).is_some());
            simulated_read(&fingerprint.join(name)).unwrap();
            start += window;
            assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
        }
        assert_eq!(
            verified_test_watch(&cache, &target, start + window, Some("boot-a"))
                .unwrap()
                .since(),
            start
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_rejects_output_only_incomplete_fingerprints() {
        for per_unit in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            let target = dir.path().join("target");
            let profile = target.join("debug");
            if per_unit {
                per_unit_profile(&profile);
            } else {
                shared_profile(&profile);
            }
            let fingerprint = unit_named(&profile, NEW).fingerprint();
            std::fs::remove_file(fingerprint.join("lib-serde")).unwrap();
            for name in [
                "output-lib-serde",
                "dep-lib-serde",
                "lib-serde.json",
                "invoked.timestamp",
            ] {
                write(&fingerprint.join(name), "incomplete");
            }
            set_times(&target, ago(40));
            let start = SystemTime::now() - Duration::from_secs(2 * DAY);
            let window = Duration::from_secs(12 * 3600);
            assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
            assert!(!verified_record(&cache, &target).exists());
            assert!(verified_test_watch(&cache, &target, start + window, Some("boot-a")).is_none());
            assert!(!verified_record(&cache, &target).exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_rejects_symlinks_and_unknown_fingerprint_structure() {
        use std::os::unix::fs::symlink;

        for change in 0..10 {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            let target = dir.path().join("target");
            let profile = target.join("debug");
            shared_profile(&profile);
            set_times(&target, ago(40));
            let start = SystemTime::now() - Duration::from_secs(2 * DAY);
            let window = Duration::from_secs(12 * 3600);
            assert!(verified_test_watch(&cache, &target, start, Some("boot-a")).is_none());
            drop(verified_test_watch(&cache, &target, start + window, Some("boot-a")).unwrap());
            let fingerprint = unit_named(&profile, NEW).fingerprint();
            match change {
                0 => symlink(fingerprint.join("lib-serde"), fingerprint.join("link")).unwrap(),
                1 => symlink(
                    &fingerprint,
                    profile.join(format!(".fingerprint/other-{OLD}")),
                )
                .unwrap(),
                2 => symlink(fingerprint.join("lib-serde"), profile.join("deps/link")).unwrap(),
                3 => write(&profile.join(".fingerprint/unknown/lib-unknown"), "unknown"),
                4 => std::fs::create_dir(fingerprint.join("nested")).unwrap(),
                5 => symlink(&fingerprint, profile.join("build/link")).unwrap(),
                6 => write(
                    &profile.join("build/unrelated/nested/deeper/fingerprint/file"),
                    "unknown",
                ),
                7 => write(
                    &profile.join(format!("build/unrelated/{OLD}/out/file")),
                    "missing fingerprint",
                ),
                8 => {
                    let nested = profile.join("build/unrelated/nested");
                    std::fs::create_dir_all(&nested).unwrap();
                    symlink(&fingerprint, nested.join("link")).unwrap();
                }
                _ => {
                    use std::os::unix::ffi::OsStrExt;
                    let fifo = dir.path().join("fifo");
                    let path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
                    // SAFETY: path is NUL-terminated and names a file in the test directory.
                    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
                    let link = fingerprint.join("link-to-fifo");
                    symlink(&fifo, &link).unwrap();
                    assert!(verified_mount_id(&link).is_none());
                }
            }
            assert!(
                verified_test_watch(&cache, &target, start + 2 * window, Some("boot-a")).is_none(),
                "change {change}"
            );
            assert!(
                !verified_record(&cache, &target).exists(),
                "change {change}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_arming_forgets_legacy_evidence_and_busy_locks_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(40));
        let now = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        write_armed(&armed_record(&cache, &target), now - window).unwrap();
        read_now(&unit_named(&profile, NEW));
        assert!(verified_test_watch(&cache, &target, now, Some("boot-a")).is_none());
        assert_eq!(unused_since(&cache, &target), None);
        let locks = hold(&profile).unwrap();
        assert!(verified_test_watch(&cache, &target, now + window, Some("boot-a")).is_none());
        drop(locks);
        assert!(verified_test_watch(&cache, &target, now + window, Some("boot-a")).is_none());
        assert!(verified_test_watch(&cache, &target, now + 2 * window, Some("boot-a")).is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_observes_actual_fingerprint_reads_when_supported() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(40));
        if !verified_shows_reads(&target).unwrap() {
            return;
        }
        let start = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(
            verified_watch(
                &cache,
                &target,
                SystemTime::now(),
                SystemTime::UNIX_EPOCH,
                window,
                b"epoch-a",
                test_limits(),
            )
            .is_none()
        );
        assert!(verified_record(&cache, &target).exists());
        let uptime = std::cell::Cell::new(Duration::from_secs(DAY));
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            limits: test_limits(),
            boot: &linux_boot_id,
            uptime: &|| Some(uptime.get()),
            probe: &verified_shows_reads,
            arm: &verified_arm_file,
            read: &verified_read_file,
            write: &write_verified,
        };
        assert!(
            verified_watch_with(&cache, &target, start, SystemTime::UNIX_EPOCH, window, &ops)
                .is_none()
        );
        uptime.set(uptime.get() + window);
        assert!(
            verified_watch_with(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_some()
        );
        let fingerprint = unit_named(&profile, NEW).fingerprint();
        std::fs::read(fingerprint.join("lib-serde")).unwrap();
        assert!(
            verified_watch_with(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_none()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_observes_a_noop_cargo_build_with_renamed_targets() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("workspace");
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        std::fs::create_dir_all(&target).unwrap();
        if !verified_shows_reads(&target).unwrap() {
            eprintln!("skipping Cargo read observation: filesystem does not expose reads");
            return;
        }
        write(
            &workspace.join("Cargo.toml"),
            "[workspace]\nresolver = \"3\"\n\
             [package]\nname = \"package-name\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\
             [lib]\nname = \"renamed_library\"\n\
             [[example]]\nname = \"renamed-example\"\npath = \"examples/renamed.rs\"\n",
        );
        write(
            &workspace.join("src/lib.rs"),
            "pub fn answer() -> u32 { 42 }\n",
        );
        write(
            &workspace.join("examples/renamed.rs"),
            "fn main() { assert_eq!(renamed_library::answer(), 42); }\n",
        );
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let build = || {
            std::process::Command::new(&cargo)
                .args(["build", "--offline", "--all-targets", "--verbose"])
                .current_dir(&workspace)
                .env("CARGO_HOME", dir.path().join("cargo-home"))
                .env("CARGO_TARGET_DIR", &target)
                .env("CARGO_BUILD_JOBS", "2")
                .env_remove("CARGO_BUILD_BUILD_DIR")
                .env_remove("RUSTC")
                .env_remove("RUSTC_WRAPPER")
                .env_remove("RUSTC_WORKSPACE_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
                .env_remove("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER")
                .env_remove("RUSTFLAGS")
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env_remove("CARGO_BUILD_TARGET")
                .output()
                .unwrap()
        };
        let initial = build();
        assert!(
            initial.status.success(),
            "initial cargo build failed: {}",
            String::from_utf8_lossy(&initial.stderr)
        );
        let mut budget = VerifiedBudget::new(test_limits().observation);
        let fingerprint_dirs =
            verified_entries(&target.join("debug/.fingerprint"), &mut budget).unwrap();
        let markers: Vec<_> = ["lib-renamed_library", "example-renamed-example"]
            .iter()
            .map(|name| {
                fingerprint_dirs
                    .iter()
                    .map(|dir| dir.join(name))
                    .find(|path| path.is_file())
                    .unwrap_or_else(|| panic!("missing Cargo fingerprint {name}"))
            })
            .collect();
        let start = SystemTime::now() + Duration::from_secs(3);
        let window = Duration::from_secs(12 * 3600);
        let uptime = std::cell::Cell::new(Duration::from_secs(DAY));
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            limits: test_limits(),
            boot: &linux_boot_id,
            uptime: &|| Some(uptime.get()),
            probe: &verified_shows_reads,
            arm: &verified_arm_file,
            read: &verified_read_file,
            write: &write_verified,
        };
        assert!(
            verified_watch_with(&cache, &target, start, SystemTime::UNIX_EPOCH, window, &ops)
                .is_none()
        );
        assert!(verified_record(&cache, &target).exists());
        uptime.set(uptime.get() + window);
        drop(
            verified_watch_with(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops,
            )
            .unwrap(),
        );
        let before: Vec<_> = markers
            .iter()
            .map(|path| {
                filetime::FileTime::from_last_access_time(&std::fs::metadata(path).unwrap())
            })
            .collect();
        let noop = build();
        let stderr = String::from_utf8_lossy(&noop.stderr);
        assert!(noop.status.success(), "no-op cargo build failed: {stderr}");
        assert!(
            stderr.contains("Fresh ") && !stderr.contains("Compiling "),
            "{stderr}"
        );
        eprintln!("no-op Cargo output:\n{stderr}");
        for (path, armed) in markers.iter().zip(before) {
            let accessed =
                filetime::FileTime::from_last_access_time(&std::fs::metadata(path).unwrap());
            assert!(
                moved_past(accessed, armed),
                "Cargo did not read {}",
                path.display()
            );
        }
        assert!(
            verified_watch_with(
                &cache,
                &target,
                start + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_none()
        );
        uptime.set(uptime.get() + window);
        assert_eq!(
            verified_watch_with(
                &cache,
                &target,
                start + 2 * window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .unwrap()
            .since(),
            start + window
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_never_arms_when_the_real_probe_cannot_observe_reads() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(40));
        if !verified_shows_reads(&target).unwrap() {
            assert!(
                verified_watch(
                    &cache,
                    &target,
                    SystemTime::now(),
                    SystemTime::UNIX_EPOCH,
                    Duration::from_secs(12 * 3600),
                    b"epoch-a",
                    test_limits(),
                )
                .is_none()
            );
            assert!(!verified_record(&cache, &target).exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_file_operations_refuse_replaced_files_and_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fingerprint");
        let outside = dir.path().join("outside");
        write(&file, "original");
        write(&outside, "outside");
        let expected = std::fs::metadata(&file).unwrap();
        std::fs::rename(&file, dir.path().join("original")).unwrap();
        write(&file, "replacement");
        assert!(verified_arm_file(&file, &expected).is_err());
        assert!(verified_read_file(&file, &expected).is_err());
        std::fs::remove_file(&file).unwrap();
        symlink(&outside, &file).unwrap();
        assert!(verified_arm_file(&file, &expected).is_err());
        assert!(verified_read_file(&file, &expected).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_watch_rechecks_fingerprints_after_the_probe() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(40));
        let now = SystemTime::now() - Duration::from_secs(2 * DAY);
        let window = Duration::from_secs(12 * 3600);
        assert!(verified_test_watch(&cache, &target, now, Some("boot-a")).is_none());
        let file = unit_named(&profile, NEW).fingerprint().join("lib-serde");
        let ops = VerifiedOps {
            epoch: b"epoch-a",
            boot: &|| Some("boot-a".to_owned()),
            limits: test_limits(),
            uptime: &|| (now + window).duration_since(SystemTime::UNIX_EPOCH).ok(),
            probe: &|_| {
                simulated_read(&file)?;
                Ok(true)
            },
            arm: &verified_arm_file,
            read: &|file, _| simulated_read(file),
            write: &write_verified,
        };
        assert!(
            verified_watch_with(
                &cache,
                &target,
                now + window,
                SystemTime::UNIX_EPOCH,
                window,
                &ops
            )
            .is_none()
        );
        assert!(!verified_record(&cache, &target).exists());
        assert!(verified_test_watch(&cache, &target, now + window, Some("boot-a")).is_none());
    }

    #[test]
    fn a_watched_target_is_unused_until_a_build_reads_or_writes_a_unit() {
        for layout in [shared_profile as fn(&Path), per_unit_profile] {
            let cache = tempfile::tempdir().unwrap();
            let dir = tempfile::tempdir().unwrap();
            let target = dir.path().join("target");
            layout(&target.join("debug"));
            assert_eq!(unused_since(cache.path(), &target), None, "never armed");

            set_times(&target, ago(40));
            let armed = SystemTime::now() - Duration::from_secs(3);
            sweep(&target, None, || true);
            write_armed(&armed_record(cache.path(), &target), armed).unwrap();
            let since = unused_since(cache.path(), &target).unwrap();
            assert!(
                since <= armed && armed.duration_since(since).unwrap() < Duration::from_secs(2)
            );

            // A build that compiles nothing still reads every fingerprint.
            let fingerprint = unit_named(&target.join("debug"), NEW).fingerprint();
            for file in entries(&fingerprint) {
                let now = filetime::FileTime::now();
                filetime::set_file_atime(&file, now).unwrap();
            }
            assert_eq!(
                unused_since(cache.path(), &target),
                None,
                "read since armed"
            );
        }
    }

    #[test]
    fn a_target_without_units_is_never_unused() {
        let cache = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        write(&target.join("debug/deps/libplain.rlib"), "keep");
        write_armed(&armed_record(cache.path(), &target), ago(40)).unwrap();
        assert_eq!(unused_since(cache.path(), &target), None);
    }

    fn unit_named(profile: &Path, hash: &str) -> Unit {
        units(profile)
            .into_iter()
            .find(|unit| unit.fingerprint().to_string_lossy().contains(hash))
            .unwrap()
    }

    /// Whether reads should move atime on `dir`: on Linux, unless `noatime`.
    #[cfg(target_os = "linux")]
    fn reads_should_show(dir: &Path) -> Option<bool> {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).unwrap();
        // SAFETY: statvfs is plain old data; all-zero bytes are a valid value.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `path` is NUL-terminated and `stat` is a valid out pointer.
        assert_eq!(unsafe { libc::statvfs(path.as_ptr(), &mut stat) }, 0);
        Some(stat.f_flag & libc::ST_NOATIME == 0)
    }

    /// Unknown elsewhere: NTFS and some macOS volumes skip it by setting.
    #[cfg(not(target_os = "linux"))]
    fn reads_should_show(_dir: &Path) -> Option<bool> {
        None
    }

    #[test]
    fn probes_whether_reads_move_an_armed_access_time() {
        let dir = tempfile::tempdir().unwrap();
        let visible = reads_visible(dir.path());
        if let Some(expected) = reads_should_show(dir.path()) {
            assert_eq!(visible, expected);
        }
        assert!(entries(dir.path()).is_empty(), "the probe is removed");
        assert!(!reads_visible(&dir.path().join("missing")));
        assert_eq!(
            probe_reads(&dir.path().join("missing")).unwrap_err().kind(),
            std::io::ErrorKind::NotFound,
            "a probe that cannot run is not a probe that saw no read"
        );
        let armed = filetime::FileTime::from_unix_time(1_000, 0);
        assert!(moved_past(
            filetime::FileTime::from_unix_time(1_001, 0),
            armed
        ));
        assert!(!moved_past(armed, armed));
    }

    #[test]
    fn arms_waits_then_judges() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(100 * DAY);
        let window = Duration::from_secs(30 * DAY);
        assert_eq!(step(None, now, window), Step::Arm);
        let armed = now - Duration::from_secs(30 * DAY);
        assert_eq!(step(Some(armed), now, window), Step::Judge(armed));
        let recent = armed + Duration::from_secs(1);
        assert_eq!(step(Some(recent), now, window), Step::Wait);
        let future = now + Duration::from_secs(1);
        assert_eq!(step(Some(future), now, window), Step::Arm);
    }

    #[test]
    fn finds_the_hash_in_an_output_name() {
        assert_eq!(
            hashed_name(&format!("libserde-{OLD}.rlib")),
            Some(("libserde", OLD))
        );
        assert_eq!(hashed_name(&format!("app-{OLD}")), Some(("app", OLD)));
        assert_eq!(
            hashed_name(&format!("proc-macro2-{OLD}.d")),
            Some(("proc-macro2", OLD))
        );
        assert_eq!(
            hashed_name(&format!("app-{OLD}.app.0-cgu.0.rcgu.o")),
            Some(("app", OLD))
        );
        for plain in ["libplain.rlib", "a-b", &format!("x-{OLD}x"), "x-0123"] {
            assert_eq!(hashed_name(plain), None, "{plain}");
        }
    }

    #[test]
    fn a_shared_unit_owns_only_outputs_of_its_crate() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("debug");
        shared_profile(&profile);
        let unit = unit_named(&profile, OLD);
        let name = format!("serde-{OLD}");
        assert_eq!(
            unit.parts(&outputs(&profile)),
            vec![
                profile.join(".fingerprint").join(&name),
                profile.join("build").join(&name),
                profile.join("deps").join(format!("libserde-{OLD}.rlib")),
                profile.join("deps").join(format!("serde-{OLD}.d")),
            ]
        );
        let hyphenated = Unit::Shared {
            profile: profile.clone(),
            package: "proc-macro2".into(),
            hash: NEW.into(),
        };
        write(
            &profile.join(format!("deps/libproc_macro2-{NEW}.rlib")),
            "x",
        );
        assert!(
            hyphenated
                .parts(&outputs(&profile))
                .contains(&profile.join(format!("deps/libproc_macro2-{NEW}.rlib")))
        );
    }

    #[test]
    fn finds_units_in_both_layouts_and_every_profile() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path();
        shared_profile(&target.join("debug"));
        per_unit_profile(&target.join("aarch64-apple-darwin/release"));
        std::fs::create_dir_all(target.join("tmp")).unwrap();
        assert_eq!(
            profiles(target),
            vec![
                target.join("aarch64-apple-darwin/release"),
                target.join("debug")
            ]
        );
        assert!(
            units(&target.join("debug"))
                .iter()
                .all(|unit| matches!(unit, Unit::Shared { .. }))
        );
        assert_eq!(units(&target.join("aarch64-apple-darwin/release")).len(), 2);
        write(&target.join("debug/build/serde/nothex/fingerprint/x"), "");
        write(&target.join("debug/build/serde/aaaaaaaaaaaaaaaa/out/x"), "");
        write(&target.join("debug/.fingerprint/nohash/x"), "");
        assert_eq!(units(&target.join("debug")).len(), 2);
    }

    #[test]
    fn a_read_or_write_after_arming_is_use() {
        let dir = tempfile::tempdir().unwrap();
        let fingerprint = dir.path().join("fp");
        write(&fingerprint.join("a"), "a");
        write(&fingerprint.join("b"), "b");
        set_times(&fingerprint, ago(10));
        let armed = ago(5);
        assert!(!used_since(&fingerprint, armed));
        let read = filetime::FileTime::from_system_time(ago(1));
        filetime::set_file_atime(fingerprint.join("b"), read).unwrap();
        assert!(used_since(&fingerprint, armed));
        set_times(&fingerprint, ago(10));
        filetime::set_file_mtime(fingerprint.join("a"), read).unwrap();
        assert!(used_since(&fingerprint, armed));
        // An empty fingerprint is judged by the directory.
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        let old = filetime::FileTime::from_system_time(ago(10));
        filetime::set_file_mtime(&empty, old).unwrap();
        assert!(!used_since(&empty, armed));
        assert!(used_since(&empty, ago(20)));
        assert!(used_since(&dir.path().join("missing"), armed));
    }

    #[test]
    fn arming_puts_the_access_time_below_the_modification_time() {
        let dir = tempfile::tempdir().unwrap();
        let fingerprint = dir.path().join("fp");
        write(&fingerprint.join("a"), "a");
        set_times(&fingerprint, ago(10));
        arm(&fingerprint);
        let metadata = std::fs::metadata(fingerprint.join("a")).unwrap();
        let modified = filetime::FileTime::from_last_modification_time(&metadata);
        let accessed = filetime::FileTime::from_last_access_time(&metadata);
        assert_eq!(accessed.unix_seconds(), modified.unix_seconds() - 1);
        assert!(!used_since(&fingerprint, ago(5)));
        // Where reads show, a read now moves it past any moment after arming.
        std::fs::read(fingerprint.join("a")).unwrap();
        if reads_visible(dir.path()) {
            assert!(used_since(&fingerprint, ago(1)));
        }
    }

    #[test]
    fn a_time_equal_to_the_arming_is_not_use() {
        let dir = tempfile::tempdir().unwrap();
        let armed = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let at = filetime::FileTime::from_system_time(armed);
        let fingerprint = dir.path().join("fp");
        write(&fingerprint.join("a"), "a");
        filetime::set_file_times(fingerprint.join("a"), at, at).unwrap();
        assert!(!used_since(&fingerprint, armed));
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        filetime::set_file_mtime(&empty, at).unwrap();
        assert!(!used_since(&empty, armed));
    }

    /// Record a build's read of `unit`'s fingerprint now, the way a
    /// filesystem that shows reads would.
    fn read_now(unit: &Unit) {
        let now = filetime::FileTime::now();
        for file in entries(&unit.fingerprint()) {
            filetime::set_file_atime(&file, now).unwrap();
        }
    }

    #[test]
    fn removes_units_nobody_used_since_arming_in_both_layouts() {
        for per_unit in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            let target = dir.path().join("target");
            let profile = target.join("debug");
            if per_unit {
                per_unit_profile(&profile);
            } else {
                shared_profile(&profile);
            }
            set_times(&profile, ago(60));
            let window = Duration::from_secs(30 * DAY);
            // First sight: armed, nothing removed.
            assert_eq!(judge(&cache, &target, window, ago(40)), Pruned::default());
            assert_eq!(units(&profile).len(), 2);
            // Within the window: nothing to judge.
            assert_eq!(judge(&cache, &target, window, ago(20)), Pruned::default());
            // A build used `NEW` after arming.
            read_now(&unit_named(&profile, NEW));
            let old = unit_named(&profile, OLD);
            let parts = old.parts(&outputs(&profile));
            let bytes: u64 = parts.iter().map(|part| size(part)).sum();
            let pruned = judge(&cache, &target, window, SystemTime::now());
            assert_eq!(
                (pruned.units, pruned.bytes),
                (1, bytes),
                "per_unit={per_unit}"
            );
            for part in &parts {
                assert!(!part.exists(), "{}", part.display());
            }
            let left = units(&profile);
            assert_eq!(left, vec![unit_named(&profile, NEW)]);
            if !per_unit {
                assert!(profile.join(format!("deps/libother-{OLD}.rlib")).exists());
                assert!(profile.join("deps/libplain.rlib").exists());
            }
            for lock in LOCKS {
                assert!(profile.join(lock).exists(), "{lock}");
            }
            // Re-armed: judged again only after another window.
            assert_eq!(
                judge(&cache, &target, window, SystemTime::now()),
                Pruned::default()
            );
            let record = armed_record(&cache, &target);
            assert!(read_armed(&record).is_some());
        }
    }

    #[test]
    fn a_preview_reports_what_a_prune_removes_and_changes_nothing() {
        for per_unit in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            let target = dir.path().join("target");
            let profile = target.join("debug");
            if per_unit {
                per_unit_profile(&profile);
            } else {
                shared_profile(&profile);
            }
            set_times(&profile, ago(60));
            let window = Duration::from_secs(30 * DAY);
            let now = SystemTime::now();
            assert_eq!(preview(&cache, &target, window, now), Pruned::default());
            judge(&cache, &target, window, ago(40));
            assert_eq!(preview(&cache, &target, window, ago(20)), Pruned::default());
            let used = unit_named(&profile, NEW);
            read_now(&used);
            let accessed = |unit: &Unit| {
                entries(&unit.fingerprint())
                    .iter()
                    .map(|file| std::fs::metadata(file).unwrap().accessed().unwrap())
                    .collect::<Vec<_>>()
            };
            let before = accessed(&used);
            let record = armed_record(&cache, &target);
            let armed = read_armed(&record);
            let expected = preview(&cache, &target, window, now);
            assert_eq!(expected.units, 1, "per_unit={per_unit}");
            assert!(expected.bytes > 0);
            assert_eq!(units(&profile).len(), 2, "nothing removed");
            assert_eq!(accessed(&used), before, "nothing armed");
            assert_eq!(read_armed(&record), armed, "the record kept");
            assert_eq!(judge(&cache, &target, window, now), expected);
        }
    }

    #[test]
    fn needs_a_local_filesystem_that_shows_reads() {
        assert!(can_prune(true, || Ok(true)).unwrap());
        assert!(!can_prune(true, || Ok(false)).unwrap());
        assert!(!can_prune(false, || Ok(true)).unwrap());
        assert!(!can_prune(false, || panic!("not asked off a local filesystem")).unwrap());
        let full = || Err(std::io::Error::from(std::io::ErrorKind::StorageFull));
        assert_eq!(
            can_prune(true, full).unwrap_err().kind(),
            std::io::ErrorKind::StorageFull
        );
    }

    #[test]
    fn prunes_only_where_the_filesystem_shows_reads() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let window = Duration::from_secs(30 * DAY);
        let missing = dir.path().join("missing");
        assert_eq!(
            prune(&cache, &missing, window, SystemTime::now()),
            Pruned::default()
        );
        assert_eq!(
            read_armed(&armed_record(&cache, &missing)),
            None,
            "a missing target is never armed"
        );
        let target = dir.path().join("target");
        per_unit_profile(&target.join("debug"));
        set_times(&target, ago(60));
        prune(&cache, &target, window, ago(40));
        let armed = read_armed(&armed_record(&cache, &target));
        // Arming happens only where reads show, and only then is it recorded.
        assert_eq!(armed.is_some(), reads_visible(&target));
    }

    #[test]
    fn a_probe_that_cannot_run_keeps_the_arming() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(60));
        let record = armed_record(&cache, &target);
        write_armed(&record, ago(40)).unwrap();
        let armed = read_armed(&record);
        let window = Duration::from_secs(30 * DAY);
        let now = SystemTime::now();
        // A full volume refuses the probe's file.
        let full = |_: &Path| -> std::io::Result<bool> {
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        };
        // Judged now, both units would go, and a watch would arm again.
        assert_eq!(
            prune_with(&cache, &target, window, now, full),
            Pruned::default()
        );
        assert_eq!(read_armed(&record), armed, "prune kept the arming");
        assert_eq!(units(&profile).len(), 2, "prune skipped the target");
        watch_with(&cache, &target, now, ago(30), full, write_armed);
        assert_eq!(read_armed(&record), armed, "watch kept the arming");

        // Reads that do not show still forget it.
        let hidden = |_: &Path| -> std::io::Result<bool> { Ok(false) };
        watch_with(&cache, &target, now, ago(30), hidden, write_armed);
        assert_eq!(read_armed(&record), None);
        write_armed(&record, ago(40)).unwrap();
        assert_eq!(
            prune_with(&cache, &target, window, now, hidden),
            Pruned::default()
        );
        assert_eq!(read_armed(&record), None);
        assert_eq!(units(&profile).len(), 2);
    }

    /// Write `record` the way a full APFS volume does: a new file goes in,
    /// but nothing is renamed onto one that exists.
    fn write_where_free(record: &Path, at: SystemTime) -> anyhow::Result<()> {
        if record.exists() {
            return Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into());
        }
        write_armed(record, at)
    }

    fn write_nothing(_: &Path, _: SystemTime) -> anyhow::Result<()> {
        Err(std::io::Error::from(std::io::ErrorKind::StorageFull).into())
    }

    #[test]
    fn an_arming_never_keeps_an_older_record() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(60));
        let window = Duration::from_secs(30 * DAY);
        let hour = Duration::from_secs(3600);
        judge(&cache, &target, window, ago(40));
        let used = unit_named(&profile, NEW);
        read_now(&used);

        let now = SystemTime::now();
        let pruned = judge_with(&cache, &target, window, now, write_where_free);
        assert_eq!((pruned.units, pruned.used), (1, 1));
        // `used` was armed again under the new record. Judged an hour on
        // against the old one, it would look unused and go.
        assert_eq!(
            judge(&cache, &target, window, now + hour),
            Pruned::default()
        );
        assert_eq!(units(&profile), vec![used.clone()]);

        // With no record written at all, none is left: the next check arms
        // from scratch.
        read_now(&used);
        let later = now + window;
        let pruned = judge_with(&cache, &target, window, later, write_nothing);
        assert_eq!((pruned.units, pruned.used), (0, 1));
        assert_eq!(read_armed(&armed_record(&cache, &target)), None);
        assert_eq!(
            judge(&cache, &target, window, later + hour),
            Pruned::default()
        );
        assert_eq!(units(&profile), vec![used]);
    }

    #[test]
    fn a_watch_never_keeps_an_older_record() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(60));
        let shows = |_: &Path| -> std::io::Result<bool> { Ok(true) };
        watch_with(&cache, &target, ago(10), ago(20), shows, write_armed);
        let first = unused_since(&cache, &target).unwrap();
        let used = unit_named(&profile, NEW);
        read_now(&used);

        let now = SystemTime::now();
        watch_with(&cache, &target, now, ago(20), shows, write_where_free);
        let since = unused_since(&cache, &target).unwrap();
        assert!(since > first, "idle from the new arming, not the old");

        read_now(&used);
        watch_with(&cache, &target, now, ago(20), shows, write_nothing);
        assert_eq!(unused_since(&cache, &target), None, "no record is left");
    }

    #[test]
    fn units_that_stay_are_not_armed_while_the_old_record_stays() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(60));
        sweep(&target, None, || true);
        let used = unit_named(&profile, NEW);
        read_now(&used);
        let armed = ago(40);
        let (pruned, complete) = sweep(&target, Some(armed), || false);
        assert_eq!((pruned.units, pruned.used, complete), (1, 1, false));
        assert!(
            used_since(&used.fingerprint(), armed),
            "the read still shows"
        );
        assert_eq!(units(&profile), vec![used]);
    }

    /// The record directory turned read-only after an arming was recorded:
    /// the old record can be neither replaced nor removed.
    #[cfg(unix)]
    #[test]
    fn a_record_that_cannot_be_removed_keeps_the_reads_it_judges_by() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: plain libc call with no arguments.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = dir.path().join("target");
        let profile = target.join("debug");
        per_unit_profile(&profile);
        set_times(&target, ago(60));
        let window = Duration::from_secs(30 * DAY);
        judge(&cache, &target, window, ago(40));
        let record = armed_record(&cache, &target);
        let armed = read_armed(&record);
        let used = unit_named(&profile, NEW);
        read_now(&used);
        let records = record.parent().unwrap();
        let mode = |mode| std::fs::set_permissions(records, std::fs::Permissions::from_mode(mode));
        mode(0o555).unwrap();
        let now = SystemTime::now();
        let pruned = judge(&cache, &target, window, now);
        let shows = |_: &Path| -> std::io::Result<bool> { Ok(true) };
        watch_with(&cache, &target, now, ago(50), shows, write_armed);
        mode(0o755).unwrap();
        assert_eq!((pruned.units, pruned.used), (1, 1));
        assert_eq!(read_armed(&record), armed);
        assert_eq!(unused_since(&cache, &target), None, "watch armed nothing");

        let pruned = judge(&cache, &target, window, now + Duration::from_secs(3600));
        assert_eq!((pruned.units, pruned.used), (0, 1));
        assert_eq!(units(&profile), vec![used]);
    }

    #[test]
    fn a_profile_a_build_holds_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("debug");
        per_unit_profile(&profile);
        set_times(&profile, ago(10));
        for name in LOCKS {
            let lock = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(profile.join(name))
                .unwrap();
            lock.lock().unwrap();
            let (pruned, complete) = sweep(dir.path(), Some(ago(5)), || true);
            assert_eq!(pruned, Pruned::default(), "{name}");
            assert!(!complete, "a held profile is reported: {name}");
            assert_eq!(units(&profile).len(), 2);
            // A fork elsewhere in the suite can hold a duplicate past the drop.
            lock.unlock().unwrap();
        }
        let (pruned, complete) = sweep(dir.path(), Some(ago(5)), || true);
        assert_eq!((pruned.units, complete), (2, true));
    }

    #[test]
    fn a_busy_profile_preserves_recent_use_in_every_profile() {
        for per_unit in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let cache = dir.path().join("cache");
            let target = dir.path().join("target");
            for name in ["debug", "release"] {
                let profile = target.join(name);
                if per_unit {
                    per_unit_profile(&profile);
                } else {
                    shared_profile(&profile);
                }
            }
            set_times(&target, ago(60));
            let window = Duration::from_secs(30 * DAY);
            judge(&cache, &target, window, ago(40));
            let record = armed_record(&cache, &target);
            let armed = read_armed(&record).unwrap();
            // Whichever profile is visited first must retain its evidence
            // when a later profile is held by Cargo.
            let ordered = profiles(&target);
            let used = unit_named(&ordered[0], NEW);
            read_now(&used);
            let before: Vec<_> = entries(&used.fingerprint())
                .iter()
                .map(|file| std::fs::metadata(file).unwrap().accessed().unwrap())
                .collect();
            let locks = hold(&ordered[1]).unwrap();
            assert_eq!(
                judge(&cache, &target, window, SystemTime::now()),
                Pruned::default()
            );
            assert_eq!(read_armed(&record), Some(armed));
            assert_eq!(
                entries(&used.fingerprint())
                    .iter()
                    .map(|file| std::fs::metadata(file).unwrap().accessed().unwrap())
                    .collect::<Vec<_>>(),
                before,
                "a skipped pass must retain recent use"
            );
            assert_eq!(units(&ordered[0]).len(), 2);
            drop(locks);
            let pruned = judge(&cache, &target, window, SystemTime::now());
            assert_eq!((pruned.units, pruned.used), (3, 1));
            assert_eq!(units(&ordered[0]), vec![used]);
            assert!(units(&ordered[1]).is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn released_locks_are_free_while_a_duplicate_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let held = hold(dir.path()).unwrap();
        // A fork shares the open file description the same way a duplicate does.
        let duplicates: Vec<_> = held.0.iter().map(|f| f.try_clone().unwrap()).collect();
        assert_eq!(duplicates.len(), LOCKS.len());
        assert!(hold(dir.path()).is_none(), "the locks are held");
        drop(held);
        assert!(hold(dir.path()).is_some(), "a duplicate kept a lock held");
        drop(duplicates);
    }

    #[test]
    fn records_when_a_target_was_armed() {
        let dir = tempfile::tempdir().unwrap();
        let record = armed_record(dir.path(), Path::new("/some/target"));
        assert_ne!(record, armed_record(dir.path(), Path::new("/other/target")));
        assert_eq!(read_armed(&record), None);
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        write_armed(&record, at).unwrap();
        assert_eq!(read_armed(&record), Some(at));
        std::fs::write(&record, "garbage").unwrap();
        assert_eq!(read_armed(&record), None);
    }

    #[test]
    fn removal_stops_at_the_first_failure() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        write(&a.join("x"), "x");
        let b = dir.path().join("b");
        write(&b, "bb");
        assert_eq!(size(&a) + size(&b), 3);
        remove(&[a.clone(), dir.path().join("missing"), b.clone()]).unwrap();
        assert!(!a.exists() && !b.exists());
        assert_eq!(size(&dir.path().join("missing")), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // SAFETY: plain libc call with no arguments.
            let root = unsafe { libc::geteuid() } == 0;
            let locked = dir.path().join("locked");
            write(&locked.join("file"), "x");
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).unwrap();
            let after = dir.path().join("after");
            write(&after, "x");
            if !root {
                assert!(remove(&[locked.join("file"), after.clone()]).is_err());
                assert!(after.exists(), "nothing after a failure is removed");
            }
            // A part that cannot even be looked up is a failure, not absent.
            let sealed = dir.path().join("sealed");
            write(&sealed.join("file"), "x");
            std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o000)).unwrap();
            if !root {
                assert!(remove(&[sealed.join("file"), after.clone()]).is_err());
                assert!(after.exists());
            }
            std::fs::set_permissions(&sealed, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}
