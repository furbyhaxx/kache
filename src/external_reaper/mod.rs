//! Best-effort cleanup of explicitly adopted external Cargo backing contents.
//!
//! Hold Cargo locks, quarantine children with fd-relative renames, then recheck
//! adoption, lock identities and readable process cwd, executable, fd and maps
//! before deletion. Failed admission restores names without replacement; verified
//! crash leftovers are restored, while unverified asides are retained.
//! This is not a reference barrier: activity after the final scan and consumers
//! hidden by procfs or another mount namespace remain possible. Without readable
//! fingerprints or access times, Cargo use between passes can be missed.

use crate::{config::Config, maintenance::Trigger};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(target_os = "linux")]
mod pressure;
#[cfg(all(test, target_os = "linux"))]
mod pressure_tests;

/// Candidate target backing evaluated for local pressure reclamation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PressureCandidate {
    pub(crate) token: String,
    pub(crate) path: PathBuf,
    pub(crate) estimated_bytes: u64,
    pub(crate) generation_age_secs: u64,
    pub(crate) last_use_secs: u64,
    pub(crate) orphaned: bool,
    pub(crate) blocked: Option<String>,
    #[serde(default)]
    pub(crate) inventory_incomplete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) eligible_in_secs: Option<u64>,
}

pub(crate) fn is_quarantine_name(name: &std::ffi::OsStr) -> bool {
    let name = name.as_encoded_bytes();
    name.starts_with(b".kache-reap-") || name.starts_with(b".kache-reaping-")
}

/// Inspect local adopted/managed targets under `mount` for pressure reclamation.
///
/// When `observe` is `false`, performs no mutations (including generation records,
/// recovery, or lock-file creation).
pub(crate) fn pressure_candidates(
    config: &Config,
    mount: &Path,
    min_age: Duration,
    observe: bool,
) -> anyhow::Result<Vec<PressureCandidate>> {
    #[cfg(target_os = "linux")]
    {
        pressure::pressure_candidates(config, mount, min_age, observe)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, mount, min_age, observe);
        Ok(Vec::new())
    }
}

/// Apply safe quarantine reclamation to the verified target bound by `token`.
///
/// Returns `Ok(true)` when the target was cleared, `Ok(false)` when the token is
/// unknown/stale or the target is currently blocked or empty.
pub(crate) fn pressure_apply(
    config: &Config,
    mount: &Path,
    min_age: Duration,
    token: &str,
) -> anyhow::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        pressure::pressure_apply(config, mount, min_age, token)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, mount, min_age, token);
        Ok(false)
    }
}

/// Warm local target generation records and recover verified interrupted quarantines
/// under `mount` without byte-size walks, procfs scans, or deletion.
pub(crate) fn pressure_observe(config: &Config, mount: &Path) -> anyhow::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        pressure::pressure_observe(config, mount)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, mount);
        Ok(0)
    }
}

pub(crate) fn run(config: &Config, trigger: Trigger<'_>) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::run(config, trigger)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (config, trigger);
        false
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::{
        store::{ExternalTargetAdoption, Store},
        unit_prune::{self, VerifiedIdle, VerifiedWatchBudget, VerifiedWatchLimits},
    };
    use anyhow::{Context, bail, ensure};
    use std::{
        collections::{HashMap, HashSet},
        ffi::{CString, OsStr, OsString},
        fs::{self, File},
        io::Read,
        os::{
            fd::{AsRawFd, FromRawFd, RawFd},
            unix::{
                ffi::OsStringExt,
                fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            },
        },
        path::{Path, PathBuf},
        sync::{Mutex, OnceLock},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    const EPOCH_PREFIX: &[u8] = b"kache-external-target-reaper";
    const LIMITS: VerifiedWatchLimits = VerifiedWatchLimits {
        observation: VerifiedWatchBudget {
            max_entries: 200_000,
            max_duration: Duration::from_secs(5),
        },
        final_check: VerifiedWatchBudget {
            max_entries: 200_000,
            max_duration: Duration::from_secs(5),
        },
    };

    struct State {
        epoch: Vec<u8>,
        last: Option<Instant>,
        cursor: usize,
    }

    impl State {
        fn new() -> Self {
            Self::new_at(SystemTime::now())
        }

        fn new_at(now: SystemTime) -> Self {
            let elapsed = now.duration_since(UNIX_EPOCH).unwrap_or_default();
            let hash = blake3::hash(&elapsed.as_nanos().to_le_bytes());
            let mut seed = [0; std::mem::size_of::<usize>()];
            seed.copy_from_slice(&hash.as_bytes()[..std::mem::size_of::<usize>()]);
            Self {
                epoch: EPOCH_PREFIX.to_vec(),
                last: None,
                cursor: usize::from_le_bytes(seed),
            }
        }

        fn rotate_adoptions(&mut self, adoptions: &mut [ExternalTargetAdoption], limit: usize) {
            if !adoptions.is_empty() {
                let start = self.cursor % adoptions.len();
                adoptions.rotate_left(start);
                self.cursor = (start + limit.min(adoptions.len())) % adoptions.len();
            }
        }
    }

    pub(super) fn run(config: &Config, trigger: Trigger<'_>) -> bool {
        if !config.external_target_reap || !config.target_cleanup_config_valid {
            return false;
        }
        if !crate::maintenance::is_quiet(
            crate::scheduler::permits_in_use(&config.cache_dir),
            trigger.idle_for(),
        ) {
            return false;
        }
        static STATES: OnceLock<Mutex<HashMap<PathBuf, State>>> = OnceLock::new();
        let Ok(mut states) = STATES.get_or_init(Mutex::default).try_lock() else {
            return false;
        };
        let result = (|| -> anyhow::Result<bool> {
            let state = states
                .entry(config.cache_dir.clone())
                .or_insert_with(State::new);
            let interval = Duration::from_secs(
                config
                    .external_target_reap_interval_minutes
                    .checked_mul(60)
                    .context("interval overflow")?,
            );
            if state.last.is_some_and(|last| last.elapsed() < interval) {
                return Ok(false);
            }
            state.last = Some(Instant::now());
            let window = Duration::from_secs(
                config
                    .target_idle_hours
                    .checked_mul(3600)
                    .context("idle window overflow")?,
            );
            ensure!(!window.is_zero(), "empty idle window");
            let store = Store::open(config)?;
            let mut adoptions = store.list_adoptions()?;
            state.rotate_adoptions(
                &mut adoptions,
                config.external_target_reap_max_per_pass as usize,
            );
            for adoption in adoptions
                .into_iter()
                .take(config.external_target_reap_max_per_pass as usize)
            {
                match reap_adoption(config, &store, &adoption, window, state) {
                    Ok((path, Some(entries))) => {
                        tracing::info!(target = %path.display(), entries, "external target reaped")
                    }
                    Ok((path, None)) => {
                        tracing::info!(target = %path.display(), reason = "Cargo idle window incomplete or unverifiable", "external target kept")
                    }
                    Err(error) => {
                        tracing::info!(target = %adoption.backing_path.display(), reason = %error, "external target kept")
                    }
                }
            }
            Ok(true)
        })();
        match result {
            Ok(walked) => walked,
            Err(error) => {
                tracing::warn!(reason = %error, "external target reaper skipped");
                false
            }
        }
    }

    pub(super) struct Backing {
        pub(super) file: File,
        pub(super) path: PathBuf,
        pub(super) pinned: PathBuf,
        pub(super) mount: u64,
    }

    impl Backing {
        pub(super) fn open(path: &Path) -> anyhow::Result<Self> {
            ensure!(
                fs::symlink_metadata(path)?.is_dir(),
                "backing is not a real directory"
            );
            let path = fs::canonicalize(path)?;
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)?;
            let pinned = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
            let mount = kache_fs::unique_mount_id(&file)?;
            Ok(Self {
                file,
                path,
                pinned,
                mount,
            })
        }

        fn validate(&self, store: &Store) -> anyhow::Result<i64> {
            let metadata = self.file.metadata()?;
            let path = fs::symlink_metadata(&self.path)?;
            ensure!(
                path.is_dir() && path.dev() == metadata.dev() && path.ino() == metadata.ino(),
                "backing identity changed"
            );
            ensure!(
                fs::read_link(&self.pinned)? == self.path,
                "pinned backing moved"
            );
            let adoption = store
                .verify_adoption(&self.file)?
                .context("backing is not adopted")?;
            ensure!(
                kache_fs::unique_mount_id(&self.file)? == self.mount,
                "backing mount changed"
            );
            mounts_clear(
                &self.path,
                &read_bounded(Path::new("/proc/self/mountinfo"))?,
            )?;
            Ok(adoption.id)
        }
    }

    pub(super) fn read_bounded(path: &Path) -> anyhow::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        File::open(path)?.take(16_777_217).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 16_777_216, "inspection budget exceeded");
        Ok(bytes)
    }

    fn decoded(bytes: &[u8]) -> anyhow::Result<PathBuf> {
        let mut result = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                let escape = bytes
                    .get(i + 1..i + 4)
                    .context("invalid proc path escape")?;
                result.push(match escape {
                    b"040" => b' ',
                    b"011" => b'\t',
                    b"012" => b'\n',
                    b"134" => b'\\',
                    _ => bail!("invalid proc path escape"),
                });
                i += 4;
            } else {
                result.push(bytes[i]);
                i += 1;
            }
        }
        Ok(PathBuf::from(std::ffi::OsString::from_vec(result)))
    }

    pub(super) fn mounts_clear(path: &Path, text: &[u8]) -> anyhow::Result<()> {
        for line in text.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
            let fields: Vec<_> = line.split(|b| *b == b' ').collect();
            ensure!(fields.len() >= 10, "invalid mountinfo");
            let point = decoded(fields[4])?;
            ensure!(
                point == path || !point.starts_with(path),
                "backing contains a mount"
            );
        }
        Ok(())
    }

    fn under(path: &Path, root: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        let stripped = bytes.strip_suffix(b" (deleted)").unwrap_or(bytes);
        path.starts_with(root) || Path::new(std::ffi::OsStr::from_bytes(stripped)).starts_with(root)
    }

    fn mount_aliases(path: &Path, text: &[u8]) -> anyhow::Result<Vec<PathBuf>> {
        let mut mounts = Vec::new();
        for line in text.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
            let fields: Vec<_> = line.split(|b| *b == b' ').collect();
            ensure!(fields.len() >= 10, "invalid mountinfo");
            mounts.push((fields[2], decoded(fields[3])?, decoded(fields[4])?));
        }
        let containing = mounts
            .iter()
            .filter(|mount| path.starts_with(&mount.2))
            .max_by_key(|mount| mount.2.components().count())
            .context("missing backing mount")?;
        let internal = containing.1.join(path.strip_prefix(&containing.2)?);
        let mut roots = vec![path.to_path_buf()];
        for mount in &mounts {
            if mount.0 != containing.0 {
                continue;
            }
            if let Ok(suffix) = internal.strip_prefix(&mount.1) {
                roots.push(mount.2.join(suffix));
            } else if mount.1.starts_with(&internal) {
                roots.push(mount.2.clone());
            }
        }
        roots.sort();
        roots.dedup();
        Ok(roots)
    }

    pub(super) fn consumers_clear(root: &Path, ignored: &[RawFd]) -> anyhow::Result<()> {
        let roots = read_bounded(Path::new("/proc/self/mountinfo"))
            .and_then(|text| mount_aliases(root, &text))
            .unwrap_or_else(|_| vec![root.to_path_buf()]);
        consumers_clear_in(Path::new("/proc"), &roots, ignored)
    }

    #[cfg(test)]
    fn consumers_clear_at(proc: &Path, root: &Path, ignored: &[RawFd]) -> anyhow::Result<()> {
        consumers_clear_in(proc, &[root.to_path_buf()], ignored)
    }

    fn consumers_clear_in(proc: &Path, roots: &[PathBuf], ignored: &[RawFd]) -> anyhow::Result<()> {
        let started = Instant::now();
        let mut remaining = 200_000usize;
        for process in fs::read_dir(proc)? {
            remaining = remaining
                .checked_sub(1)
                .context("consumer scan budget exceeded")?;
            ensure!(
                started.elapsed() < Duration::from_secs(5),
                "consumer scan timed out"
            );
            let Ok(process) = process else { continue };
            let Some(pid) = process
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            for name in ["cwd", "exe"] {
                if let Ok(path) = fs::read_link(process.path().join(name)) {
                    ensure!(
                        !roots.iter().any(|root| under(&path, root)),
                        "consumer {name} in process {pid}"
                    );
                }
            }
            if let Ok(entries) = fs::read_dir(process.path().join("fd")) {
                for entry in entries {
                    remaining = remaining
                        .checked_sub(1)
                        .context("consumer scan budget exceeded")?;
                    ensure!(
                        started.elapsed() < Duration::from_secs(5),
                        "consumer scan timed out"
                    );
                    let Ok(entry) = entry else { continue };
                    if pid == std::process::id()
                        && entry
                            .file_name()
                            .to_str()
                            .and_then(|name| name.parse::<RawFd>().ok())
                            .is_some_and(|fd| ignored.contains(&fd))
                    {
                        continue;
                    }
                    if let Ok(path) = fs::read_link(entry.path()) {
                        ensure!(
                            !roots.iter().any(|root| under(&path, root)),
                            "open consumer fd in process {pid}"
                        );
                    }
                }
            }
            if let Ok(maps) = read_bounded(&process.path().join("maps")) {
                for line in maps.split(|byte| *byte == b'\n') {
                    if let Some(start) = line.iter().position(|byte| *byte == b'/') {
                        let bytes = &line[start..];
                        let raw = PathBuf::from(std::ffi::OsString::from_vec(bytes.to_vec()));
                        let escaped = decoded(bytes).ok();
                        ensure!(
                            !roots.iter().any(|root| {
                                under(&raw, root)
                                    || escaped.as_ref().is_some_and(|path| under(path, root))
                            }),
                            "mapped consumer in process {pid}"
                        );
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn entries(path: &Path) -> anyhow::Result<Vec<PathBuf>> {
        fs::read_dir(path)?.map(|entry| Ok(entry?.path())).collect()
    }

    pub(super) fn rename_entry(from: &File, to: &File, name: &OsStr) -> anyhow::Result<()> {
        let name = CString::new(name.as_encoded_bytes())?;
        // SAFETY: both descriptors are live directories and the name is NUL-terminated.
        let result = unsafe {
            libc::renameat2(
                from.as_raw_fd(),
                name.as_ptr(),
                to.as_raw_fd(),
                name.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("rename entry without replacement");
        }
        Ok(())
    }

    pub(super) struct Quarantine {
        pub(super) file: File,
        pub(super) name: OsString,
        pub(super) pinned: PathBuf,
    }

    impl Quarantine {
        pub(super) fn create(backing: &Backing, adoption_id: i64) -> anyhow::Result<Self> {
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
            let name = OsString::from(format!(".kache-reap-{:x}", now.as_nanos()));
            let c_name = CString::new(name.as_encoded_bytes())?;
            // SAFETY: the pinned parent is live and the child name is NUL-terminated.
            ensure!(
                unsafe { libc::mkdirat(backing.file.as_raw_fd(), c_name.as_ptr(), 0o700) } == 0,
                "create quarantine: {}",
                std::io::Error::last_os_error()
            );
            let quarantine = Self::open(backing, name)?;
            quarantine
                .file
                .set_permissions(fs::Permissions::from_mode(0o700))?;
            let marker = quarantine.marker(backing, adoption_id)?;
            // SAFETY: the live fd, static attribute name and marker buffer remain valid for this call.
            let result = unsafe {
                libc::fsetxattr(
                    quarantine.file.as_raw_fd(),
                    c"user.kache.reap.v1".as_ptr(),
                    marker.as_ptr().cast(),
                    marker.len(),
                    libc::XATTR_CREATE,
                )
            };
            if result != 0 {
                let error = std::io::Error::last_os_error();
                quarantine.validate(backing)?;
                fs::remove_dir(backing.pinned.join(&quarantine.name))?;
                return Err(error).context("record quarantine provenance");
            }
            quarantine.file.sync_all()?;
            backing.file.sync_all()?;
            Ok(quarantine)
        }

        pub(super) fn open(backing: &Backing, name: OsString) -> anyhow::Result<Self> {
            let c_name = CString::new(name.as_encoded_bytes())?;
            // SAFETY: openat receives a live parent and a NUL-terminated child name.
            let fd = unsafe {
                libc::openat(
                    backing.file.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            ensure!(
                fd >= 0,
                "open quarantine: {}",
                std::io::Error::last_os_error()
            );
            // SAFETY: openat returned an owned descriptor.
            let file = unsafe { File::from_raw_fd(fd) };
            let pinned = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
            Ok(Self { file, name, pinned })
        }

        fn marker(&self, backing: &Backing, adoption_id: i64) -> anyhow::Result<Vec<u8>> {
            let parent = backing.file.metadata()?;
            let quarantine = self.file.metadata()?;
            let mut marker = EPOCH_PREFIX.to_vec();
            marker.extend_from_slice(&adoption_id.to_le_bytes());
            for field in [
                parent.dev(),
                parent.ino(),
                quarantine.dev(),
                quarantine.ino(),
            ] {
                marker.extend_from_slice(&field.to_le_bytes());
            }
            Ok(marker)
        }

        pub(super) fn verify_marker(
            &self,
            backing: &Backing,
            adoption_id: i64,
        ) -> anyhow::Result<()> {
            let expected = self.marker(backing, adoption_id)?;
            let mut marker = vec![0u8; expected.len()];
            // SAFETY: the descriptor is live and the writable buffer has the specified length.
            let size = unsafe {
                libc::fgetxattr(
                    self.file.as_raw_fd(),
                    c"user.kache.reap.v1".as_ptr(),
                    marker.as_mut_ptr().cast(),
                    marker.len(),
                )
            };
            ensure!(
                size == marker.len() as isize
                    && marker == expected
                    && self.file.metadata()?.mode() & 0o7777 == 0o700,
                "quarantine retained: recovery provenance is unverified"
            );
            Ok(())
        }

        pub(super) fn validate(&self, backing: &Backing) -> anyhow::Result<()> {
            ensure!(
                fs::read_link(&self.pinned)? == backing.path.join(&self.name),
                "pinned quarantine moved"
            );
            let path = fs::symlink_metadata(backing.pinned.join(&self.name))?;
            let pinned = self.file.metadata()?;
            ensure!(
                path.is_dir() && path.dev() == pinned.dev() && path.ino() == pinned.ino(),
                "quarantine identity changed"
            );
            ensure!(
                kache_fs::unique_mount_id(&self.file)? == backing.mount,
                "quarantine mount changed"
            );
            Ok(())
        }

        pub(super) fn restore(&self, backing: &Backing, moved: &[OsString]) -> anyhow::Result<()> {
            let mut failures = Vec::new();
            for name in moved {
                if let Err(error) = self
                    .validate(backing)
                    .and_then(|()| rename_entry(&self.file, &backing.file, name))
                {
                    failures.push(format!("{}: {error:#}", name.to_string_lossy()));
                }
            }
            self.file.sync_all()?;
            backing.file.sync_all()?;
            ensure!(
                failures.is_empty(),
                "quarantine retained; rollback incomplete: {}",
                failures.join("; ")
            );
            self.validate(backing)?;
            fs::remove_dir(backing.pinned.join(&self.name))?;
            backing.file.sync_all()?;
            Ok(())
        }
    }

    fn recover(
        config: &Config,
        store: &Store,
        backing: &Backing,
        adoption_id: i64,
    ) -> anyhow::Result<()> {
        let paths = entries(&backing.pinned)?;
        ensure!(
            !paths.iter().any(|path| path
                .file_name()
                .is_some_and(|name| name.as_encoded_bytes().starts_with(b".kache-reaping-"))),
            "reap aside retained: recovery provenance and exclusion are unverified"
        );
        let leftovers: Vec<_> = paths
            .into_iter()
            .filter(|path| path.file_name().is_some_and(is_quarantine_name))
            .collect();
        if leftovers.is_empty() {
            return Ok(());
        }
        let _reservation = crate::target_use::try_exclusive(&config.cache_dir)?
            .context("target-use reservation busy")?;
        backing.file.try_lock()?;
        let result = restore_leftovers(store, backing, adoption_id, leftovers);
        backing.file.unlock()?;
        result
    }

    fn restore_leftovers(
        store: &Store,
        backing: &Backing,
        adoption_id: i64,
        leftovers: Vec<PathBuf>,
    ) -> anyhow::Result<()> {
        for path in leftovers {
            ensure!(backing.validate(store)? == adoption_id, "adoption changed");
            let name = path
                .file_name()
                .context("missing quarantine name")?
                .to_os_string();
            let quarantine = Quarantine::open(backing, name)?;
            quarantine.validate(backing)?;
            quarantine.verify_marker(backing, adoption_id)?;
            ensure!(
                !crate::cli::target_in_use(&backing.path)
                    && !crate::cli::target_in_use(&quarantine.pinned),
                "quarantine retained: Cargo locks are held"
            );
            consumers_clear(
                &backing.path,
                &[backing.file.as_raw_fd(), quarantine.file.as_raw_fd()],
            )?;
            let mut names = Vec::new();
            for entry in entries(&quarantine.pinned)? {
                let name = entry.file_name().context("missing recovery entry name")?;
                match fs::symlink_metadata(backing.pinned.join(name)) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    _ => bail!(
                        "quarantine retained: original name is occupied: {}",
                        name.to_string_lossy()
                    ),
                }
                names.push(name.to_os_string());
            }
            ensure!(backing.validate(store)? == adoption_id, "adoption changed");
            quarantine.restore(backing, &names)?;
            tracing::info!(target = %backing.path.display(), quarantine = %quarantine.name.to_string_lossy(), "interrupted external reap restored");
        }
        Ok(())
    }

    fn matching_backing(store: &Store, path: &Path, adoption_id: i64) -> Option<Backing> {
        let backing = Backing::open(path).ok()?;
        let verified = store.verify_adoption(&backing.file).ok()??;
        (verified.id == adoption_id).then_some(backing)
    }

    fn reap_adoption(
        config: &Config,
        store: &Store,
        adoption: &ExternalTargetAdoption,
        window: Duration,
        state: &mut State,
    ) -> anyhow::Result<(PathBuf, Option<usize>)> {
        let mut backing = matching_backing(store, &adoption.backing_path, adoption.id);
        if backing.is_none() {
            let observations = store.external_target_observations()?;
            let candidates = observations
                .iter()
                .filter(|observation| observation.snapshot.backing_identity == adoption.identity)
                .chain(observations.iter().filter(|observation| {
                    observation.snapshot.backing_identity != adoption.identity
                }));
            let mut seen = HashSet::from([adoption.backing_path.clone()]);
            for observation in candidates {
                let path = &observation.snapshot.backing_path;
                if seen.insert(path.clone()) {
                    backing = matching_backing(store, path, adoption.id);
                    if backing.is_some() {
                        break;
                    }
                }
            }
        }
        let backing = backing.context("no recorded path verifies the adoption")?;
        let path = backing.path.clone();
        let result = reap(config, store, &backing, adoption.id, window, state)?;
        Ok((path, result))
    }

    fn reap(
        config: &Config,
        store: &Store,
        backing: &Backing,
        adoption_id: i64,
        window: Duration,
        state: &mut State,
    ) -> anyhow::Result<Option<usize>> {
        ensure!(backing.validate(store)? == adoption_id, "adoption changed");
        recover(config, store, backing, adoption_id)?;
        if crate::cli::target_in_use(&backing.path) {
            unit_prune::forget_verified_watch(&config.cache_dir, &backing.path);
            bail!("Cargo locks are held");
        }
        let consumers = consumers_clear(&backing.path, &[backing.file.as_raw_fd()]);
        let mut epoch = state.epoch.clone();
        epoch.extend_from_slice(&adoption_id.to_le_bytes());
        let guard = unit_prune::best_effort_watch(
            &config.cache_dir,
            &backing.path,
            SystemTime::now(),
            UNIX_EPOCH,
            window,
            &epoch,
            LIMITS,
        );
        consumers?;
        let Some(guard) = guard else {
            return Ok(None);
        };
        ensure!(backing.validate(store)? == adoption_id, "adoption changed");
        ensure!(guard.locks_match(&backing.path), "Cargo locks changed");
        let mut ignored = guard.descriptors();
        ignored.push(backing.file.as_raw_fd());
        consumers_clear(&backing.path, &ignored)?;
        clear(config, store, backing, adoption_id, &guard, &ignored).map(Some)
    }

    pub(super) fn usage_projection(backing: &Backing) -> anyhow::Result<Option<File>> {
        let path = backing.pinned.join(".usage");
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        Ok(valid_usage_projection(backing, &file)?.then_some(file))
    }

    pub(super) fn valid_usage_projection(backing: &Backing, file: &File) -> anyhow::Result<bool> {
        let metadata = file.metadata()?;
        let path = fs::symlink_metadata(backing.pinned.join(".usage"))?;
        if !path.is_dir() || path.dev() != metadata.dev() || path.ino() != metadata.ino() {
            return Ok(false);
        }
        let pinned = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        for (index, entry) in fs::read_dir(pinned)?.enumerate() {
            let entry = entry?;
            let name = entry.file_name();
            let bytes = name.as_encoded_bytes();
            if index >= 4096
                || bytes.len() != 64
                || !bytes
                    .iter()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                || !entry.file_type()?.is_symlink()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn clear(
        config: &Config,
        store: &Store,
        backing: &Backing,
        adoption_id: i64,
        guard: &VerifiedIdle,
        ignored: &[RawFd],
    ) -> anyhow::Result<usize> {
        let paths = entries(&backing.pinned)?;
        let usage = usage_projection(backing)?;
        let quarantine = Quarantine::create(backing, adoption_id)?;
        let mut moved = Vec::new();
        let admission = (|| -> anyhow::Result<()> {
            for path in paths {
                ensure!(backing.validate(store)? == adoption_id, "adoption changed");
                quarantine.validate(backing)?;
                let name = path.file_name().context("missing entry name")?;
                if usage.is_some() && name == ".usage" {
                    continue;
                }
                rename_entry(&backing.file, &quarantine.file, name)?;
                moved.push(name.to_os_string());
            }
            quarantine.file.sync_all()?;
            backing.file.sync_all()?;
            #[cfg(test)]
            tests::while_admitting(&quarantine.pinned);
            ensure!(backing.validate(store)? == adoption_id, "adoption changed");
            quarantine.validate(backing)?;
            ensure!(
                guard
                    .locks_match_quarantined(&backing.path, &backing.pinned.join(&quarantine.name)),
                "Cargo locks changed"
            );
            ensure!(
                entries(&backing.pinned)?.iter().all(|path| {
                    path.file_name() == Some(quarantine.name.as_os_str())
                        || (usage.is_some() && path.file_name() == Some(OsStr::new(".usage")))
                }),
                "backing entries appeared during admission"
            );
            if let Some(usage) = &usage {
                ensure!(
                    valid_usage_projection(backing, usage)?,
                    ".usage projection changed"
                );
            }
            let mut ignored = ignored.to_vec();
            ignored.push(quarantine.file.as_raw_fd());
            if let Some(usage) = &usage {
                ignored.push(usage.as_raw_fd());
            }
            consumers_clear(&backing.path, &ignored)?;
            consumers_clear(&backing.path.join(&quarantine.name), &ignored)?;
            Ok(())
        })();
        if let Err(reason) = admission {
            quarantine
                .restore(backing, &moved)
                .with_context(|| format!("{reason:#}; rollback failed"))?;
            let _ = guard.preserve_idle_after_restore(
                &config.cache_dir,
                &backing.path,
                LIMITS.final_check,
            );
            return Err(reason);
        }
        quarantine.validate(backing)?;
        fs::remove_dir_all(backing.pinned.join(&quarantine.name))?;
        backing.file.sync_all()?;
        Ok(moved.len())
    }

    #[cfg(test)]
    pub(super) fn while_admitting(path: &Path) {
        tests::while_admitting(path);
    }

    #[cfg(test)]
    pub(super) fn set_while_admitting(hook: Box<dyn FnOnce(&Path)>) {
        tests::WHILE_ADMITTING.set(Some(hook));
    }

    #[cfg(test)]
    include!("tests.rs");
}
