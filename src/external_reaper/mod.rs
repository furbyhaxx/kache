//! Best-effort cleanup of explicitly adopted external Cargo backing contents.
//!
//! Cargo locks, fingerprints, and readable process cwd, executable, fd and maps
//! data reduce interference, but cannot exclude activity between checks or
//! consumers hidden by procfs or another mount namespace. With no fingerprints
//! or access times, Cargo use between passes can be missed. Non-Cargo consumers
//! block removal without restarting the Cargo idle clock.

use crate::{config::Config, maintenance::Trigger};

pub(crate) fn is_quarantine_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(".kache-reap-"))
        .is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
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
        fs::{self, File},
        io::Read,
        os::{
            fd::{AsRawFd, RawFd},
            unix::{
                ffi::OsStringExt,
                fs::{MetadataExt, OpenOptionsExt},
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
            let mut seen = HashSet::new();
            let mut adoptions = store.list_adoptions()?;
            state.rotate_adoptions(
                &mut adoptions,
                config.external_target_reap_max_per_pass as usize,
            );
            for adoption in adoptions
                .into_iter()
                .take(config.external_target_reap_max_per_pass as usize)
            {
                if !seen.insert((adoption.identity.device, adoption.identity.inode)) {
                    continue;
                }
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

    struct Backing {
        file: File,
        path: PathBuf,
        pinned: PathBuf,
        mount: u64,
    }

    impl Backing {
        fn open(path: &Path) -> anyhow::Result<Self> {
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

    fn read_bounded(path: &Path) -> anyhow::Result<Vec<u8>> {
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

    fn mounts_clear(path: &Path, text: &[u8]) -> anyhow::Result<()> {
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

    fn consumers_clear(root: &Path, ignored: &[RawFd]) -> anyhow::Result<()> {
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

    fn entries(path: &Path) -> anyhow::Result<Vec<PathBuf>> {
        fs::read_dir(path)?.map(|entry| Ok(entry?.path())).collect()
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
        clear(store, backing, adoption_id, &guard, &ignored).map(Some)
    }

    fn clear(
        store: &Store,
        backing: &Backing,
        adoption_id: i64,
        _guard: &VerifiedIdle,
        ignored: &[RawFd],
    ) -> anyhow::Result<usize> {
        let mut removed = 0;
        for path in entries(&backing.pinned)? {
            ensure!(backing.validate(store)? == adoption_id, "adoption changed");
            consumers_clear(&backing.path, ignored)?;
            let metadata = fs::symlink_metadata(&path)?;
            if metadata.is_dir() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
            removed += 1;
        }
        Ok(removed)
    }

    #[cfg(test)]
    include!("tests.rs");
}
