//! Generation-age target candidate preview and safe quarantine apply for pressure reclaim.

use super::{
    PressureCandidate, is_quarantine_name,
    linux::{
        Backing, Quarantine, consumers_clear, entries, mounts_clear, read_bounded, rename_entry,
        usage_projection, valid_usage_projection,
    },
};
use crate::{
    config::Config,
    managed_targets::{
        reconcile::{LifecycleClass, LifecyclePolicy, reconcile as run_reconcile},
        registry::Registry,
    },
    store::{ExternalTargetAdoption, ExternalTargetObservation, Store},
};
use anyhow::{Context, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CARGO_LOCKS: [&str; 3] = [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];
const PROFILE_MARKERS: [&str; 7] = [
    ".cargo-lock",
    ".cargo-build-lock",
    ".cargo-artifact-lock",
    "deps",
    "build",
    ".fingerprint",
    "incremental",
];
const GENERATION_DIR: &str = "target-generations";
const TOKEN_DOMAIN: &[u8] = b"kache-pressure-target-v1\0";
const MAX_GENERATION_RECORD_BYTES: u64 = 4096;
const MAX_INSPECT_ENTRIES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GenerationRecord {
    version: u8,
    adoption_id: i64,
    ino: u64,
    btrfs_fsid: Option<[u8; 16]>,
    last_cleared_at: Option<u64>,
    generation_started_at: Option<u64>,
    generation_id: u64,
}

struct ManagedBackingMeta {
    orphaned: bool,
    lease_scope: PathBuf,
}

struct BackingInspection {
    has_outputs: bool,
    has_legacy_aside: bool,
    has_quarantine: bool,
    earliest_created: Option<u64>,
    latest_mtime: Option<u64>,
}

struct ResolvedGeneration {
    generation_id: u64,
    generation_started_at: u64,
    generation_age_secs: u64,
    last_use_secs: u64,
}

struct BackingLock<'a>(&'a File);

impl<'a> BackingLock<'a> {
    fn try_lock(file: &'a File) -> anyhow::Result<Option<Self>> {
        match file.try_lock() {
            Ok(()) => Ok(Some(Self(file))),
            Err(fs::TryLockError::WouldBlock) => Ok(None),
            Err(fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }
}

impl Drop for BackingLock<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

struct HeldProfile {
    relative: PathBuf,
    dev: u64,
    ino: u64,
    locks: Vec<File>,
}

struct ProfileLocks(Vec<HeldProfile>);

impl ProfileLocks {
    fn acquire(root: &Path) -> anyhow::Result<Option<Self>> {
        let mut profiles = Vec::new();
        discover_profile_dirs(root, Path::new(""), 0, &mut profiles)?;
        let mut held = Self(Vec::with_capacity(profiles.len()));
        for relative in profiles {
            let dir = root.join(&relative);
            let meta = match fs::symlink_metadata(&dir) {
                Ok(meta) if meta.is_dir() => meta,
                _ => return Ok(None),
            };
            let mut locks = Vec::with_capacity(CARGO_LOCKS.len());
            for name in CARGO_LOCKS {
                let lock_path = dir.join(name);
                let file = match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&lock_path)
                {
                    Ok(file) => file,
                    Err(_) => {
                        unlock_files(&locks);
                        return Ok(None);
                    }
                };
                if !file.metadata().is_ok_and(|m| m.is_file()) {
                    unlock_files(&locks);
                    return Ok(None);
                }
                match file.try_lock() {
                    Ok(()) => locks.push(file),
                    Err(fs::TryLockError::WouldBlock) => {
                        unlock_files(&locks);
                        return Ok(None);
                    }
                    Err(fs::TryLockError::Error(error)) => {
                        unlock_files(&locks);
                        return Err(error.into());
                    }
                }
            }
            held.0.push(HeldProfile {
                relative,
                dev: meta.dev(),
                ino: meta.ino(),
                locks,
            });
        }
        Ok(Some(held))
    }

    fn descriptors(&self) -> Vec<RawFd> {
        self.0
            .iter()
            .flat_map(|profile| profile.locks.iter().map(AsRawFd::as_raw_fd))
            .collect()
    }

    fn matches(&self, root: &Path) -> bool {
        if !fs::metadata(root).is_ok_and(|m| m.is_dir()) {
            return false;
        }
        self.0.iter().all(|held| {
            let mut profile = root.to_path_buf();
            for component in held.relative.components() {
                let Component::Normal(part) = component else {
                    return false;
                };
                profile.push(part);
                if !fs::symlink_metadata(&profile).is_ok_and(|m| m.is_dir()) {
                    return false;
                }
            }
            if !fs::symlink_metadata(&profile)
                .is_ok_and(|m| m.is_dir() && m.dev() == held.dev && m.ino() == held.ino)
            {
                return false;
            }
            CARGO_LOCKS.iter().zip(&held.locks).all(|(name, file)| {
                let Ok(path_meta) = fs::symlink_metadata(profile.join(name)) else {
                    return false;
                };
                let Ok(fd_meta) = file.metadata() else {
                    return false;
                };
                path_meta.is_file()
                    && fd_meta.is_file()
                    && path_meta.dev() == fd_meta.dev()
                    && path_meta.ino() == fd_meta.ino()
            })
        })
    }
}

impl Drop for ProfileLocks {
    fn drop(&mut self) {
        for profile in &self.0 {
            unlock_files(&profile.locks);
        }
    }
}

fn unlock_files(files: &[File]) {
    for file in files {
        let _ = file.unlock();
    }
}

fn discover_profile_dirs(
    root: &Path,
    relative: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> anyhow::Result<()> {
    let dir = if relative.as_os_str().is_empty() {
        root.to_path_buf()
    } else {
        root.join(relative)
    };
    let Ok(read_dir) = fs::read_dir(&dir) else {
        return Ok(());
    };
    for entry in read_dir {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        if name == ".usage" || is_quarantine_name(&name) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let child_rel = if relative.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            relative.join(&name)
        };
        let child_path = entry.path();
        if looks_like_profile_dir(&child_path) {
            out.push(child_rel);
        } else if depth == 0 {
            discover_profile_dirs(root, &child_rel, depth + 1, out)?;
        }
    }
    Ok(())
}

fn looks_like_profile_dir(dir: &Path) -> bool {
    PROFILE_MARKERS
        .iter()
        .any(|marker| fs::symlink_metadata(dir.join(marker)).is_ok())
}

fn cargo_locks_held_readonly(dir: &Path, depth: usize) -> bool {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return false;
    };
    for entry in read_dir.flatten() {
        let name = entry.file_name();
        if name == ".usage" || is_quarantine_name(&name) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_file()
            && CARGO_LOCKS
                .iter()
                .any(|lock| name.as_os_str() == OsStr::new(lock))
            && let Ok(file) = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(entry.path())
        {
            match file.try_lock() {
                Ok(()) => {
                    let _ = file.unlock();
                }
                Err(fs::TryLockError::WouldBlock) => return true,
                Err(fs::TryLockError::Error(_)) => {}
            }
        } else if file_type.is_dir()
            && depth > 0
            && cargo_locks_held_readonly(&entry.path(), depth - 1)
        {
            return true;
        }
    }
    false
}

fn verify_adoption_in<'a>(
    adoptions: &'a [ExternalTargetAdoption],
    file: &File,
) -> anyhow::Result<Option<&'a ExternalTargetAdoption>> {
    let meta = file.metadata()?;
    if !meta.is_dir() {
        return Ok(None);
    }
    let ino = meta.ino();
    let mut found = None;
    for adoption in adoptions {
        if adoption.identity.inode != ino {
            continue;
        }
        if adoption.matches_file(file)? {
            ensure!(
                found.is_none(),
                "multiple adoptions match the pinned directory"
            );
            found = Some(adoption);
        }
    }
    Ok(found)
}

fn verify_adoption_from_config(
    config: &Config,
    file: &File,
) -> anyhow::Result<Option<ExternalTargetAdoption>> {
    let store_config: kache_store::config::Config = config.into();
    let adoptions = Store::read_adoptions(&store_config)?;
    Ok(verify_adoption_in(&adoptions, file)?.cloned())
}

fn validate_backing_config(backing: &Backing, config: &Config) -> anyhow::Result<i64> {
    let metadata = backing.file.metadata()?;
    let path = fs::symlink_metadata(&backing.path)?;
    ensure!(
        path.is_dir() && path.dev() == metadata.dev() && path.ino() == metadata.ino(),
        "backing identity changed"
    );
    ensure!(
        fs::read_link(&backing.pinned)? == backing.path,
        "pinned backing moved"
    );
    let adoption =
        verify_adoption_from_config(config, &backing.file)?.context("backing is not adopted")?;
    ensure!(
        kache_fs::unique_mount_id(&backing.file)? == backing.mount,
        "backing mount changed"
    );
    mounts_clear(
        &backing.path,
        &read_bounded(Path::new("/proc/self/mountinfo"))?,
    )?;
    Ok(adoption.id)
}

fn matching_backing(
    adoptions: &[ExternalTargetAdoption],
    path: &Path,
    adoption_id: i64,
) -> Option<Backing> {
    let backing = Backing::open(path).ok()?;
    let verified = verify_adoption_in(adoptions, &backing.file).ok()??;
    (verified.id == adoption_id).then_some(backing)
}

fn resolve_adoption_backing(
    adoptions: &[ExternalTargetAdoption],
    adoption: &ExternalTargetAdoption,
    observations: &[ExternalTargetObservation],
) -> Option<Backing> {
    if let Some(backing) = matching_backing(adoptions, &adoption.backing_path, adoption.id) {
        return Some(backing);
    }
    let candidates = observations
        .iter()
        .filter(|obs| obs.snapshot.backing_identity == adoption.identity)
        .chain(
            observations
                .iter()
                .filter(|obs| obs.snapshot.backing_identity != adoption.identity),
        );
    let mut seen = HashSet::from([adoption.backing_path.clone()]);
    for observation in candidates {
        let path = &observation.snapshot.backing_path;
        if seen.insert(path.clone())
            && let Some(backing) = matching_backing(adoptions, path, adoption.id)
        {
            return Some(backing);
        }
    }
    None
}

fn load_observations_readonly(config: &Config) -> Vec<ExternalTargetObservation> {
    let store_config: kache_store::config::Config = config.into();
    Store::read_external_target_observations(&store_config).unwrap_or_default()
}

struct ManagedContext {
    backings: HashMap<PathBuf, ManagedBackingMeta>,
    generation_dir: Option<PathBuf>,
}

fn load_managed_context(
    mount_canon: &Path,
    mount_dev: u64,
    now_secs: u64,
    create_registry: bool,
) -> ManagedContext {
    let mut ctx = ManagedContext {
        backings: HashMap::new(),
        generation_dir: None,
    };
    let Ok(Some(policy)) = Config::managed_storage() else {
        return ctx;
    };
    if !policy.enabled {
        return ctx;
    }
    let Ok(policy_mount) = fs::canonicalize(&policy.mount) else {
        return ctx;
    };
    let Ok(policy_meta) = fs::metadata(&policy_mount) else {
        return ctx;
    };
    if policy_mount != mount_canon || policy_meta.dev() != mount_dev {
        return ctx;
    }

    let env: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
    let state_home = env
        .get(OsStr::new("XDG_STATE_HOME"))
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env.get(OsStr::new("HOME"))
                .map(|p| PathBuf::from(p).join(".local/state"))
        });
    let Some(state_home) = state_home else {
        return ctx;
    };
    // Never let Registry::open create directories during read-only preview.
    if !create_registry && !state_home.join("kache/managed-targets").is_dir() {
        return ctx;
    }
    let Ok(registry) = Registry::open_xdg(&env, &policy) else {
        return ctx;
    };
    ctx.generation_dir = registry
        .lease_root()
        .parent()
        .map(|root| root.join("generations"));
    let Ok(report) = run_reconcile(
        &policy,
        &registry,
        LifecyclePolicy::default(),
        &env,
        now_secs,
        true,
    ) else {
        return ctx;
    };
    for backing in report.backings {
        let key = fs::canonicalize(&backing.backing).unwrap_or(backing.backing);
        ctx.backings.insert(
            key,
            ManagedBackingMeta {
                orphaned: matches!(backing.class, LifecycleClass::Orphaned),
                lease_scope: registry.lease_scope(&backing.namespace),
            },
        );
    }
    ctx
}

fn is_orphaned_from_observations(
    backing: &Backing,
    adoption: &ExternalTargetAdoption,
    observations: &[ExternalTargetObservation],
) -> bool {
    let Ok(backing_meta) = backing.file.metadata() else {
        return false;
    };
    let mut matched = false;
    for obs in observations {
        if obs.snapshot.backing_identity != adoption.identity
            && obs.snapshot.backing_path != backing.path
        {
            continue;
        }
        matched = true;
        let target_link = obs.workspace_path.join("target");
        if let Ok(link_meta) = fs::symlink_metadata(&target_link)
            && link_meta.file_type().is_symlink()
            && let Ok(resolved_meta) = fs::metadata(&target_link)
            && resolved_meta.dev() == backing_meta.dev()
            && resolved_meta.ino() == backing_meta.ino()
        {
            return false;
        }
    }
    matched
}

fn system_time_secs(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

fn inspect_backing(backing: &Backing, now_secs: u64) -> anyhow::Result<BackingInspection> {
    let has_valid_usage = usage_projection(backing)?.is_some();
    let mut inspection = BackingInspection {
        has_outputs: false,
        has_legacy_aside: false,
        has_quarantine: false,
        earliest_created: None,
        latest_mtime: None,
    };
    let mut budget = MAX_INSPECT_ENTRIES;
    for entry in fs::read_dir(&backing.pinned)? {
        let entry = entry?;
        let name = entry.file_name();
        if has_valid_usage && name == ".usage" {
            continue;
        }
        if name.as_encoded_bytes().starts_with(b".kache-reaping-") {
            inspection.has_legacy_aside = true;
            continue;
        }
        if is_quarantine_name(&name) {
            inspection.has_quarantine = true;
            continue;
        }
        inspection.has_outputs = true;
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path) {
            record_timestamps(&meta, now_secs, true, &mut inspection);
            if meta.is_dir() && !meta.file_type().is_symlink() {
                walk_timestamps(&path, 0, now_secs, &mut budget, &mut inspection);
            }
        }
    }
    Ok(inspection)
}

fn record_timestamps(
    meta: &fs::Metadata,
    now_secs: u64,
    include_created: bool,
    inspection: &mut BackingInspection,
) {
    if include_created
        && let Ok(created) = meta.created()
        && let Some(secs) = system_time_secs(created)
        && secs <= now_secs
    {
        inspection.earliest_created = Some(
            inspection
                .earliest_created
                .map_or(secs, |prev| prev.min(secs)),
        );
    }
    if let Ok(modified) = meta.modified()
        && let Some(secs) = system_time_secs(modified)
        && secs <= now_secs
    {
        inspection.latest_mtime = Some(inspection.latest_mtime.map_or(secs, |prev| prev.max(secs)));
    }
}

fn walk_timestamps(
    dir: &Path,
    depth: usize,
    now_secs: u64,
    budget: &mut usize,
    inspection: &mut BackingInspection,
) {
    if depth >= 3 || *budget == 0 {
        return;
    }
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        record_timestamps(&meta, now_secs, depth == 0, inspection);
        if meta.is_dir() && !meta.file_type().is_symlink() {
            walk_timestamps(&path, depth + 1, now_secs, budget, inspection);
        }
    }
}

fn generation_dir_for(config: &Config, managed: &ManagedContext) -> PathBuf {
    managed
        .generation_dir
        .clone()
        .unwrap_or_else(|| config.runtime_dir.join(GENERATION_DIR))
}

fn generation_record_path(gen_dir: &Path, adoption_id: i64) -> PathBuf {
    gen_dir.join(format!("adoption-{adoption_id}.json"))
}

fn read_generation_record(
    gen_dir: &Path,
    adoption: &ExternalTargetAdoption,
    backing_ino: u64,
) -> Option<GenerationRecord> {
    let path = generation_record_path(gen_dir, adoption.id);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_GENERATION_RECORD_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_GENERATION_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_GENERATION_RECORD_BYTES {
        return None;
    }
    let record: GenerationRecord = serde_json::from_slice(&bytes).ok()?;
    (record.version == 1
        && record.adoption_id == adoption.id
        && record.ino == backing_ino
        && record.btrfs_fsid == adoption.btrfs_fsid)
        .then_some(record)
}

fn write_generation_record(gen_dir: &Path, record: &GenerationRecord) -> anyhow::Result<()> {
    if !gen_dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(gen_dir)?;
    }
    let bytes = serde_json::to_vec(record)?;
    let mut temp = tempfile::NamedTempFile::new_in(gen_dir)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    temp.write_all(&bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(generation_record_path(gen_dir, record.adoption_id))?;
    Ok(())
}

fn resolve_generation(
    gen_dir: &Path,
    adoption: &ExternalTargetAdoption,
    backing_ino: u64,
    inspection: &BackingInspection,
    now_secs: u64,
    observe: bool,
) -> anyhow::Result<Option<ResolvedGeneration>> {
    let existing = read_generation_record(gen_dir, adoption, backing_ino);
    if !inspection.has_outputs {
        if observe
            && let Some(mut record) = existing
            && record.generation_started_at.is_some()
        {
            record.generation_started_at = None;
            record.generation_id = record.generation_id.saturating_add(1);
            write_generation_record(gen_dir, &record)?;
        }
        return Ok(None);
    }

    let last_cleared_at = existing.as_ref().and_then(|r| r.last_cleared_at);
    let fs_created = inspection
        .earliest_created
        .filter(|&t| t <= now_secs && last_cleared_at.is_none_or(|cleared| t >= cleared));

    let (generation_id, generation_started_at, changed) = match &existing {
        Some(record)
            if record.generation_started_at.is_some_and(|prev| {
                prev <= now_secs && last_cleared_at.is_none_or(|c| prev >= c)
            }) =>
        {
            let prev = record.generation_started_at.unwrap_or(now_secs);
            if let Some(created) = fs_created
                && created > prev
            {
                (record.generation_id.saturating_add(1), created, true)
            } else {
                (record.generation_id, prev, false)
            }
        }
        Some(record) => (record.generation_id, fs_created.unwrap_or(now_secs), true),
        None => (0, fs_created.unwrap_or(now_secs), true),
    };

    if observe && changed {
        let record = GenerationRecord {
            version: 1,
            adoption_id: adoption.id,
            ino: backing_ino,
            btrfs_fsid: adoption.btrfs_fsid,
            last_cleared_at,
            generation_started_at: Some(generation_started_at),
            generation_id,
        };
        write_generation_record(gen_dir, &record)?;
    }

    let generation_age_secs = now_secs.saturating_sub(generation_started_at);
    let last_use_secs = inspection
        .latest_mtime
        .map_or(generation_age_secs, |mtime| now_secs.saturating_sub(mtime));

    Ok(Some(ResolvedGeneration {
        generation_id,
        generation_started_at,
        generation_age_secs,
        last_use_secs,
    }))
}

fn candidate_token(
    adoption: &ExternalTargetAdoption,
    backing_dev: u64,
    backing_ino: u64,
    mount_dev: u64,
    generation_id: u64,
    generation_started_at: u64,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TOKEN_DOMAIN);
    hasher.update(&adoption.id.to_le_bytes());
    hasher.update(&backing_dev.to_le_bytes());
    hasher.update(&backing_ino.to_le_bytes());
    hasher.update(&adoption.handle.handle_type.to_le_bytes());
    hasher.update(&(adoption.handle.bytes.len() as u64).to_le_bytes());
    hasher.update(&adoption.handle.bytes);
    hasher.update(&adoption.btrfs_fsid.unwrap_or([0u8; 16]));
    hasher.update(&mount_dev.to_le_bytes());
    hasher.update(&generation_id.to_le_bytes());
    hasher.update(&generation_started_at.to_le_bytes());
    format!("v1:{}", hasher.finalize().to_hex())
}

fn format_lease_blockers(holders: &[crate::target_use::Holder]) -> String {
    if holders.is_empty() {
        return "active lease held".to_owned();
    }
    let summary = holders
        .iter()
        .map(|h| format!("pid {} ({})", h.pid, h.what))
        .collect::<Vec<_>>()
        .join(", ");
    format!("active lease held by {summary}")
}

fn age_remaining_secs(age_secs: u64, min_age: Duration) -> Option<u64> {
    if Duration::from_secs(age_secs) >= min_age {
        return None;
    }
    let min_secs = min_age.as_secs() + u64::from(min_age.subsec_nanos() > 0);
    Some(min_secs.saturating_sub(age_secs).max(1))
}

fn is_consumer_busy_error(error: &anyhow::Error) -> bool {
    let msg = error.to_string();
    msg.starts_with("consumer ")
        || msg.starts_with("open consumer fd ")
        || msg.starts_with("mapped consumer ")
}

fn recover_quarantine_locked(
    config: &Config,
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
    for path in leftovers {
        ensure!(
            validate_backing_config(backing, config)? == adoption_id,
            "adoption changed"
        );
        let name = path
            .file_name()
            .context("missing quarantine name")?
            .to_os_string();
        let quarantine = Quarantine::open(backing, name)?;
        quarantine.validate(backing)?;
        quarantine.verify_marker(backing, adoption_id)?;
        ensure!(
            !cargo_locks_held_readonly(&backing.path, 3)
                && !cargo_locks_held_readonly(&quarantine.pinned, 3),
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
        ensure!(
            validate_backing_config(backing, config)? == adoption_id,
            "adoption changed"
        );
        quarantine.restore(backing, &names)?;
        tracing::info!(
            target = %backing.path.display(),
            quarantine = %quarantine.name.to_string_lossy(),
            "interrupted pressure reap restored"
        );
    }
    Ok(())
}

fn recover_quarantine(
    config: &Config,
    backing: &Backing,
    adoption_id: i64,
    lease_scope: Option<&Path>,
) -> anyhow::Result<()> {
    let (_global, _scoped) =
        pressure_target_reservation(config, lease_scope)?.context("target-use reservation busy")?;
    let _backing_lock = BackingLock::try_lock(&backing.file)?.context("backing lock busy")?;
    recover_quarantine_locked(config, backing, adoption_id)
}

type TargetReservation = crate::target_use::Reservation;

fn pressure_target_reservation(
    config: &Config,
    lease_scope: Option<&Path>,
) -> anyhow::Result<Option<(TargetReservation, Option<TargetReservation>)>> {
    let Some(scope) = lease_scope else {
        return Ok(
            crate::target_use::try_exclusive(&config.cache_dir)?.map(|global| (global, None))
        );
    };
    let Some(global) = crate::target_use::try_shared_reservation(&config.cache_dir)? else {
        return Ok(None);
    };
    Ok(crate::target_use::try_exclusive(scope)?.map(|scoped| (global, Some(scoped))))
}

pub(super) fn pressure_observe(config: &Config, mount: &Path) -> anyhow::Result<usize> {
    pressure_observe_at(config, mount, SystemTime::now())
}

pub(super) fn pressure_observe_at(
    config: &Config,
    mount: &Path,
    now: SystemTime,
) -> anyhow::Result<usize> {
    let mount_canon =
        fs::canonicalize(mount).with_context(|| format!("resolving mount {}", mount.display()))?;
    let mount_meta = fs::metadata(&mount_canon)
        .with_context(|| format!("reading mount metadata {}", mount_canon.display()))?;
    ensure!(
        mount_meta.is_dir(),
        "mount is not a directory: {}",
        mount_canon.display()
    );
    let mount_dev = mount_meta.dev();
    let now_secs = system_time_secs(now).unwrap_or(0);

    let store_config: kache_store::config::Config = config.into();
    let adoptions = Store::read_adoptions(&store_config)?;
    if adoptions.is_empty() {
        return Ok(0);
    }
    let observations = load_observations_readonly(config);
    let managed = load_managed_context(&mount_canon, mount_dev, now_secs, true);
    let gen_dir = generation_dir_for(config, &managed);

    let mut seen_inodes = HashSet::new();
    let mut observed = 0usize;
    for adoption in &adoptions {
        let Some(backing) = resolve_adoption_backing(&adoptions, adoption, &observations) else {
            continue;
        };
        let Ok(backing_meta) = backing.file.metadata() else {
            continue;
        };
        if backing_meta.dev() != mount_dev
            || backing.path == mount_canon
            || !backing.path.starts_with(&mount_canon)
        {
            continue;
        }
        if !seen_inodes.insert((backing_meta.dev(), backing_meta.ino())) {
            continue;
        }
        let Ok(mut inspection) = inspect_backing(&backing, now_secs) else {
            continue;
        };
        if inspection.has_quarantine && !inspection.has_legacy_aside {
            let lease_scope = managed
                .backings
                .get(&backing.path)
                .map(|m| m.lease_scope.as_path());
            if recover_quarantine(config, &backing, adoption.id, lease_scope).is_ok()
                && let Ok(refreshed) = inspect_backing(&backing, now_secs)
            {
                inspection = refreshed;
            }
        }
        if resolve_generation(
            &gen_dir,
            adoption,
            backing_meta.ino(),
            &inspection,
            now_secs,
            true,
        )?
        .is_some()
        {
            observed += 1;
        }
    }
    Ok(observed)
}

pub(super) fn pressure_candidates(
    config: &Config,
    mount: &Path,
    min_age: Duration,
    observe: bool,
) -> anyhow::Result<Vec<PressureCandidate>> {
    pressure_candidates_at(config, mount, min_age, observe, SystemTime::now())
}

pub(super) fn pressure_candidates_at(
    config: &Config,
    mount: &Path,
    min_age: Duration,
    observe: bool,
    now: SystemTime,
) -> anyhow::Result<Vec<PressureCandidate>> {
    let mount_canon =
        fs::canonicalize(mount).with_context(|| format!("resolving mount {}", mount.display()))?;
    let mount_meta = fs::metadata(&mount_canon)
        .with_context(|| format!("reading mount metadata {}", mount_canon.display()))?;
    ensure!(
        mount_meta.is_dir(),
        "mount is not a directory: {}",
        mount_canon.display()
    );
    let mount_dev = mount_meta.dev();
    let now_secs = system_time_secs(now).unwrap_or(0);

    let store_config: kache_store::config::Config = config.into();
    let adoptions = Store::read_adoptions(&store_config)?;
    if adoptions.is_empty() {
        return Ok(Vec::new());
    }
    let observations = load_observations_readonly(config);
    let managed = load_managed_context(&mount_canon, mount_dev, now_secs, observe);
    let gen_dir = generation_dir_for(config, &managed);
    let global_lease = crate::target_use::blockers_readonly(&config.cache_dir);
    let mountinfo = read_bounded(Path::new("/proc/self/mountinfo"))?;

    let mut seen_inodes = HashSet::new();
    let mut candidates = Vec::new();

    for adoption in &adoptions {
        let Some(backing) = resolve_adoption_backing(&adoptions, adoption, &observations) else {
            if adoption.backing_path != mount_canon
                && adoption.backing_path.starts_with(&mount_canon)
            {
                match fs::symlink_metadata(&adoption.backing_path) {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    _ => {
                        let token = candidate_token(
                            adoption,
                            adoption.identity.device,
                            adoption.identity.inode,
                            mount_dev,
                            0,
                            now_secs,
                        );
                        candidates.push(PressureCandidate {
                            token,
                            path: adoption.backing_path.clone(),
                            estimated_bytes: 0,
                            generation_age_secs: 0,
                            last_use_secs: 0,
                            orphaned: false,
                            blocked: Some(
                                "incomplete: adopted backing identity verification failed or inaccessible"
                                    .to_owned(),
                            ),
                            inventory_incomplete: true,
                            eligible_in_secs: None,
                        });
                    }
                }
            }
            continue;
        };
        let backing_meta = match backing.file.metadata() {
            Ok(meta) => meta,
            Err(error) => {
                if backing.path != mount_canon && backing.path.starts_with(&mount_canon) {
                    let token = candidate_token(
                        adoption,
                        adoption.identity.device,
                        adoption.identity.inode,
                        mount_dev,
                        0,
                        now_secs,
                    );
                    candidates.push(PressureCandidate {
                        token,
                        path: backing.path,
                        estimated_bytes: 0,
                        generation_age_secs: 0,
                        last_use_secs: 0,
                        orphaned: false,
                        blocked: Some(format!("incomplete: backing metadata unreadable: {error}")),
                        inventory_incomplete: true,
                        eligible_in_secs: None,
                    });
                }
                continue;
            }
        };
        if backing_meta.dev() != mount_dev
            || backing.path == mount_canon
            || !backing.path.starts_with(&mount_canon)
        {
            continue;
        }
        if !seen_inodes.insert((backing_meta.dev(), backing_meta.ino())) {
            continue;
        }

        let managed_meta = managed.backings.get(&backing.path);
        let orphaned = managed_meta.map_or_else(
            || is_orphaned_from_observations(&backing, adoption, &observations),
            |m| m.orphaned,
        );

        let mut inspection = match inspect_backing(&backing, now_secs) {
            Ok(inspection) => inspection,
            Err(error) => {
                let token = candidate_token(
                    adoption,
                    backing_meta.dev(),
                    backing_meta.ino(),
                    mount_dev,
                    0,
                    now_secs,
                );
                candidates.push(PressureCandidate {
                    token,
                    path: backing.path,
                    estimated_bytes: 0,
                    generation_age_secs: 0,
                    last_use_secs: 0,
                    orphaned,
                    blocked: Some(format!("incomplete: unreadable backing: {error}")),
                    inventory_incomplete: true,
                    eligible_in_secs: None,
                });
                continue;
            }
        };

        let mut recovery_error = None;
        if observe && inspection.has_quarantine && !inspection.has_legacy_aside {
            match recover_quarantine(
                config,
                &backing,
                adoption.id,
                managed_meta.map(|m| m.lease_scope.as_path()),
            ) {
                Ok(()) => {
                    if let Ok(refreshed) = inspect_backing(&backing, now_secs) {
                        inspection = refreshed;
                    }
                }
                Err(error) => {
                    recovery_error = Some(format!("{error:#}"));
                }
            }
        }

        let resolved = resolve_generation(
            &gen_dir,
            adoption,
            backing_meta.ino(),
            &inspection,
            now_secs,
            observe,
        )?;

        let Some(generation) = resolved else {
            if inspection.has_legacy_aside || inspection.has_quarantine {
                let reason = if inspection.has_legacy_aside {
                    "reap aside retained: recovery provenance and exclusion are unverified"
                        .to_owned()
                } else if let Some(err) = recovery_error {
                    err
                } else {
                    "interrupted quarantine pending recovery".to_owned()
                };
                let token = candidate_token(
                    adoption,
                    backing_meta.dev(),
                    backing_meta.ino(),
                    mount_dev,
                    0,
                    now_secs,
                );
                candidates.push(PressureCandidate {
                    token,
                    path: backing.path,
                    estimated_bytes: 0,
                    generation_age_secs: 0,
                    last_use_secs: 0,
                    orphaned,
                    blocked: Some(reason),
                    inventory_incomplete: true,
                    eligible_in_secs: None,
                });
            }
            continue;
        };

        let remaining_age = if orphaned {
            None
        } else {
            age_remaining_secs(generation.generation_age_secs, min_age)
        };
        let (blocked, inventory_incomplete) =
            if let Err(error) = mounts_clear(&backing.path, &mountinfo) {
                (Some(error.to_string()), true)
            } else if inspection.has_legacy_aside {
                (
                    Some(
                        "reap aside retained: recovery provenance and exclusion are unverified"
                            .to_owned(),
                    ),
                    true,
                )
            } else if let Some(err) = recovery_error {
                (Some(err), true)
            } else if inspection.has_quarantine {
                (
                    Some("interrupted quarantine pending recovery".to_owned()),
                    true,
                )
            } else if let Some(holders) = global_lease.as_ref().filter(|_| managed_meta.is_none()) {
                (Some(format_lease_blockers(holders)), false)
            } else if let Some(holders) =
                managed_meta.and_then(|m| crate::target_use::blockers_readonly(&m.lease_scope))
            {
                (Some(format_lease_blockers(&holders)), false)
            } else if cargo_locks_held_readonly(&backing.path, 3) {
                (Some("Cargo locks are held".to_owned()), false)
            } else if let Err(error) = consumers_clear(&backing.path, &[backing.file.as_raw_fd()]) {
                let incomplete = !is_consumer_busy_error(&error);
                (Some(error.to_string()), incomplete)
            } else if let Some(remaining) = remaining_age {
                (
                    Some(format!(
                        "generation too young ({}s old; eligible in {remaining}s)",
                        generation.generation_age_secs
                    )),
                    false,
                )
            } else {
                (None, false)
            };

        let eligible_in_secs = if inventory_incomplete {
            None
        } else {
            remaining_age
        };
        let estimated_bytes = crate::cli::target_reclaimable_bytes(&backing.path);
        let token = candidate_token(
            adoption,
            backing_meta.dev(),
            backing_meta.ino(),
            mount_dev,
            generation.generation_id,
            generation.generation_started_at,
        );

        candidates.push(PressureCandidate {
            token,
            path: backing.path,
            estimated_bytes,
            generation_age_secs: generation.generation_age_secs,
            last_use_secs: generation.last_use_secs,
            orphaned,
            blocked,
            inventory_incomplete,
            eligible_in_secs,
        });
    }
    candidates.sort_by(|a, b| {
        (
            a.blocked.is_some(),
            Reverse(a.estimated_bytes),
            Reverse(a.orphaned),
            Reverse(a.last_use_secs),
            &a.path,
        )
            .cmp(&(
                b.blocked.is_some(),
                Reverse(b.estimated_bytes),
                Reverse(b.orphaned),
                Reverse(b.last_use_secs),
                &b.path,
            ))
    });

    Ok(candidates)
}

pub(super) fn pressure_apply(
    config: &Config,
    mount: &Path,
    min_age: Duration,
    token: &str,
) -> anyhow::Result<bool> {
    pressure_apply_at(config, mount, min_age, token, SystemTime::now())
}

pub(super) fn pressure_apply_at(
    config: &Config,
    mount: &Path,
    min_age: Duration,
    token: &str,
    now: SystemTime,
) -> anyhow::Result<bool> {
    if !token.starts_with("v1:") || token.len() != 67 {
        return Ok(false);
    }

    let mount_canon =
        fs::canonicalize(mount).with_context(|| format!("resolving mount {}", mount.display()))?;
    let mount_meta = fs::metadata(&mount_canon)
        .with_context(|| format!("reading mount metadata {}", mount_canon.display()))?;
    ensure!(
        mount_meta.is_dir(),
        "mount is not a directory: {}",
        mount_canon.display()
    );
    let mount_dev = mount_meta.dev();
    let now_secs = system_time_secs(now).unwrap_or(0);

    let store_config: kache_store::config::Config = config.into();
    let adoptions = Store::read_adoptions(&store_config)?;
    if adoptions.is_empty() {
        return Ok(false);
    }
    let observations = load_observations_readonly(config);
    let managed = load_managed_context(&mount_canon, mount_dev, now_secs, true);
    let gen_dir = generation_dir_for(config, &managed);

    for adoption in &adoptions {
        let Some(backing) = resolve_adoption_backing(&adoptions, adoption, &observations) else {
            continue;
        };
        let Ok(backing_meta) = backing.file.metadata() else {
            continue;
        };
        if backing_meta.dev() != mount_dev
            || backing.path == mount_canon
            || !backing.path.starts_with(&mount_canon)
        {
            continue;
        }
        let Ok(inspection) = inspect_backing(&backing, now_secs) else {
            continue;
        };
        let Some(generation) = resolve_generation(
            &gen_dir,
            adoption,
            backing_meta.ino(),
            &inspection,
            now_secs,
            false,
        )?
        else {
            continue;
        };
        let expected_token = candidate_token(
            adoption,
            backing_meta.dev(),
            backing_meta.ino(),
            mount_dev,
            generation.generation_id,
            generation.generation_started_at,
        );
        if expected_token != token {
            continue;
        }

        let managed_meta = managed.backings.get(&backing.path);
        let orphaned = managed_meta.map_or_else(
            || is_orphaned_from_observations(&backing, adoption, &observations),
            |m| m.orphaned,
        );
        if !orphaned && Duration::from_secs(generation.generation_age_secs) < min_age {
            return Ok(false);
        }

        let lease_scope = managed_meta.map(|m| m.lease_scope.as_path());
        return apply_to_verified_backing(
            config,
            &gen_dir,
            &backing,
            adoption,
            backing_meta.ino(),
            generation.generation_id,
            lease_scope,
            now_secs,
        );
    }

    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn apply_to_verified_backing(
    config: &Config,
    gen_dir: &Path,
    backing: &Backing,
    adoption: &ExternalTargetAdoption,
    backing_ino: u64,
    generation_id: u64,
    lease_scope: Option<&Path>,
    now_secs: u64,
) -> anyhow::Result<bool> {
    let Some((_global, _scoped)) = pressure_target_reservation(config, lease_scope)? else {
        return Ok(false);
    };
    let Some(_backing_lock) = BackingLock::try_lock(&backing.file)? else {
        return Ok(false);
    };

    if validate_backing_config(backing, config).ok() != Some(adoption.id) {
        return Ok(false);
    }
    if recover_quarantine_locked(config, backing, adoption.id).is_err() {
        return Ok(false);
    }
    if consumers_clear(&backing.path, &[backing.file.as_raw_fd()]).is_err() {
        return Ok(false);
    }

    let Some(profile_locks) = ProfileLocks::acquire(&backing.pinned)? else {
        return Ok(false);
    };
    if validate_backing_config(backing, config).ok() != Some(adoption.id)
        || !profile_locks.matches(&backing.pinned)
    {
        return Ok(false);
    }

    let mut ignored = profile_locks.descriptors();
    ignored.push(backing.file.as_raw_fd());
    if consumers_clear(&backing.path, &ignored).is_err() {
        return Ok(false);
    }

    let paths = entries(&backing.pinned)?;
    let usage = usage_projection(backing)?;
    let has_movable = paths.iter().any(|path| {
        path.file_name()
            .is_some_and(|name| !(usage.is_some() && name == ".usage"))
    });
    if !has_movable {
        return Ok(false);
    }

    let quarantine = Quarantine::create(backing, adoption.id)?;
    let mut moved = Vec::new();
    let admission = (|| -> anyhow::Result<()> {
        for path in paths {
            ensure!(
                validate_backing_config(backing, config)? == adoption.id,
                "adoption changed"
            );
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
        super::linux::while_admitting(&quarantine.pinned);
        ensure!(
            validate_backing_config(backing, config)? == adoption.id,
            "adoption changed"
        );
        quarantine.validate(backing)?;
        ensure!(
            profile_locks.matches(&backing.pinned.join(&quarantine.name)),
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
        let mut all_ignored = ignored.clone();
        all_ignored.push(quarantine.file.as_raw_fd());
        if let Some(usage) = &usage {
            all_ignored.push(usage.as_raw_fd());
        }
        consumers_clear(&backing.path, &all_ignored)?;
        consumers_clear(&backing.path.join(&quarantine.name), &all_ignored)?;
        Ok(())
    })();

    if let Err(reason) = admission {
        quarantine
            .restore(backing, &moved)
            .with_context(|| format!("{reason:#}; rollback failed"))?;
        tracing::info!(
            target = %backing.path.display(),
            reason = %reason,
            "pressure target reclaim deferred after quarantine rollback"
        );
        return Ok(false);
    }

    quarantine.validate(backing)?;
    fs::remove_dir_all(backing.pinned.join(&quarantine.name))?;
    backing.file.sync_all()?;

    let next_record = GenerationRecord {
        version: 1,
        adoption_id: adoption.id,
        ino: backing_ino,
        btrfs_fsid: adoption.btrfs_fsid,
        last_cleared_at: Some(now_secs),
        generation_started_at: None,
        generation_id: generation_id.saturating_add(1),
    };
    write_generation_record(gen_dir, &next_record)?;
    crate::unit_prune::forget_verified_watch(&config.cache_dir, &backing.path);

    tracing::info!(
        target = %backing.path.display(),
        entries = moved.len(),
        "pressure target reclaimed"
    );
    Ok(true)
}

#[cfg(test)]
#[test]
fn managed_pressure_reservations_exclude_only_the_target_and_global_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let config = crate::test_support::test_config(temp.path().join("cache"));
    let active = temp.path().join("active");
    let idle = temp.path().join("idle");
    let _active = crate::target_use::shared(&active, "cargo test", &mut std::io::sink()).unwrap();
    let global =
        crate::target_use::shared(&config.cache_dir, "cargo test", &mut std::io::sink()).unwrap();
    assert!(
        pressure_target_reservation(&config, Some(&active))
            .unwrap()
            .is_none()
    );
    assert!(
        pressure_target_reservation(&config, None)
            .unwrap()
            .is_none()
    );
    let idle = pressure_target_reservation(&config, Some(&idle))
        .unwrap()
        .unwrap();
    drop(global);
    assert!(
        crate::target_use::try_exclusive(&config.cache_dir)
            .unwrap()
            .is_none()
    );
    drop(idle);
    assert!(
        crate::target_use::try_exclusive(&config.cache_dir)
            .unwrap()
            .is_some()
    );
}
