//! Bounded pressure-reclaim stages for Kache-owned staging, explicitly
//! registered disposable scratch, and cold compiler cache stores.
//!
//! All three tiers are strictly separated:
//! - [`purge_staging`] / [`preview_staging`]: tier 1 Kache-owned abandoned
//!   staging (`store/staging/`, `store/staging/handoff/cc-*`, and top-level
//!   `cache_dir/*.tmp` / `.tmp*`). Never touches `upload-queue/`.
//! - [`purge_registered_scratch`] / [`preview_registered_scratch`]: tier 1
//!   explicitly registered disposable build scratch, owned by the calling UID,
//!   with explicit `flock` active-use protection and full-subtree idle checks.
//! - [`evict_batch`] / [`preview_evict`]: final-tier cold compiler cache
//!   eviction, applying the store's existing `size_pressure_score` ranking to
//!   entries idle longer than `min_age`, preserving recency, import, durable
//!   upload, and external-retainer guards. Never holds `gc.lock` across calls
//!   so the coordinator can remeasure real Btrfs/filesystem progress between
//!   bounded batches.

use crate::config::Config;
use crate::store::{
    PressureEvictBatch, PressurePreview, STAGING_SWEEP_GRACE, Store, StoreLock,
    preview_stale_staging_dir, sweep_stale_staging_dir,
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// Outcome of one bounded reclaim batch (cache eviction, staging purge, or
/// registered scratch purge). Serializable for bounded owner-local RPC replies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Batch {
    /// Bytes reclaimed in this batch (private disk bytes for cache entries,
    /// file bytes for staging/scratch).
    pub removed_bytes: u64,
    /// Number of entries removed in this batch (distinguishes zero-byte
    /// removals from no-op).
    pub removed_entries: usize,
    /// Eligible entries retained by active pins, locks, imports, or durable
    /// upload intents.
    pub skipped_pinned: usize,
    /// Eligible entries retained because last-ref blobs are still shared
    /// externally.
    pub skipped_shared: usize,
    /// Entries skipped due to I/O, corrupt metadata, safety refusal, or
    /// transient contention.
    pub skipped_errors: usize,
    /// `true` only when every eligible candidate was inspected without hitting
    /// the batch budget early and without contention or read errors that would
    /// prevent establishing exhaustion.
    pub exhausted: bool,
    /// `true` when `gc.lock` or SQLite contention prevented completing the
    /// batch cleanly.
    pub busy: bool,
}

impl From<PressureEvictBatch> for Batch {
    fn from(b: PressureEvictBatch) -> Self {
        Self {
            removed_bytes: b.removed_bytes,
            removed_entries: b.removed_entries,
            skipped_pinned: b.skipped_pinned,
            skipped_shared: b.skipped_shared,
            skipped_errors: b.skipped_errors,
            exhausted: b.exhausted,
            busy: b.busy,
        }
    }
}

/// Read-only preview summary for a cache, staging, or registered-scratch tier.
/// Never mutates files, locks, or observation timestamps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Preview {
    /// Entries currently eligible for reclamation.
    pub eligible_entries: usize,
    /// Estimated reclaimable bytes across `eligible_entries`.
    pub eligible_bytes: u64,
    /// Entries currently blocked by `min_age` (or unknown history).
    pub skipped_young: usize,
    /// Entries blocked by active pins, locks, imports, or durable upload intents.
    pub skipped_pinned: usize,
    /// Entries whose blobs are currently shared with external files.
    pub skipped_shared: usize,
    /// Entries that could not be inspected or failed safety checks.
    pub skipped_errors: usize,
    /// Seconds until the oldest age-blocked entry reaches `min_age`, if any.
    pub next_eligible_in_secs: Option<u64>,
}

impl From<PressurePreview> for Preview {
    fn from(p: PressurePreview) -> Self {
        Self {
            eligible_entries: p.eligible_entries,
            eligible_bytes: p.eligible_bytes,
            skipped_young: p.skipped_young,
            skipped_pinned: p.skipped_pinned,
            skipped_shared: p.skipped_shared,
            skipped_errors: p.skipped_errors,
            next_eligible_in_secs: p.next_eligible_in_secs,
        }
    }
}

impl Preview {
    fn merge(&mut self, other: Self) {
        self.eligible_entries += other.eligible_entries;
        self.eligible_bytes += other.eligible_bytes;
        self.skipped_young += other.skipped_young;
        self.skipped_pinned += other.skipped_pinned;
        self.skipped_shared += other.skipped_shared;
        self.skipped_errors += other.skipped_errors;
        self.next_eligible_in_secs = match (self.next_eligible_in_secs, other.next_eligible_in_secs)
        {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
}

/// Evict one bounded batch of cold entries from the store configured by
/// `config`.
///
/// Acquires `gc.lock` non-blockingly for the duration of the batch and drops it
/// before returning so the coordinator can remeasure real volume progress
/// between batches. Returns `Batch { busy: true, exhausted: false, .. }` when
/// `gc.lock` is held by another collector or SQLite contention prevents
/// establishing exhaustion. Never creates `index.db` if the store does not
/// exist yet.
pub(crate) fn evict_batch(
    config: &Config,
    min_age: Duration,
    max_bytes: u64,
    max_entries: usize,
) -> Result<Batch> {
    if max_bytes == 0 || max_entries == 0 {
        return Ok(Batch {
            exhausted: false,
            ..Default::default()
        });
    }
    if !config.index_db_path().is_file() {
        return Ok(Batch {
            exhausted: true,
            ..Default::default()
        });
    }
    let store = Store::open(config)?;
    let Some(_lock) = store.try_gc_lock()? else {
        return Ok(Batch {
            busy: true,
            exhausted: false,
            ..Default::default()
        });
    };
    let batch = store.evict_pressure_batch(min_age, max_bytes, max_entries)?;
    Ok(batch.into())
}

/// Read-only preview of [`evict_batch`]. Uses `Store::open_read_only`, never
/// creates `index.db`, acquires `gc.lock`, or mutates observation timestamps.
pub(crate) fn preview_evict(config: &Config, min_age: Duration) -> Result<Preview> {
    if !config.index_db_path().is_file() {
        return Ok(Preview::default());
    }
    let store = Store::open_read_only(config)?;
    Ok(store.preview_pressure_eviction(min_age)?.into())
}

/// Reclaim one bounded batch of stale, abandoned Kache-owned staging files and
/// orphaned daemon-publish handoff directories.
///
/// Acquires `gc.lock` non-blockingly when `store/` exists (without opening
/// SQLite, so recovery still works under EDQUOT/ENOSPC), enforces at least
/// [`STAGING_SWEEP_GRACE`], never follows symlinks, and never touches
/// `upload-queue/`.
pub(crate) fn purge_staging(
    config: &Config,
    min_age: Duration,
    max_entries: usize,
) -> Result<Batch> {
    if max_entries == 0 {
        return Ok(Batch {
            exhausted: false,
            ..Default::default()
        });
    }
    let effective_min_age = min_age.max(STAGING_SWEEP_GRACE);
    let _gc_lock = if config.store_dir().is_dir() {
        match StoreLock::try_acquire(&config.store_dir().join("gc.lock"))? {
            Some(lock) => Some(lock),
            None => {
                return Ok(Batch {
                    busy: true,
                    exhausted: false,
                    ..Default::default()
                });
            }
        }
    } else {
        None
    };

    let mut total = Batch {
        exhausted: true,
        ..Default::default()
    };

    // 1. Put-phase staging files under `store/staging/`.
    let staging_dir = config.store_dir().join("staging");
    let staging = sweep_stale_staging_dir(&staging_dir, effective_min_age, max_entries)?;
    total.removed_bytes += staging.removed_bytes;
    total.removed_entries += staging.removed_entries;
    total.skipped_errors += staging.skipped_errors;
    total.exhausted &= staging.exhausted;
    if !total.exhausted {
        return Ok(total);
    }

    // 2. Abandoned wrapper-to-daemon cc handoff directories under `store/staging/handoff/cc-*`.
    let remaining = max_entries.saturating_sub(total.removed_entries);
    let handoff_dir = crate::daemon_publish::handoff_dir(config);
    let handoff = sweep_abandoned_handoffs_bounded(&handoff_dir, effective_min_age, remaining)?;
    total.removed_bytes += handoff.removed_bytes;
    total.removed_entries += handoff.removed_entries;
    total.skipped_errors += handoff.skipped_errors;
    total.exhausted &= handoff.exhausted;
    if !total.exhausted {
        return Ok(total);
    }

    // 3. Top-level stale temp files directly inside `cache_dir` (`.tmp*` / `*.tmp`).
    let remaining = max_entries.saturating_sub(total.removed_entries);
    let top_tmp = sweep_stale_top_level_temps(&config.cache_dir, effective_min_age, remaining)?;
    total.removed_bytes += top_tmp.removed_bytes;
    total.removed_entries += top_tmp.removed_entries;
    total.skipped_errors += top_tmp.skipped_errors;
    total.exhausted &= top_tmp.exhausted;

    Ok(total)
}

/// Read-only preview of [`purge_staging`]. Never mutates files, locks, or
/// observation timestamps.
pub(crate) fn preview_staging(config: &Config, min_age: Duration) -> Result<Preview> {
    let effective_min_age = min_age.max(STAGING_SWEEP_GRACE);
    let mut preview = Preview::from(preview_stale_staging_dir(
        &config.store_dir().join("staging"),
        effective_min_age,
    )?);
    preview.merge(preview_abandoned_handoffs(
        &crate::daemon_publish::handoff_dir(config),
        effective_min_age,
    )?);
    preview.merge(preview_stale_top_level_temps(
        &config.cache_dir,
        effective_min_age,
    )?);
    Ok(preview)
}

/// Remove one bounded batch of stale, unheld entries inside an explicitly
/// registered disposable scratch root. Must be invoked under the configured
/// owner's UID after coordinator/daemon path and mount verification.
pub(crate) fn purge_registered_scratch(
    root: &Path,
    min_age: Duration,
    max_entries: usize,
) -> Result<Batch> {
    let batch = kache_store::scratch::purge_registered_scratch_dir(root, min_age, max_entries)?;
    Ok(batch.into())
}

/// Read-only preview of [`purge_registered_scratch`].
pub(crate) fn preview_registered_scratch(root: &Path, min_age: Duration) -> Result<Preview> {
    let preview = kache_store::scratch::preview_registered_scratch_dir(root, min_age)?;
    Ok(preview.into())
}

fn is_top_level_temp_name(name: &str) -> bool {
    name.starts_with(".tmp") || name.ends_with(".tmp")
}

fn sweep_stale_top_level_temps(
    cache_dir: &Path,
    min_age: Duration,
    max_entries: usize,
) -> Result<Batch> {
    match fs::symlink_metadata(cache_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            return Ok(Batch {
                exhausted: true,
                ..Default::default()
            });
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Batch {
                exhausted: true,
                ..Default::default()
            });
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting cache dir {}", cache_dir.display()));
        }
    }
    let entries = fs::read_dir(cache_dir)
        .with_context(|| format!("reading cache dir {}", cache_dir.display()))?;
    let now = SystemTime::now();
    let mut batch = Batch::default();
    let mut had_read_error = false;
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            had_read_error = true;
            batch.skipped_errors += 1;
            continue;
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !is_top_level_temp_name(name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= min_age);
        if !stale {
            continue;
        }
        if batch.removed_entries >= max_entries {
            batch.exhausted = false;
            return Ok(batch);
        }
        let size = meta.len();
        match fs::remove_file(&path) {
            Ok(()) => {
                batch.removed_entries += 1;
                batch.removed_bytes += size;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => batch.skipped_errors += 1,
        }
    }
    batch.exhausted = !had_read_error;
    Ok(batch)
}

fn preview_stale_top_level_temps(cache_dir: &Path, min_age: Duration) -> Result<Preview> {
    match fs::symlink_metadata(cache_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => return Ok(Preview::default()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Preview::default()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting cache dir {}", cache_dir.display()));
        }
    }
    let entries = fs::read_dir(cache_dir)
        .with_context(|| format!("reading cache dir {}", cache_dir.display()))?;
    let now = SystemTime::now();
    let mut preview = Preview::default();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            preview.skipped_errors += 1;
            continue;
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !is_top_level_temp_name(name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        match meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
        {
            Some(age) if age >= min_age => {
                preview.eligible_entries += 1;
                preview.eligible_bytes += meta.len();
            }
            Some(age) => {
                preview.skipped_young += 1;
                let rem = min_age.saturating_sub(age).as_secs().max(1);
                preview.next_eligible_in_secs = Some(
                    preview
                        .next_eligible_in_secs
                        .map_or(rem, |cur| cur.min(rem)),
                );
            }
            None => {
                preview.skipped_young += 1;
            }
        }
    }
    Ok(preview)
}

fn handoff_newest_mtime(dir: &Path) -> Option<(SystemTime, u64)> {
    let dir_meta = fs::symlink_metadata(dir).ok()?;
    if !dir_meta.file_type().is_dir() {
        return None;
    }
    let mut newest = dir_meta.modified().ok()?;
    let mut bytes = 0u64;
    for entry_res in fs::read_dir(dir).ok()? {
        let entry = entry_res.ok()?;
        let meta = fs::symlink_metadata(entry.path()).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        let mtime = meta.modified().ok()?;
        if mtime > newest {
            newest = mtime;
        }
        if meta.file_type().is_file() {
            bytes = bytes.saturating_add(meta.len());
        }
    }
    Some((newest, bytes))
}

fn sweep_abandoned_handoffs_bounded(
    handoff_dir: &Path,
    min_age: Duration,
    max_entries: usize,
) -> Result<Batch> {
    match fs::symlink_metadata(handoff_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            anyhow::bail!(
                "refusing to sweep non-directory handoff path {}",
                handoff_dir.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Batch {
                exhausted: true,
                ..Default::default()
            });
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting handoff dir {}", handoff_dir.display()));
        }
    }
    let entries = fs::read_dir(handoff_dir)
        .with_context(|| format!("reading handoff dir {}", handoff_dir.display()))?;
    let now = SystemTime::now();
    let mut batch = Batch::default();
    let mut had_read_error = false;

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            had_read_error = true;
            batch.skipped_errors += 1;
            continue;
        };
        let path = entry.path();
        let is_request = entry.file_name().to_string_lossy().starts_with("cc-")
            && fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_dir());
        if !is_request {
            continue;
        }
        let Some((newest, bytes)) = handoff_newest_mtime(&path) else {
            batch.skipped_errors += 1;
            continue;
        };
        if !now.duration_since(newest).is_ok_and(|age| age >= min_age) {
            continue;
        }
        if batch.removed_entries >= max_entries {
            batch.exhausted = false;
            return Ok(batch);
        }
        match fs::remove_dir_all(&path) {
            Ok(()) => {
                batch.removed_entries += 1;
                batch.removed_bytes += bytes;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => batch.skipped_errors += 1,
        }
    }
    batch.exhausted = !had_read_error;
    Ok(batch)
}

fn preview_abandoned_handoffs(handoff_dir: &Path, min_age: Duration) -> Result<Preview> {
    match fs::symlink_metadata(handoff_dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => {
            anyhow::bail!(
                "refusing to preview non-directory handoff path {}",
                handoff_dir.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Preview::default()),
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting handoff dir {}", handoff_dir.display()));
        }
    }
    let entries = fs::read_dir(handoff_dir)
        .with_context(|| format!("reading handoff dir {}", handoff_dir.display()))?;
    let now = SystemTime::now();
    let mut preview = Preview::default();

    for entry_res in entries {
        let Ok(entry) = entry_res else {
            preview.skipped_errors += 1;
            continue;
        };
        let path = entry.path();
        let is_request = entry.file_name().to_string_lossy().starts_with("cc-")
            && fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_dir());
        if !is_request {
            continue;
        }
        let Some((newest, bytes)) = handoff_newest_mtime(&path) else {
            preview.skipped_errors += 1;
            continue;
        };
        match now.duration_since(newest) {
            Ok(age) if age >= min_age => {
                preview.eligible_entries += 1;
                preview.eligible_bytes += bytes;
            }
            Ok(age) => {
                preview.skipped_young += 1;
                let rem = min_age.saturating_sub(age).as_secs().max(1);
                preview.next_eligible_in_secs = Some(
                    preview
                        .next_eligible_in_secs
                        .map_or(rem, |cur| cur.min(rem)),
                );
            }
            Err(_) => {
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

    fn test_config(dir: &Path) -> Config {
        crate::test_support::test_config(dir.to_path_buf())
    }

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
    fn evict_batch_does_not_create_missing_store() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_config(tmp.path());
        let batch = evict_batch(&cfg, Duration::from_secs(12 * 3600), 1024, 16).unwrap();
        assert_eq!(batch.removed_bytes, 0);
        assert_eq!(batch.removed_entries, 0);
        assert!(batch.exhausted);
        assert!(!batch.busy);
        assert!(!cfg.index_db_path().exists());
    }

    #[test]
    fn evict_batch_reports_busy_when_gc_lock_is_held() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_config(tmp.path());
        let store = Store::open(&cfg).unwrap();
        let _lock = store.try_gc_lock().unwrap().unwrap();

        let batch = evict_batch(&cfg, Duration::from_secs(12 * 3600), 1024, 16).unwrap();
        assert!(batch.busy);
        assert!(!batch.exhausted);
        assert_eq!(batch.removed_entries, 0);
    }

    #[test]
    fn purge_staging_sweeps_stale_staging_handoff_and_top_temps_only() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_config(tmp.path());
        let staging = cfg.store_dir().join("staging");
        let handoff = crate::daemon_publish::handoff_dir(&cfg).join("cc-old-1");
        let upload_queue = cfg.cache_dir.join("upload-queue");
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(&handoff).unwrap();
        fs::create_dir_all(&upload_queue).unwrap();

        let old_stage = staging.join("stage-1.tmp");
        let young_stage = staging.join("stage-young.tmp");
        let old_handoff_file = handoff.join("obj.o");
        let old_top_tmp = cfg.cache_dir.join("disk-recovery.tmp");
        let upload_intent = upload_queue.join("deadbeef.json");

        fs::write(&old_stage, b"12345").unwrap();
        fs::write(&young_stage, b"fresh").unwrap();
        fs::write(&old_handoff_file, b"678901").unwrap();
        fs::write(&old_top_tmp, b"tmp").unwrap();
        fs::write(&upload_intent, b"{\"key\":\"deadbeef\"}").unwrap();

        let old = Duration::from_secs(13 * 3600);
        set_age(&old_stage, old);
        set_age(&old_handoff_file, old);
        set_age(&handoff, old);
        set_age(&old_top_tmp, old);
        set_age(&upload_intent, old);

        let min_age = Duration::from_secs(12 * 3600);
        let preview = preview_staging(&cfg, min_age).unwrap();
        assert_eq!(preview.eligible_entries, 3);
        assert_eq!(preview.eligible_bytes, 5 + 6 + 3);
        assert_eq!(preview.skipped_young, 1);

        let batch = purge_staging(&cfg, min_age, 2).unwrap();
        assert_eq!(batch.removed_entries, 2);
        assert!(!batch.exhausted);
        assert!(upload_intent.exists(), "upload-queue must never be touched");

        let batch2 = purge_staging(&cfg, min_age, 4).unwrap();
        assert_eq!(batch2.removed_entries, 1);
        assert!(batch2.exhausted);
        assert!(young_stage.exists());
        assert!(upload_intent.exists());
    }
}
