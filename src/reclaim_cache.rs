//! Bounded pressure-reclaim stages for Kache-owned staging, explicitly
//! registered disposable scratch, and cold compiler cache stores.
//!
//! All three tiers are strictly separated:
//! - [`purge_staging`] / [`preview_staging`]: tier 1 Kache-owned abandoned
//!   staging (`store/staging/`, `store/staging/handoff/cc-*`, and top-level
//!   `cache_dir/*.tmp` / `.tmp*`). On Unix every directory hop is pinned with
//!   `O_DIRECTORY | O_NOFOLLOW` on the same filesystem (`st_dev`, skipping
//!   nested mounts and symlinks), active-use is checked via Linux `/proc`, and
//!   all removals run strictly fd-relative (`unlinkat`) after re-verifying
//!   original `(dev, ino)` identity. Never touches `upload-queue/`.
//! - [`purge_registered_scratch`] / [`preview_registered_scratch`]: tier 1
//!   explicitly registered disposable build scratch, owned by the calling UID,
//!   requiring the explicit producer lock protocol, Linux `/proc` active-use
//!   verification, full-subtree idle checks, and fd-relative removal.
//! - [`evict_batch`] / [`preview_evict`]: final-tier cold compiler cache
//!   eviction, validating store directory layout against symlink/mount escapes,
//!   applying `size_pressure_score` over entries idle longer than `min_age`,
//!   and preserving recency, import, durable-upload, and external-retainer
//!   guards. Never holds `gc.lock` across calls so the coordinator can
//!   remeasure real Btrfs/filesystem progress between bounded batches.

use crate::config::Config;
use crate::store::{PressureEvictBatch, PressurePreview, STAGING_SWEEP_GRACE, Store, StoreLock};
#[cfg(not(unix))]
use crate::store::{preview_stale_staging_dir, sweep_stale_staging_dir};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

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
    /// Eligible entries retained by active pins, locks, open handles, imports,
    /// or durable upload intents.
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
    /// Entries blocked by active pins, locks, open handles, imports, or durable
    /// upload intents.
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
/// Pins `cache_dir`, `store/`, `store/staging/`, and `store/staging/handoff/`
/// with `O_DIRECTORY | O_NOFOLLOW` on Unix (refusing symlink swaps and nested
/// mounts), acquires `gc.lock` non-blockingly when `store/` exists without
/// opening SQLite, enforces at least [`STAGING_SWEEP_GRACE`], verifies
/// active-use via Linux `/proc`, and unlinks strictly fd-relatively after
/// re-verifying original `(dev, ino)` identity. Never touches `upload-queue/`.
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

    #[cfg(unix)]
    {
        unix_staging::purge(config, effective_min_age, max_entries)
    }
    #[cfg(not(unix))]
    {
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
        let staging = sweep_stale_staging_dir(
            &config.store_dir().join("staging"),
            effective_min_age,
            max_entries,
        )?;
        Ok(Batch {
            removed_bytes: staging.removed_bytes,
            removed_entries: staging.removed_entries,
            skipped_pinned: staging.skipped_pinned,
            skipped_shared: 0,
            skipped_errors: staging.skipped_errors,
            exhausted: staging.exhausted,
            busy: false,
        })
    }
}

/// Read-only preview of [`purge_staging`]. Never mutates files, locks, or
/// observation timestamps.
pub(crate) fn preview_staging(config: &Config, min_age: Duration) -> Result<Preview> {
    let effective_min_age = min_age.max(STAGING_SWEEP_GRACE);
    #[cfg(unix)]
    {
        unix_staging::preview(config, effective_min_age)
    }
    #[cfg(not(unix))]
    {
        Ok(Preview::from(preview_stale_staging_dir(
            &config.store_dir().join("staging"),
            effective_min_age,
        )?))
    }
}

/// Remove one bounded batch of stale, lock-protocol-enrolled entries inside an
/// explicitly registered disposable scratch root. Must be invoked under the
/// configured owner's UID after coordinator/daemon path and mount verification.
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

#[cfg(unix)]
mod unix_staging {
    use super::*;
    use crate::store::{preview_stale_staging_pinned, sweep_stale_staging_pinned};
    use kache_store::filesystem::PathIdentity;
    use kache_store::safe_dir::{EntryKind, PinnedDir, procfs_inodes_in_use};
    use std::collections::HashSet;
    use std::ffi::CString;
    use std::time::SystemTime;

    fn is_top_level_temp_name(name: &str) -> bool {
        name.starts_with(".tmp") || name.ends_with(".tmp")
    }

    struct HandoffInspect {
        newest_mtime: SystemTime,
        bytes: u64,
        children: Vec<(CString, PathIdentity, u64)>,
        inodes: HashSet<PathIdentity>,
    }

    /// Inspect a pinned `cc-*` handoff directory strictly fd-relatively.
    /// Handoff request dirs are flat (snapshot files + `pending`/`accepted`
    /// receipt); symlinks, nested dirs, special files, or mount crossings are
    /// refused.
    fn inspect_handoff_request(dir: &PinnedDir) -> Option<HandoffInspect> {
        let mut newest = dir.modified()?;
        let mut bytes = 0u64;
        let mut children = Vec::new();
        let mut inodes = HashSet::new();
        inodes.insert(dir.identity());

        let names = dir.read_dir_names().ok()?;
        for name in names {
            let st = dir.fstatat_nofollow(&name).ok()?;
            if st.kind != EntryKind::File || st.identity.device != dir.identity().device {
                return None;
            }
            let mtime = st.modified?;
            if mtime > newest {
                newest = mtime;
            }
            bytes = bytes.saturating_add(st.size);
            inodes.insert(st.identity);
            children.push((name, st.identity, st.size));
        }

        Some(HandoffInspect {
            newest_mtime: newest,
            bytes,
            children,
            inodes,
        })
    }

    fn sweep_handoffs_pinned(
        handoff_dir: &PinnedDir,
        min_age: Duration,
        max_entries: usize,
    ) -> Result<Batch> {
        let names = handoff_dir.read_dir_names()?;
        let now = SystemTime::now();
        let mut batch = Batch::default();

        for c_name in names {
            let Ok(name) = c_name.to_str() else {
                continue;
            };
            if !name.starts_with("cc-") {
                continue;
            }
            let st = match handoff_dir.fstatat_nofollow(&c_name) {
                Ok(st) => st,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    batch.skipped_errors += 1;
                    continue;
                }
            };
            if st.kind != EntryKind::Dir || st.identity.device != handoff_dir.identity().device {
                batch.skipped_errors += 1;
                continue;
            }
            let req_dir = match handoff_dir.open_child_dir(&c_name) {
                Ok(Some(d)) => d,
                Ok(None) => continue,
                Err(_) => {
                    batch.skipped_errors += 1;
                    continue;
                }
            };
            if req_dir.identity() != st.identity {
                batch.skipped_errors += 1;
                continue;
            }
            let Some(info) = inspect_handoff_request(&req_dir) else {
                batch.skipped_errors += 1;
                continue;
            };
            if !now
                .duration_since(info.newest_mtime)
                .is_ok_and(|age| age >= min_age)
            {
                continue;
            }
            let in_use =
                procfs_inodes_in_use(&info.inodes, &[handoff_dir.raw_fd(), req_dir.raw_fd()])?;
            if !in_use.is_empty() {
                batch.skipped_pinned += 1;
                continue;
            }
            if batch.removed_entries >= max_entries {
                batch.exhausted = false;
                return Ok(batch);
            }
            // Re-verify mtime and children immediately before fd-relative removal.
            let Some(re_info) = inspect_handoff_request(&req_dir) else {
                batch.skipped_errors += 1;
                continue;
            };
            if !SystemTime::now()
                .duration_since(re_info.newest_mtime)
                .is_ok_and(|age| age >= min_age)
            {
                batch.skipped_pinned += 1;
                continue;
            }
            let mut all_unlinked = true;
            for (child_name, child_id, _) in &re_info.children {
                if !info.inodes.contains(child_id)
                    || !req_dir.unlink_file_checked(child_name, *child_id)?
                {
                    all_unlinked = false;
                }
            }
            drop(req_dir);
            if all_unlinked && handoff_dir.remove_empty_dir_checked(&c_name, st.identity)? {
                batch.removed_entries += 1;
                batch.removed_bytes += re_info.bytes;
            } else {
                batch.skipped_errors += 1;
            }
        }
        batch.exhausted = true;
        Ok(batch)
    }

    fn preview_handoffs_pinned(handoff_dir: &PinnedDir, min_age: Duration) -> Result<Preview> {
        let names = handoff_dir.read_dir_names()?;
        let now = SystemTime::now();
        let mut preview = Preview::default();

        for c_name in names {
            let Ok(name) = c_name.to_str() else {
                continue;
            };
            if !name.starts_with("cc-") {
                continue;
            }
            let st = match handoff_dir.fstatat_nofollow(&c_name) {
                Ok(st) => st,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => {
                    preview.skipped_errors += 1;
                    continue;
                }
            };
            if st.kind != EntryKind::Dir || st.identity.device != handoff_dir.identity().device {
                preview.skipped_errors += 1;
                continue;
            }
            let req_dir = match handoff_dir.open_child_dir(&c_name) {
                Ok(Some(d)) => d,
                Ok(None) => continue,
                Err(_) => {
                    preview.skipped_errors += 1;
                    continue;
                }
            };
            let Some(info) = inspect_handoff_request(&req_dir) else {
                preview.skipped_errors += 1;
                continue;
            };
            match now.duration_since(info.newest_mtime) {
                Ok(age) if age >= min_age => {
                    let in_use = procfs_inodes_in_use(
                        &info.inodes,
                        &[handoff_dir.raw_fd(), req_dir.raw_fd()],
                    )?;
                    if !in_use.is_empty() {
                        preview.skipped_pinned += 1;
                    } else {
                        preview.eligible_entries += 1;
                        preview.eligible_bytes += info.bytes;
                    }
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
                Err(_) => preview.skipped_young += 1,
            }
        }
        Ok(preview)
    }

    fn sweep_top_level_temps_pinned(
        cache_dir: &PinnedDir,
        min_age: Duration,
        max_entries: usize,
    ) -> Result<Batch> {
        let names = cache_dir.read_dir_names()?;
        let now = SystemTime::now();
        let mut batch = Batch::default();
        let mut candidates = Vec::new();

        for c_name in names {
            let Ok(name) = c_name.to_str() else {
                continue;
            };
            if !is_top_level_temp_name(name) {
                continue;
            }
            let Ok(st) = cache_dir.fstatat_nofollow(&c_name) else {
                continue;
            };
            if st.kind != EntryKind::File || st.identity.device != cache_dir.identity().device {
                continue;
            }
            let stale = st
                .modified
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age >= min_age);
            if stale {
                candidates.push((c_name, st));
            }
        }

        if candidates.is_empty() {
            batch.exhausted = true;
            return Ok(batch);
        }

        let targets: HashSet<_> = candidates.iter().map(|(_, s)| s.identity).collect();
        let in_use = procfs_inodes_in_use(&targets, &[cache_dir.raw_fd()])?;

        for (c_name, st) in candidates {
            if in_use.contains(&st.identity) {
                batch.skipped_pinned += 1;
                continue;
            }
            if batch.removed_entries >= max_entries {
                batch.exhausted = false;
                return Ok(batch);
            }
            let Ok(re_st) = cache_dir.fstatat_nofollow(&c_name) else {
                continue;
            };
            let still_stale = re_st.kind == EntryKind::File
                && re_st.identity == st.identity
                && re_st
                    .modified
                    .and_then(|m| SystemTime::now().duration_since(m).ok())
                    .is_some_and(|age| age >= min_age);
            if !still_stale {
                batch.skipped_pinned += 1;
                continue;
            }
            match cache_dir.unlink_file_checked(&c_name, st.identity) {
                Ok(true) => {
                    batch.removed_entries += 1;
                    batch.removed_bytes += re_st.size;
                }
                Ok(false) => {}
                Err(_) => batch.skipped_errors += 1,
            }
        }
        batch.exhausted = true;
        Ok(batch)
    }

    fn preview_top_level_temps_pinned(cache_dir: &PinnedDir, min_age: Duration) -> Result<Preview> {
        let names = cache_dir.read_dir_names()?;
        let now = SystemTime::now();
        let mut preview = Preview::default();
        let mut candidates = Vec::new();

        for c_name in names {
            let Ok(name) = c_name.to_str() else {
                continue;
            };
            if !is_top_level_temp_name(name) {
                continue;
            }
            let Ok(st) = cache_dir.fstatat_nofollow(&c_name) else {
                continue;
            };
            if st.kind != EntryKind::File || st.identity.device != cache_dir.identity().device {
                continue;
            }
            match st.modified.and_then(|m| now.duration_since(m).ok()) {
                Some(age) if age >= min_age => candidates.push(st),
                Some(age) => {
                    preview.skipped_young += 1;
                    let rem = min_age.saturating_sub(age).as_secs().max(1);
                    preview.next_eligible_in_secs = Some(
                        preview
                            .next_eligible_in_secs
                            .map_or(rem, |cur| cur.min(rem)),
                    );
                }
                None => preview.skipped_young += 1,
            }
        }

        if !candidates.is_empty() {
            let targets: HashSet<_> = candidates.iter().map(|s| s.identity).collect();
            let in_use = procfs_inodes_in_use(&targets, &[cache_dir.raw_fd()])?;
            for st in candidates {
                if in_use.contains(&st.identity) {
                    preview.skipped_pinned += 1;
                } else {
                    preview.eligible_entries += 1;
                    preview.eligible_bytes += st.size;
                }
            }
        }
        Ok(preview)
    }

    pub(super) fn purge(
        config: &Config,
        effective_min_age: Duration,
        max_entries: usize,
    ) -> Result<Batch> {
        let Some(cache_dir) = PinnedDir::open_chain(&config.cache_dir, &[])? else {
            return Ok(Batch {
                exhausted: true,
                ..Default::default()
            });
        };

        let store_dir = cache_dir.open_child_dir(c"store")?;
        let _gc_lock = if store_dir.is_some() {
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

        // 1. Put-phase staging files under pinned `cache_dir -> store -> staging`.
        if let Some(ref store) = store_dir
            && let Some(staging) = store.open_child_dir(c"staging")?
        {
            let swept = sweep_stale_staging_pinned(&staging, effective_min_age, max_entries)?;
            total.removed_bytes += swept.removed_bytes;
            total.removed_entries += swept.removed_entries;
            total.skipped_pinned += swept.skipped_pinned;
            total.skipped_errors += swept.skipped_errors;
            total.exhausted &= swept.exhausted;
            if !total.exhausted {
                return Ok(total);
            }

            // 2. Abandoned cc handoff dirs under pinned `staging -> handoff`.
            if let Some(handoff) = staging.open_child_dir(c"handoff")? {
                let remaining = max_entries.saturating_sub(total.removed_entries);
                let swept_h = sweep_handoffs_pinned(&handoff, effective_min_age, remaining)?;
                total.removed_bytes += swept_h.removed_bytes;
                total.removed_entries += swept_h.removed_entries;
                total.skipped_pinned += swept_h.skipped_pinned;
                total.skipped_errors += swept_h.skipped_errors;
                total.exhausted &= swept_h.exhausted;
                if !total.exhausted {
                    return Ok(total);
                }
            }
        }

        // 3. Top-level stale temp files directly inside pinned `cache_dir`.
        let remaining = max_entries.saturating_sub(total.removed_entries);
        let top_tmp = sweep_top_level_temps_pinned(&cache_dir, effective_min_age, remaining)?;
        total.removed_bytes += top_tmp.removed_bytes;
        total.removed_entries += top_tmp.removed_entries;
        total.skipped_pinned += top_tmp.skipped_pinned;
        total.skipped_errors += top_tmp.skipped_errors;
        total.exhausted &= top_tmp.exhausted;

        Ok(total)
    }

    pub(super) fn preview(config: &Config, effective_min_age: Duration) -> Result<Preview> {
        let Some(cache_dir) = PinnedDir::open_chain(&config.cache_dir, &[])? else {
            return Ok(Preview::default());
        };
        let mut preview = Preview::default();
        if let Some(store) = cache_dir.open_child_dir(c"store")?
            && let Some(staging) = store.open_child_dir(c"staging")?
        {
            preview.merge(Preview::from(preview_stale_staging_pinned(
                &staging,
                effective_min_age,
            )?));
            if let Some(handoff) = staging.open_child_dir(c"handoff")? {
                preview.merge(preview_handoffs_pinned(&handoff, effective_min_age)?);
            }
        }
        preview.merge(preview_top_level_temps_pinned(
            &cache_dir,
            effective_min_age,
        )?);
        Ok(preview)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use filetime::{FileTime, set_file_mtime};
    use std::fs;
    use std::time::SystemTime;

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

    #[cfg(unix)]
    #[test]
    fn purge_staging_refuses_symlinked_staging_or_handoff_component() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = test_config(tmp.path());
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        let victim = outside.join("keep.tmp");
        fs::write(&victim, b"secret").unwrap();
        set_age(&victim, Duration::from_secs(24 * 3600));

        fs::create_dir_all(cfg.store_dir()).unwrap();
        std::os::unix::fs::symlink(&outside, cfg.store_dir().join("staging")).unwrap();

        let res = purge_staging(&cfg, Duration::from_secs(12 * 3600), 16);
        assert!(res.is_err(), "symlinked staging/ must be refused");
        assert!(victim.exists());
    }
}
