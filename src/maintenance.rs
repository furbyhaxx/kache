//! Store maintenance the daemon runs when the machine looks quiet.
//!
//! Each check first heals drift in the blob index ([`crate::blob_heal`]) and
//! then compacts `index.db` ([`crate::index_compact`]): a heal frees rows, and
//! the compaction after it returns their pages to the disk. Both hold the
//! index write lock while they work, so both wait for a moment with no build.
//! Then, at most hourly, [`crate::worktree_discovery`] records the targets in
//! the Git worktrees of known repositories, and [`crate::target_cleanup`]
//! removes target directories the configuration no longer wants kept. When
//! neither walked targets, and the index was not repaired or compacted,
//! [`crate::target_dedup`] may clone a stored blob over an old target file
//! that holds a full copy of it.

use crate::config::Config;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// No wrapper request for this long counts as quiet. Permits cover only the
/// miss path; a build made of hits holds none but still sends requests.
pub(crate) const QUIET_AFTER: Duration = Duration::from_secs(60);
/// Delay before the first check, short enough that a daemon living for one
/// CI job still gets one.
const FIRST_CHECK_AFTER: Duration = Duration::from_secs(60);
const CHECK_INTERVAL: Duration = Duration::from_secs(300);
/// Minimum interval between periodic index housekeeping sweeps (file hashes,
/// input predictions, stale key locks). Keeps `index.db` bounded even when
/// blob GC is backed off or the store is under its size cap.
pub(crate) const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(6 * 3600);

/// Monotonic record of the last wrapper request the daemon accepted.
#[derive(Debug)]
pub(crate) struct RequestClock {
    origin: Instant,
    last_ms: AtomicU64,
}

impl RequestClock {
    /// Daemon start counts as a request.
    pub(crate) fn new() -> Self {
        Self {
            origin: Instant::now(),
            last_ms: AtomicU64::new(0),
        }
    }

    /// A clock whose last request is long past.
    #[cfg(test)]
    pub(crate) fn idle() -> Self {
        Self {
            origin: Instant::now() - 2 * QUIET_AFTER,
            last_ms: AtomicU64::new(0),
        }
    }

    fn ms_at(&self, at: Instant) -> u64 {
        at.saturating_duration_since(self.origin).as_millis() as u64
    }

    pub(crate) fn touch(&self, at: Instant) {
        self.last_ms.fetch_max(self.ms_at(at), Ordering::Relaxed);
    }

    fn idle_at(&self, now: Instant) -> Duration {
        let last = self.last_ms.load(Ordering::Relaxed);
        Duration::from_millis(self.ms_at(now).saturating_sub(last))
    }

    pub(crate) fn idle_for(&self) -> Duration {
        self.idle_at(Instant::now())
    }
}

/// Quiet means no compile or leased test binary holds a permit and no
/// wrapper request arrived for [`QUIET_AFTER`]. Unreadable permit slots are
/// not quiet.
pub(crate) fn is_quiet(permits: Option<u32>, since_last_request: Duration) -> bool {
    permits == Some(0) && since_last_request >= QUIET_AFTER
}

/// What asked for the maintenance.
#[derive(Clone, Copy)]
pub(crate) enum Trigger<'a> {
    Periodic(&'a RequestClock),
    Shutdown,
}

impl Trigger<'_> {
    /// Time since the last request. The shutdown request itself just arrived,
    /// so its age is waived.
    pub(crate) fn idle_for(self) -> Duration {
        match self {
            Trigger::Periodic(clock) => clock.idle_for(),
            Trigger::Shutdown => Duration::MAX,
        }
    }
}

pub(crate) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One maintenance pass. Blocking: call from `spawn_blocking`. The steps log
/// their own failures; one failing does not stop the other. The dedup slice
/// runs only when the earlier steps left the gap free.
pub(crate) fn run(config: &Config, trigger: Trigger<'_>) {
    #[cfg(target_os = "linux")]
    let managed_reclaim = crate::reclaim::replaces_legacy();
    #[cfg(not(target_os = "linux"))]
    let managed_reclaim = false;
    let shared = config.automatic_maintenance_allowed().then(|| {
        let heal = crate::blob_heal::run(config, trigger);
        let housekeeping = run_periodic_housekeeping(config, trigger);
        let compact = crate::index_compact::run(config, trigger);
        let discovered = crate::worktree_discovery::run(config, trigger);
        let cleaned = !managed_reclaim && crate::target_cleanup::run(config, trigger);
        (heal, housekeeping, compact, discovered, cleaned)
    });
    #[cfg(unix)]
    crate::managed_targets::reconcile::periodic_tick();
    let reaped = !managed_reclaim && crate::external_reaper::run(config, trigger);
    if let Some((heal, housekeeping, compact, discovered, cleaned)) = shared
        && !housekeeping
        && gap_still_free(
            heal.as_ref(),
            compact.as_ref(),
            discovered,
            cleaned || reaped,
        )
    {
        crate::target_dedup::idle_slice(config, trigger);
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
struct HousekeepingRecord {
    last_run: u64,
}

fn housekeeping_state_path(cache_dir: &std::path::Path) -> std::path::PathBuf {
    cache_dir.join("housekeeping-last-run.json")
}

fn housekeeping_due(cache_dir: &std::path::Path, now: u64) -> bool {
    let Ok(bytes) = std::fs::read(housekeeping_state_path(cache_dir)) else {
        return true;
    };
    let Ok(record) = serde_json::from_slice::<HousekeepingRecord>(&bytes) else {
        return true;
    };
    record.last_run > now || now.saturating_sub(record.last_run) >= HOUSEKEEPING_INTERVAL.as_secs()
}

fn record_housekeeping_run(cache_dir: &std::path::Path, now: u64) {
    if let Ok(json) = serde_json::to_vec(&HousekeepingRecord { last_run: now })
        && let Err(error) =
            crate::atomic::atomic_replace(&housekeeping_state_path(cache_dir), &json)
    {
        tracing::debug!("maintenance: could not record housekeeping time: {error:#}");
    }
}

/// Periodic sweep of per-key index tables (`file_hashes`, `input_predictions`)
/// and stale key locks. Runs only on quiet periodic ticks at most once per
/// [`HOUSEKEEPING_INTERVAL`], before [`crate::index_compact`] so freed pages
/// can be vacuumed right away. Returns `true` when it pruned anything.
fn run_periodic_housekeeping(config: &Config, trigger: Trigger<'_>) -> bool {
    if !matches!(trigger, Trigger::Periodic(_)) {
        return false;
    }
    let cache_dir = &config.cache_dir;
    let now = unix_now_secs();
    if !housekeeping_due(cache_dir, now) {
        return false;
    }
    if !is_quiet(
        crate::scheduler::permits_in_use(cache_dir),
        trigger.idle_for(),
    ) {
        return false;
    }
    let store = match crate::store::Store::open(config) {
        Ok(store) => store,
        Err(error) => {
            tracing::warn!("maintenance: could not open store for housekeeping: {error:#}");
            return false;
        }
    };
    let Some(_gc_lock) = store.try_gc_lock().ok().flatten() else {
        return false;
    };
    if !is_quiet(
        crate::scheduler::permits_in_use(cache_dir),
        trigger.idle_for(),
    ) {
        return false;
    }
    let stats = store.sweep_housekeeping();
    record_housekeeping_run(cache_dir, now);
    let pruned =
        stats.file_hashes_pruned > 0 || stats.predictions_pruned > 0 || stats.key_locks_removed > 0;
    if pruned {
        tracing::info!(
            file_hashes_pruned = stats.file_hashes_pruned,
            predictions_pruned = stats.predictions_pruned,
            key_locks_removed = stats.key_locks_removed,
            "periodic index housekeeping pruned stale rows"
        );
    }
    pruned
}

/// The clone slice waits for a check that did not already rewrite the index,
/// discover targets or clean them. A skipped or busy index still counts as
/// free: those returns are a few queries. An error does not.
fn gap_still_free(
    heal: Option<&crate::blob_heal::Outcome>,
    compact: Option<&crate::index_compact::Outcome>,
    discovered: bool,
    cleaned: bool,
) -> bool {
    !discovered
        && !cleaned
        && heal.is_some_and(heal_left_the_gap)
        && compact.is_some_and(compact_left_the_gap)
}

fn heal_left_the_gap(outcome: &crate::blob_heal::Outcome) -> bool {
    matches!(
        outcome,
        crate::blob_heal::Outcome::NotNeeded
            | crate::blob_heal::Outcome::Skipped(_)
            | crate::blob_heal::Outcome::IndexBusy
    )
}

fn compact_left_the_gap(outcome: &crate::index_compact::Outcome) -> bool {
    matches!(
        outcome,
        crate::index_compact::Outcome::NotNeeded | crate::index_compact::Outcome::Skipped(_)
    )
}

/// Check shortly after daemon start, then every few minutes. A check that
/// finds nothing to do costs two index opens, one aggregate query over the
/// blob tables and three PRAGMAs. With `auto_share_target_files` on, a quiet
/// check also runs one short clone slice over the tracked targets.
pub(crate) fn spawn_periodic(
    config: Config,
    clock: Arc<RequestClock>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_CHECK_AFTER).await;
        let mut interval = tokio::time::interval(CHECK_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let config = config.clone();
            let clock = clock.clone();
            let task = tokio::task::spawn_blocking(move || run(&config, Trigger::Periodic(&clock)));
            if let Err(error) = task.await {
                tracing::warn!("store maintenance task panicked: {error}");
            }
        }
    })
}

/// The shutdown pass: quiet rules only, so a contended index yields at once.
pub(crate) async fn run_at_shutdown(config: Config) {
    let task = tokio::task::spawn_blocking(move || run(&config, Trigger::Shutdown));
    if let Err(error) = task.await {
        tracing::warn!("store maintenance task panicked: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);

    #[test]
    fn schedule_is_the_documented_one() {
        assert_eq!(QUIET_AFTER, Duration::from_secs(60));
        assert_eq!(FIRST_CHECK_AFTER, Duration::from_secs(60));
        assert_eq!(CHECK_INTERVAL, Duration::from_secs(300));
        // 2026-01-01: a clock stuck at 0 would make every record look fresh.
        assert!(unix_now_secs() > 1_767_225_600);
    }

    #[test]
    fn quiet_needs_zero_permits_and_a_minute_without_requests() {
        assert!(is_quiet(Some(0), QUIET_AFTER));
        assert!(is_quiet(Some(0), Duration::MAX));
        assert!(!is_quiet(Some(0), QUIET_AFTER - SEC));
        assert!(!is_quiet(Some(1), QUIET_AFTER));
        assert!(!is_quiet(None, Duration::MAX));
    }

    #[test]
    fn request_clock_measures_time_since_the_latest_request() {
        let clock = RequestClock::new();
        let t0 = clock.origin;
        assert_eq!(clock.idle_at(t0), Duration::ZERO);
        assert_eq!(clock.idle_at(t0 + 90 * SEC), 90 * SEC);

        clock.touch(t0 + 30 * SEC);
        assert_eq!(clock.idle_at(t0 + 90 * SEC), 60 * SEC);
        // An older request must not move the mark back.
        clock.touch(t0 + 10 * SEC);
        assert_eq!(clock.idle_at(t0 + 90 * SEC), 60 * SEC);
        // A reading from before the last request is zero, not a wraparound.
        assert_eq!(clock.idle_at(t0 + 20 * SEC), Duration::ZERO);
        assert!(clock.idle_for() < 30 * SEC);
    }

    /// Both steps run in one pass, the heal first.
    #[test]
    #[cfg(unix)]
    fn one_pass_heals_the_blob_index_and_compacts_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::test_support::test_config(dir.path().to_path_buf());
        let store = crate::store::Store::open(&config).unwrap();
        store
            .file_hash_cache()
            .db()
            .execute_batch(
                "INSERT INTO blobs (hash, size, refcount) VALUES ('unowned', 4096, 1);
                 CREATE TABLE legacy(payload BLOB);
                 INSERT INTO legacy VALUES (zeroblob(83886080));
                 DROP TABLE legacy;",
            )
            .unwrap();
        assert_eq!(store.blob_refcount_drift().unwrap().unowned, 1);
        let index = config.cache_dir.join("index.db");
        assert!(std::fs::metadata(&index).unwrap().len() >= 80 << 20);

        run(&config, Trigger::Shutdown);
        assert!(store.blob_refcount_drift().unwrap().is_clean());
        assert!(std::fs::metadata(&index).unwrap().len() < 8 << 20);
    }

    #[cfg(unix)]
    #[test]
    fn non_owner_skips_index_maintenance_even_at_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = crate::test_support::test_config(dir.path().to_path_buf());
        let store = crate::store::Store::open(&config).unwrap();
        store
            .file_hash_cache()
            .db()
            .execute_batch(
                "INSERT INTO blobs (hash, size, refcount) VALUES ('unowned', 4096, 1);
                 CREATE TABLE legacy(payload BLOB);
                 INSERT INTO legacy VALUES (zeroblob(83886080));
                 DROP TABLE legacy;",
            )
            .unwrap();
        config.external_target_reap = true;
        config.target_cleanup_config_valid = true;
        // SAFETY: geteuid has no preconditions.
        config.maintenance_owner = Some(unsafe { libc::geteuid() }.wrapping_add(1).to_string());
        for trigger in [Trigger::Periodic(&RequestClock::idle()), Trigger::Shutdown] {
            config.external_target_reap_interval_minutes = 0;
            run(&config, trigger);
            config.external_target_reap_interval_minutes = 60;
            #[cfg(target_os = "linux")]
            assert!(
                !crate::external_reaper::run(&config, trigger),
                "the maintenance pass must already have consumed the reaper interval"
            );
            assert_eq!(store.blob_refcount_drift().unwrap().unowned, 1);
            assert!(
                std::fs::metadata(config.cache_dir.join("index.db"))
                    .unwrap()
                    .len()
                    >= 80 << 20
            );
        }

        // SAFETY: geteuid has no preconditions.
        config.maintenance_owner = Some(unsafe { libc::geteuid() }.to_string());
        run(&config, Trigger::Shutdown);
        assert!(store.blob_refcount_drift().unwrap().is_clean());
    }

    #[test]
    fn trigger_reports_request_age() {
        let fresh = RequestClock::new();
        assert!(Trigger::Periodic(&fresh).idle_for() < QUIET_AFTER);
        let idle = RequestClock::idle();
        let age = Trigger::Periodic(&idle).idle_for();
        assert!(age >= 2 * QUIET_AFTER && age < 3 * QUIET_AFTER, "{age:?}");
        assert_eq!(Trigger::Shutdown.idle_for(), Duration::MAX);
    }

    #[test]
    fn dedup_waits_for_a_check_that_did_not_already_work() {
        let idle_heal = crate::blob_heal::Outcome::NotNeeded;
        let idle_compact = crate::index_compact::Outcome::NotNeeded;
        assert!(gap_still_free(
            Some(&idle_heal),
            Some(&idle_compact),
            false,
            false
        ));
        assert!(!gap_still_free(None, Some(&idle_compact), false, false));
        assert!(!gap_still_free(Some(&idle_heal), None, false, false));
        assert!(!gap_still_free(
            Some(&idle_heal),
            Some(&idle_compact),
            false,
            true
        ));
        assert!(!gap_still_free(
            Some(&idle_heal),
            Some(&idle_compact),
            true,
            false
        ));

        let healed = crate::blob_heal::Outcome::Healed {
            probe: crate::store::BlobRefcountDrift::default(),
            removed: 0,
            repaired: crate::store::BlobIndexDrift::default(),
            swept: None,
            elapsed: Duration::ZERO,
        };
        assert!(!gap_still_free(
            Some(&healed),
            Some(&idle_compact),
            false,
            false
        ));
        let failed = crate::blob_heal::Outcome::Failed {
            reason: "unreadable".to_string(),
        };
        assert!(!gap_still_free(
            Some(&failed),
            Some(&idle_compact),
            false,
            false
        ));
        let compacted = crate::index_compact::Outcome::Attempted {
            mode: crate::index_compact::Mode::Quiet,
            result: crate::cache_key::IndexCompaction::NotNeeded,
            elapsed: Duration::ZERO,
        };
        assert!(!gap_still_free(
            Some(&idle_heal),
            Some(&compacted),
            false,
            false
        ));

        let skipped_heal = crate::blob_heal::Outcome::Skipped(crate::blob_heal::SkipReason::Busy);
        let skipped_compact =
            crate::index_compact::Outcome::Skipped(crate::index_compact::SkipReason::Busy);
        assert!(gap_still_free(
            Some(&skipped_heal),
            Some(&skipped_compact),
            false,
            false
        ));
        assert!(gap_still_free(
            Some(&crate::blob_heal::Outcome::IndexBusy),
            Some(&idle_compact),
            false,
            false
        ));
    }

    #[test]
    fn periodic_housekeeping_prunes_once_per_interval_when_quiet() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::test_support::test_config(dir.path().to_path_buf());
        let store = crate::store::Store::open(&config).unwrap();
        store
            .file_hash_cache()
            .db()
            .execute(
                "INSERT INTO file_hashes (path, size, mtime_ns, hash, updated_at)
                 VALUES ('/stale', 1, 1, 'h', '2000-01-01 00:00:00')",
                [],
            )
            .unwrap();

        // Shutdown trigger and busy periodic trigger both skip.
        assert!(!run_periodic_housekeeping(&config, Trigger::Shutdown));
        let fresh = RequestClock::new();
        assert!(!run_periodic_housekeeping(
            &config,
            Trigger::Periodic(&fresh)
        ));

        // Quiet periodic trigger runs once and records its timestamp.
        let idle = RequestClock::idle();
        assert!(run_periodic_housekeeping(&config, Trigger::Periodic(&idle)));
        let count: i64 = store
            .file_hash_cache()
            .db()
            .query_row("SELECT COUNT(*) FROM file_hashes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);

        // A second quiet tick inside HOUSEKEEPING_INTERVAL does not run again.
        store
            .file_hash_cache()
            .db()
            .execute(
                "INSERT INTO file_hashes (path, size, mtime_ns, hash, updated_at)
                 VALUES ('/stale-2', 1, 1, 'h', '2000-01-01 00:00:00')",
                [],
            )
            .unwrap();
        assert!(!run_periodic_housekeeping(
            &config,
            Trigger::Periodic(&idle)
        ));
        let count: i64 = store
            .file_hash_cache()
            .db()
            .query_row("SELECT COUNT(*) FROM file_hashes", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }
}
