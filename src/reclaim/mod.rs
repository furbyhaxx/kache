mod ipc;
mod policy;

pub(crate) use policy::Policy;

use crate::config::{Config, ManagedStorage, maintenance_owner_uid};
use crate::external_reaper::{self, PressureCandidate};
use anyhow::{Context, Result, ensure};
use policy::{Goal, Sample};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
    sync::LazyLock,
    time::Duration,
};

const CACHE_BATCH: usize = 128;
const MAX_CACHE_BATCHES: usize = 64;
const MAX_TARGETS_PER_PASS: usize = 32;
const PASS_BUDGET: Duration = Duration::from_secs(180);
const LATCH_FILE: &str = "reclaim-pressure.json";
const RUN_LOCK: &str = "reclaim.lock";
static POLICY: LazyLock<Result<Option<Policy>, String>> =
    LazyLock::new(|| Config::reclaim_policy().map_err(|err| format!("{err:#}")));

pub(crate) fn configured() -> Result<Option<&'static Policy>> {
    POLICY
        .as_ref()
        .map(Option::as_ref)
        .map_err(|err| anyhow::anyhow!("reclaim settings: {err}"))
}

pub(crate) fn replaces_legacy() -> bool {
    !matches!(configured(), Ok(None))
}

fn storage() -> Result<ManagedStorage> {
    Config::managed_storage()?
        .filter(|storage| storage.enabled)
        .context("reclaim needs enabled managed storage")
}

fn coordinator(config: &Config) -> Result<u32> {
    match config.maintenance_owner.as_deref() {
        Some(owner) => maintenance_owner_uid(owner)
            .with_context(|| format!("unknown maintenance owner {owner}")),
        None => Ok(crate::platform::current_uid()),
    }
}

pub(crate) fn spawn(config: &Config) -> Result<Option<tokio::task::JoinHandle<()>>> {
    let Some(policy) = configured()? else {
        return Ok(None);
    };
    ipc::spawn(config, policy).map(Some)
}

pub(crate) fn hint(config: &Config) {
    if matches!(configured(), Ok(Some(_))) {
        ipc::hint(config);
    }
}

pub(crate) fn evidence(config: &Config) {
    if matches!(configured(), Ok(Some(_))) {
        ipc::evidence(config);
    }
}

fn try_lock(config: &Config) -> Result<Option<File>> {
    fs::create_dir_all(&config.runtime_dir)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(config.runtime_dir.join(RUN_LOCK))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn capacity_guard(config: &Config) -> Result<Option<File>> {
    let Some(lock) = try_lock(config)? else {
        return Ok(None);
    };
    let Some(policy) = configured()? else {
        return Ok(Some(lock));
    };
    let storage = storage()?;
    let sample = Sample::read(&storage)?;
    let latched = sample.latch(policy, load_latch(&storage)?);
    if sample.goal(policy, latched, None)?.deficit(&sample) > 0 {
        return Ok(None);
    }
    Ok(Some(lock))
}

fn latch_path() -> Result<PathBuf> {
    Ok(dirs::state_dir()
        .context("Kache has no persistent state directory")?
        .join("kache")
        .join(LATCH_FILE))
}

fn load_latch(storage: &ManagedStorage) -> Result<bool> {
    match fs::read(latch_path()?) {
        Ok(bytes) => Ok(serde_json::from_slice::<ManagedStorage>(&bytes)? == *storage),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn save_latch(storage: &ManagedStorage, latched: bool) -> Result<()> {
    let path = latch_path()?;
    if latched {
        fs::create_dir_all(path.parent().context("reclaim latch has no parent")?)?;
        crate::atomic::atomic_replace_deferrable(&path, &serde_json::to_vec(storage)?, true)?;
    } else if let Err(err) = fs::remove_file(path)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        return Err(err.into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Outcome {
    Healthy,
    Preview,
    GoalMet,
    Partial,
    Pending,
}

#[derive(Debug, Deserialize, Serialize)]
struct Report {
    outcome: Outcome,
    goal: Goal,
    before: Sample,
    after: Sample,
    measured_headroom_change: i128,
    remaining_bytes: u64,
    estimated_target_bytes: u64,
    reclaimed_targets: Vec<PathBuf>,
    targets: Vec<PressureCandidate>,
    cache_bytes_evicted: u64,
    other_tiers: Vec<TierPreview>,
    notes: Vec<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct TierPreview {
    tier: String,
    path: PathBuf,
    summary: crate::reclaim_cache::Preview,
}

impl Report {
    fn new(before: Sample, goal: Goal) -> Self {
        let remaining_bytes = goal.deficit(&before);
        Self {
            outcome: Outcome::Healthy,
            goal,
            after: before.clone(),
            before,
            measured_headroom_change: 0,
            remaining_bytes,
            estimated_target_bytes: 0,
            reclaimed_targets: Vec::new(),
            targets: Vec::new(),
            cache_bytes_evicted: 0,
            other_tiers: Vec::new(),
            notes: Vec::new(),
        }
    }

    fn measure(&mut self, storage: &ManagedStorage) -> Result<()> {
        self.after = Sample::read(storage)?;
        self.remaining_bytes = self.goal.deficit(&self.after);
        self.measured_headroom_change =
            i128::from(self.after.headroom()) - i128::from(self.before.headroom());
        Ok(())
    }

    fn collect(
        &mut self,
        policy: &Policy,
        config: &Config,
        storage: &ManagedStorage,
        own_only: bool,
        observe: bool,
        ignore_age: bool,
    ) -> (Vec<(u32, usize)>, bool) {
        self.targets.clear();
        self.estimated_target_bytes = 0;
        let own = crate::platform::current_uid();
        let min_age = if ignore_age {
            Duration::ZERO
        } else {
            policy.target_age()
        };
        let mut users = vec![(own, None)];
        let mut unverified = false;
        if !own_only {
            for user in &policy.participating_users {
                let Some(uid) = maintenance_owner_uid(user) else {
                    unverified = true;
                    self.notes
                        .push(format!("unknown participating user: {user}"));
                    continue;
                };
                if !users.iter().any(|(known, _)| *known == uid) {
                    users.push((uid, Some(user.as_str())));
                }
            }
        }
        let mut eligible = Vec::new();
        for (uid, user) in users {
            let result = if uid == own {
                external_reaper::pressure_candidates(config, &storage.mount, min_age, observe)
            } else {
                match ipc::owner_candidates(uid, observe, ignore_age) {
                    Err(err) if observe && ipc::unreachable(&err) => {
                        ipc::activate_owner(user.unwrap_or_default());
                        ipc::owner_candidates(uid, observe, ignore_age)
                    }
                    result => result,
                }
            };
            match result {
                Ok(candidates) => {
                    for target in candidates {
                        if target.inventory_incomplete {
                            unverified = true;
                            self.notes.push(format!(
                                "unverified target {}: {}",
                                target.path.display(),
                                target.blocked.as_deref().unwrap_or("inventory incomplete")
                            ));
                        } else if target.blocked.is_none() {
                            self.estimated_target_bytes = self
                                .estimated_target_bytes
                                .saturating_add(target.estimated_bytes);
                            eligible.push((uid, self.targets.len()));
                        }
                        self.targets.push(target);
                    }
                }
                Err(err) => {
                    unverified = true;
                    self.notes.push(format!(
                        "target inventory of uid {uid} unavailable: {err:#}"
                    ));
                }
            }
        }
        eligible.sort_unstable_by_key(|(_, index)| {
            use std::cmp::Reverse;
            let entry = &self.targets[*index];
            (
                Reverse(entry.estimated_bytes),
                !entry.orphaned,
                Reverse(entry.last_use_secs),
                Reverse(entry.generation_age_secs),
            )
        });
        (eligible, unverified)
    }
}

fn preview(config: &Config, policy: &Policy, goal: Option<u64>, own_only: bool) -> Result<Report> {
    let storage = storage()?;
    crate::managed_targets::unix::verify_mount(&storage)?;
    let (before, latched) = if !own_only {
        let before = Sample::read(&storage)?;
        let latched = before.latch(policy, load_latch(&storage)?);
        (before, latched)
    } else {
        ipc::sample(config)?
    };
    let resolved = before.goal(policy, latched, goal)?;
    let mut report = Report::new(before, resolved);
    report.collect(policy, config, &storage, own_only, false, false);
    if own_only {
        report
            .notes
            .push("preview includes only this user's inventory".into());
    }
    preview_tiers(config, policy, &storage, own_only, false, &mut report);
    let aged_estimate = report.estimated_target_bytes.saturating_add(
        report
            .other_tiers
            .iter()
            .map(|tier| tier.summary.eligible_bytes)
            .fold(0u64, u64::saturating_add),
    );
    if report.remaining_bytes > 0 && aged_estimate < report.remaining_bytes {
        report.notes.clear();
        if own_only {
            report
                .notes
                .push("preview includes only this user's inventory".into());
        }
        report.collect(policy, config, &storage, own_only, false, true);
        if report.estimated_target_bytes < report.remaining_bytes {
            report.other_tiers.clear();
            preview_tiers(config, policy, &storage, own_only, true, &mut report);
        }
        report.notes.push(
            "age floor relaxed in preview: aged and orphaned candidates cannot cover the remaining deficit"
                .into(),
        );
    }
    if report.remaining_bytes > 0 {
        report.outcome = Outcome::Preview;
    }
    Ok(report)
}

fn apply(config: &Config, policy: &Policy, requested: Option<u64>) -> Result<Report> {
    ensure!(
        coordinator(config)? == crate::platform::current_uid(),
        "only the maintenance owner may apply host-wide reclaim"
    );
    let storage = storage()?;
    let run_lock = try_lock(config)?;
    let before = Sample::read(&storage)?;
    let old_latch = load_latch(&storage)?;
    let latched = before.latch(policy, old_latch);
    let goal = before.goal(policy, latched, requested)?;
    let mut report = Report::new(before, goal);
    if run_lock.is_none() {
        if report.remaining_bytes > 0 {
            report.outcome = Outcome::Pending;
            report
                .notes
                .push("a reclaim or capacity sweep is already running".into());
        }
        return Ok(report);
    }
    if requested.is_none() && latched != old_latch {
        save_latch(&storage, latched)?;
    }
    if report.remaining_bytes == 0 {
        return Ok(report);
    }

    let work_pending = run_tiers(config, policy, &storage, &mut report)?;
    report.outcome = if report.remaining_bytes == 0 {
        if requested.is_none() && latched {
            save_latch(&storage, false)?;
        }
        Outcome::GoalMet
    } else if work_pending {
        Outcome::Pending
    } else {
        Outcome::Partial
    };
    Ok(report)
}

fn purge_staging_and_scratch(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    started: std::time::Instant,
    ignore_age: bool,
    report: &mut Report,
) -> Result<(bool, bool, bool)> {
    let min_age = if ignore_age {
        Duration::ZERO
    } else {
        policy.other_age()
    };
    let staging = crate::reclaim_cache::purge_staging(config, min_age, CACHE_BATCH)?;
    let mut unverified = false;
    if staging.skipped_errors > 0 {
        unverified = true;
        report.notes.push(format!(
            "{} staging entries could not be verified",
            staging.skipped_errors
        ));
    }
    let mut changed = staging.removed_entries > 0;
    let mut pending = !staging.exhausted;
    if changed {
        report.measure(storage)?;
        if report.remaining_bytes == 0 {
            return Ok((true, false, unverified));
        }
    }
    for (index, registration) in policy.scratch.iter().enumerate() {
        if started.elapsed() >= PASS_BUDGET {
            return Ok((changed, true, unverified));
        }
        match registered_batch(
            config,
            policy,
            storage,
            RegistrationKind::Scratch,
            index,
            report.remaining_bytes,
            ignore_age,
        ) {
            Ok(batch) => {
                if batch.skipped_errors > 0 {
                    unverified = true;
                    report.notes.push(format!(
                        "{} scratch entries at {} could not be verified",
                        batch.skipped_errors,
                        registration.path.display()
                    ));
                }
                pending |= !batch.exhausted;
                if batch.removed_entries > 0 {
                    changed = true;
                    report.measure(storage)?;
                    if report.remaining_bytes == 0 {
                        return Ok((true, false, unverified));
                    }
                }
            }
            Err(err) => {
                unverified = true;
                report.notes.push(format!(
                    "scratch {} unavailable: {err:#}",
                    registration.path.display()
                ));
            }
        }
    }
    Ok((changed, pending, unverified))
}

fn clear_targets_pass(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    started: std::time::Instant,
    ignore_age: bool,
    budget: usize,
    report: &mut Report,
) -> Result<(usize, bool, bool)> {
    let (entries, mut unverified) =
        report.collect(policy, config, storage, false, true, ignore_age);
    let limited = entries.len() > budget;
    let min_age = if ignore_age {
        Duration::ZERO
    } else {
        policy.target_age()
    };
    let mut cleared = 0usize;
    for (uid, index) in entries.into_iter().take(budget) {
        if started.elapsed() >= PASS_BUDGET {
            return Ok((cleared, true, unverified));
        }
        let target = &report.targets[index];
        let result = if uid == crate::platform::current_uid() {
            external_reaper::pressure_apply(config, &storage.mount, min_age, &target.token)
        } else {
            ipc::owner_apply(uid, &target.token, ignore_age)
        };
        match result {
            Ok(true) => {
                cleared += 1;
                report.reclaimed_targets.push(target.path.clone());
                report.measure(storage)?;
                if report.remaining_bytes == 0 {
                    return Ok((cleared, false, unverified));
                }
            }
            Ok(false) => report.notes.push(format!(
                "target changed or went busy: {}",
                target.path.display()
            )),
            Err(err) => {
                unverified = true;
                report.notes.push(format!(
                    "could not clear {}: {err:#}",
                    target.path.display()
                ));
            }
        }
    }
    Ok((cleared, limited, unverified))
}

fn evict_caches_pass(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    started: std::time::Instant,
    ignore_age: bool,
    report: &mut Report,
) -> Result<bool> {
    let min_age = if ignore_age {
        Duration::ZERO
    } else {
        policy.other_age()
    };
    for registration in (0..policy.secondary_caches.len())
        .map(Some)
        .chain(std::iter::once(None))
    {
        for i in 0..MAX_CACHE_BATCHES {
            if started.elapsed() >= PASS_BUDGET {
                return Ok(true);
            }
            let batch = if let Some(index) = registration {
                registered_batch(
                    config,
                    policy,
                    storage,
                    RegistrationKind::SecondaryCache,
                    index,
                    report.remaining_bytes,
                    ignore_age,
                )?
            } else {
                crate::reclaim_cache::evict_batch(
                    config,
                    min_age,
                    report.remaining_bytes,
                    CACHE_BATCH,
                )?
            };
            report.cache_bytes_evicted = report
                .cache_bytes_evicted
                .saturating_add(batch.removed_bytes);
            if batch.removed_entries > 0 {
                report.measure(storage)?;
                if report.remaining_bytes == 0 {
                    return Ok(false);
                }
                if settle(storage, report)? {
                    return Ok(true);
                }
                if report.remaining_bytes == 0 {
                    return Ok(false);
                }
            }
            if batch.exhausted {
                break;
            }
            if i + 1 == MAX_CACHE_BATCHES || batch.removed_entries == 0 {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn run_tiers(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    report: &mut Report,
) -> Result<bool> {
    let started = std::time::Instant::now();
    directory_on_volume(storage, &config.cache_dir)?;
    let (changed, scratch_pending, mut unverified) =
        purge_staging_and_scratch(config, policy, storage, started, false, report)?;
    if report.remaining_bytes == 0 {
        return Ok(false);
    }
    if scratch_pending {
        return Ok(true);
    }
    if changed && settle(storage, report)? {
        return Ok(true);
    }
    if report.remaining_bytes == 0 {
        return Ok(false);
    }

    let (cleared_aged, limited, targets_unverified) = clear_targets_pass(
        config,
        policy,
        storage,
        started,
        false,
        MAX_TARGETS_PER_PASS,
        report,
    )?;
    unverified |= targets_unverified;
    if report.remaining_bytes == 0 {
        return Ok(false);
    }
    if limited {
        return Ok(true);
    }
    if cleared_aged > 0 && settle(storage, report)? {
        return Ok(true);
    }
    if report.remaining_bytes == 0 {
        return Ok(false);
    }

    // Aged and orphaned targets did not satisfy the deficit: fall through to
    // idle young targets while still enforcing every active-use protection.
    let remaining_budget = MAX_TARGETS_PER_PASS.saturating_sub(cleared_aged);
    if remaining_budget == 0 {
        return Ok(true);
    }
    let (cleared_young, limited_young, young_unverified) = clear_targets_pass(
        config,
        policy,
        storage,
        started,
        true,
        remaining_budget,
        report,
    )?;
    unverified |= young_unverified;
    if cleared_young > 0 {
        report
            .notes
            .push("age floor relaxed for idle targets to meet remaining deficit".into());
    }
    if report.remaining_bytes == 0 {
        return Ok(false);
    }
    if limited_young {
        return Ok(true);
    }
    if cleared_young > 0 && settle(storage, report)? {
        return Ok(true);
    }
    if report.remaining_bytes == 0 {
        return Ok(false);
    }
    if unverified {
        return Ok(false);
    }
    if !config.auto_gc {
        report
            .notes
            .push("compiler cache eviction is disabled".into());
        return Ok(false);
    }

    if evict_caches_pass(config, policy, storage, started, false, report)? {
        return Ok(true);
    }
    if report.remaining_bytes == 0 {
        return Ok(false);
    }

    // Aged caches did not satisfy the deficit: fall through to idle young
    // staging, scratch, and compiler cache entries while keeping active guards.
    let (young_scratch_changed, young_scratch_pending, _) =
        purge_staging_and_scratch(config, policy, storage, started, true, report)?;
    if report.remaining_bytes == 0 {
        return Ok(false);
    }
    if young_scratch_pending {
        return Ok(true);
    }
    if young_scratch_changed && settle(storage, report)? {
        return Ok(true);
    }
    if report.remaining_bytes == 0 {
        return Ok(false);
    }

    let before_young_cache = report.cache_bytes_evicted;
    let pending = evict_caches_pass(config, policy, storage, started, true, report)?;
    if report.cache_bytes_evicted > before_young_cache {
        report
            .notes
            .push("age floor relaxed for compiler cache to meet remaining deficit".into());
    }
    Ok(pending)
}

fn directory_on_volume(storage: &ManagedStorage, path: &Path) -> Result<fs::Metadata> {
    use std::os::unix::fs::MetadataExt;
    let real = path.canonicalize()?;
    ensure!(
        real == path
            && real != storage.mount
            && real.starts_with(&storage.mount)
            && !real.starts_with(storage.target_root()),
        "directory {} is outside authorized reclaim storage",
        path.display()
    );
    let metadata = fs::metadata(&real)?;
    ensure!(
        metadata.is_dir() && metadata.dev() == fs::metadata(&storage.mount)?.dev(),
        "directory {} is on a different volume",
        path.display()
    );
    Ok(metadata)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum RegistrationKind {
    Scratch,
    SecondaryCache,
}

fn registration(
    policy: &Policy,
    kind: RegistrationKind,
    index: usize,
) -> Result<(&policy::Registration, u32)> {
    let list = match kind {
        RegistrationKind::Scratch => &policy.scratch,
        RegistrationKind::SecondaryCache => &policy.secondary_caches,
    };
    let entry = list.get(index).context("unknown reclaim registration")?;
    let owner =
        maintenance_owner_uid(&entry.owner).context("unknown reclaim registration owner")?;
    Ok((entry, owner))
}

fn registered_batch(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    kind: RegistrationKind,
    index: usize,
    max_bytes: u64,
    ignore_age: bool,
) -> Result<crate::reclaim_cache::Batch> {
    let (entry, uid) = registration(policy, kind, index)?;
    if uid == crate::platform::current_uid() {
        return local_registration(config, policy, storage, kind, index, max_bytes, ignore_age);
    }
    match ipc::registered_batch(uid, kind, index, max_bytes, ignore_age) {
        Err(err) if ipc::unreachable(&err) => {
            ipc::activate_owner(&entry.owner);
            ipc::registered_batch(uid, kind, index, max_bytes, ignore_age)
        }
        result => result,
    }
}

fn registration_path<'a>(
    config: &Config,
    policy: &'a Policy,
    storage: &ManagedStorage,
    kind: RegistrationKind,
    index: usize,
) -> Result<&'a Path> {
    use std::os::unix::fs::MetadataExt;
    crate::managed_targets::unix::verify_mount(storage)?;
    let (entry, owner) = registration(policy, kind, index)?;
    ensure!(
        owner == crate::platform::current_uid(),
        "wrong owner for reclaim registration"
    );
    let metadata = directory_on_volume(storage, &entry.path)?;
    ensure!(
        metadata.uid() == owner,
        "reclaim registration directory ownership changed"
    );
    ensure!(
        !entry.path.starts_with(&config.cache_dir) && !config.cache_dir.starts_with(&entry.path),
        "reclaim registration overlaps the main compiler cache"
    );
    Ok(&entry.path)
}

fn local_registration(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    kind: RegistrationKind,
    index: usize,
    max_bytes: u64,
    ignore_age: bool,
) -> Result<crate::reclaim_cache::Batch> {
    let path = registration_path(config, policy, storage, kind, index)?;
    let min_age = if ignore_age {
        Duration::ZERO
    } else {
        policy.other_age()
    };
    match kind {
        RegistrationKind::Scratch => {
            crate::reclaim_cache::purge_registered_scratch(path, min_age, CACHE_BATCH)
        }
        RegistrationKind::SecondaryCache => crate::reclaim_cache::evict_batch(
            &secondary_config(config, path),
            min_age,
            max_bytes,
            CACHE_BATCH,
        ),
    }
}

fn secondary_config(config: &Config, path: &Path) -> Config {
    let mut config = config.clone();
    config.cache_dir = path.to_path_buf();
    config
}

fn local_preview(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    kind: RegistrationKind,
    index: usize,
    ignore_age: bool,
) -> Result<crate::reclaim_cache::Preview> {
    let path = registration_path(config, policy, storage, kind, index)?;
    let min_age = if ignore_age {
        Duration::ZERO
    } else {
        policy.other_age()
    };
    match kind {
        RegistrationKind::Scratch => {
            crate::reclaim_cache::preview_registered_scratch(path, min_age)
        }
        RegistrationKind::SecondaryCache => {
            crate::reclaim_cache::preview_evict(&secondary_config(config, path), min_age)
        }
    }
}

fn preview_tiers(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    own_only: bool,
    ignore_age: bool,
    report: &mut Report,
) {
    let own = crate::platform::current_uid();
    let min_age = if ignore_age {
        Duration::ZERO
    } else {
        policy.other_age()
    };
    if !own_only {
        let result = directory_on_volume(storage, &config.cache_dir)
            .and_then(|_| crate::reclaim_cache::preview_staging(config, min_age));
        add_tier_preview(report, "staging", &config.cache_dir, result);
    }
    let entries = [
        ("scratch", RegistrationKind::Scratch, &policy.scratch),
        (
            "secondary-cache",
            RegistrationKind::SecondaryCache,
            &policy.secondary_caches,
        ),
    ];
    for (tier, kind, registrations) in entries {
        for (index, registration) in registrations.iter().enumerate() {
            let result = match maintenance_owner_uid(&registration.owner) {
                Some(uid) if uid == own => {
                    local_preview(config, policy, storage, kind, index, ignore_age)
                }
                Some(uid) if !own_only => ipc::registered_preview(uid, kind, index, ignore_age),
                None if !own_only => Err(anyhow::anyhow!("unknown reclaim registration owner")),
                _ => continue,
            };
            add_tier_preview(report, tier, &registration.path, result);
        }
    }
    if !own_only {
        let result = directory_on_volume(storage, &config.cache_dir)
            .and_then(|_| crate::reclaim_cache::preview_evict(config, min_age));
        add_tier_preview(report, "primary-cache", &config.cache_dir, result);
    }
}

fn add_tier_preview(
    report: &mut Report,
    tier: &str,
    path: &Path,
    result: Result<crate::reclaim_cache::Preview>,
) {
    match result {
        Ok(summary) => report.other_tiers.push(TierPreview {
            tier: tier.into(),
            path: path.into(),
            summary,
        }),
        Err(err) => report.notes.push(format!(
            "cannot preview {tier} at {}: {err:#}",
            path.display()
        )),
    }
}

fn settle(storage: &ManagedStorage, report: &mut Report) -> Result<bool> {
    if !matches!(
        storage.identity,
        crate::config::managed_storage::ManagedMount::Btrfs { .. }
    ) {
        return Ok(false);
    }
    let mount = File::open(&storage.mount)?;
    use std::os::fd::AsRawFd;
    // SAFETY: mount owns the descriptor for the duration of the call.
    if unsafe { libc::syncfs(mount.as_raw_fd()) } != 0 {
        report.notes.push(format!(
            "quota accounting did not settle: {}",
            std::io::Error::last_os_error()
        ));
        return Ok(true);
    }
    report.measure(storage)?;
    Ok(false)
}

pub(crate) fn command(
    config: &Config,
    dry_run: bool,
    yes: bool,
    min_free: Option<&str>,
    json: bool,
) -> Result<()> {
    use std::io::{IsTerminal, Write};
    let policy = configured()?.context("reclaim is not enabled in the host configuration")?;
    let goal = min_free
        .map(str::parse::<bytesize::ByteSize>)
        .transpose()
        .map_err(anyhow::Error::msg)?
        .map(|size| size.as_u64());
    let own_only = coordinator(config)? != crate::platform::current_uid();
    let report = if dry_run || !yes {
        let preview = match preview(config, policy, goal, own_only) {
            Ok(report) => report,
            Err(err) if dry_run && own_only => {
                return print_local_preview(config, policy, json, err);
            }
            Err(err) => return Err(err),
        };
        if dry_run || preview.remaining_bytes == 0 {
            print_report(&preview, json)?;
            return Ok(());
        }
        ensure!(
            std::io::stdin().is_terminal() && !json,
            "reclaim needs --yes to apply without an interactive terminal"
        );
        ensure!(
            !own_only,
            "only the maintenance owner may apply host-wide reclaim"
        );
        print_report(&preview, false)?;
        print!("Apply reclaim? [y/N] ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        ensure!(
            matches!(answer.trim(), "y" | "Y" | "yes" | "YES"),
            "reclaim cancelled"
        );
        ipc::apply_request(config, goal)?
    } else {
        ensure!(
            !own_only,
            "only the maintenance owner may apply host-wide reclaim"
        );
        ipc::apply_request(config, goal)?
    };
    let failure = (!matches!(report.outcome, Outcome::Healthy | Outcome::GoalMet))
        .then_some("reclaim did not confirm the requested headroom");
    crate::machine::still_failed(print_report(&report, json), failure)?;
    if let Some(message) = failure {
        return Err(crate::machine::Reported(message.into()).into());
    }
    Ok(())
}

fn print_local_preview(
    config: &Config,
    policy: &Policy,
    json: bool,
    error: anyhow::Error,
) -> Result<()> {
    let storage = storage()?;
    crate::managed_targets::unix::verify_mount(&storage)?;
    let targets =
        external_reaper::pressure_candidates(config, &storage.mount, policy.target_age(), false)?;
    let note =
        format!("only this user's target inventory is available; headroom unverified: {error:#}");
    if json {
        write_json(&serde_json::json!({
            "outcome": "preview", "goal": null, "before": null, "after": null,
            "remaining_bytes": null, "targets": targets, "notes": [note]
        }))?;
    } else {
        println!("{note}");
        for target in targets {
            println!(
                "  {}: {}",
                target.path.display(),
                target.blocked.as_deref().unwrap_or("eligible at preview")
            );
        }
    }
    Ok(())
}

fn print_report(report: &Report, json: bool) -> Result<()> {
    if json {
        write_json(report)?;
    } else {
        use bytesize::ByteSize;
        println!(
            "Reclaim {:?}: {}{}",
            report.outcome,
            report.before.volume.display(),
            report
                .before
                .limiting_quota
                .as_ref()
                .map_or_else(String::new, |quota| format!(" ({quota})"))
        );
        println!(
            "Headroom: {} → {}; remaining deficit: {}",
            ByteSize(report.before.headroom()),
            ByteSize(report.after.headroom()),
            ByteSize(report.remaining_bytes)
        );
        println!(
            "Eligible target estimate: {}; compiler cache evicted: {}",
            ByteSize(report.estimated_target_bytes),
            ByteSize(report.cache_bytes_evicted)
        );
        for tier in &report.other_tiers {
            let summary = &tier.summary;
            println!(
                "  {} {}: {} eligible ({}), {} young, {} pinned, {} shared, {} unverifiable",
                tier.tier,
                tier.path.display(),
                summary.eligible_entries,
                ByteSize(summary.eligible_bytes),
                summary.skipped_young,
                summary.skipped_pinned,
                summary.skipped_shared,
                summary.skipped_errors
            );
        }
        for target in &report.targets {
            println!(
                "  {}: {}",
                target.path.display(),
                target.blocked.as_deref().unwrap_or("eligible at preview")
            );
        }
        for path in &report.reclaimed_targets {
            println!("  cleared {}", path.display());
        }
        for note in &report.notes {
            println!("  {note}");
        }
    }
    Ok(())
}

fn write_json(value: &impl Serialize) -> Result<()> {
    use std::io::Write;
    let mut output = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut output, value)
        .map_err(std::io::Error::from)
        .and_then(|()| writeln!(output))
        .and_then(|()| output.flush())
        .map_err(crate::machine::stdout_error)
}

pub(crate) use ipc::session_command;
