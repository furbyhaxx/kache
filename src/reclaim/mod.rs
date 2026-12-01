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

const CACHE_BATCH: usize = 32;
const MAX_CACHE_BATCHES: usize = 16;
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
    ) -> Vec<(u32, usize)> {
        let own = crate::platform::current_uid();
        let mut users = vec![(own, None)];
        if !own_only {
            for user in &policy.participating_users {
                let Some(uid) = maintenance_owner_uid(user) else {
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
                external_reaper::pressure_candidates(
                    config,
                    &storage.mount,
                    policy.target_age(),
                    observe,
                )
            } else {
                match ipc::owner_candidates(uid, observe) {
                    Err(err) if observe && ipc::unreachable(&err) => {
                        ipc::activate_owner(user.unwrap_or_default());
                        ipc::owner_candidates(uid, observe)
                    }
                    result => result,
                }
            };
            match result {
                Ok(candidates) => {
                    for target in candidates {
                        if target.inventory_incomplete {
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
                Err(err) => self.notes.push(format!(
                    "target inventory of uid {uid} unavailable: {err:#}"
                )),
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
        eligible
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
    report.collect(policy, config, &storage, own_only, false);
    if own_only {
        report
            .notes
            .push("preview includes only this user's inventory".into());
    }
    preview_tiers(config, policy, &storage, own_only, &mut report);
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

fn run_tiers(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    report: &mut Report,
) -> Result<bool> {
    let started = std::time::Instant::now();
    directory_on_volume(storage, &config.cache_dir)?;
    let staging = crate::reclaim_cache::purge_staging(config, policy.other_age(), CACHE_BATCH)?;
    if staging.skipped_errors > 0 {
        report.notes.push(format!(
            "{} staging entries could not be verified",
            staging.skipped_errors
        ));
    }
    let mut changed = staging.removed_entries > 0;
    let mut scratch_pending = !staging.exhausted;
    if changed {
        report.measure(storage)?;
        if report.remaining_bytes == 0 {
            return Ok(false);
        }
    }
    for (index, registration) in policy.scratch.iter().enumerate() {
        if started.elapsed() >= PASS_BUDGET {
            return Ok(true);
        }
        match registered_batch(
            config,
            policy,
            storage,
            RegistrationKind::Scratch,
            index,
            report.remaining_bytes,
        ) {
            Ok(batch) => {
                if batch.skipped_errors > 0 {
                    report.notes.push(format!(
                        "{} scratch entries at {} could not be verified",
                        batch.skipped_errors,
                        registration.path.display()
                    ));
                }
                scratch_pending |= !batch.exhausted;
                if batch.removed_entries > 0 {
                    changed = true;
                    report.measure(storage)?;
                    if report.remaining_bytes == 0 {
                        return Ok(false);
                    }
                }
            }
            Err(err) => report.notes.push(format!(
                "scratch {} unavailable: {err:#}",
                registration.path.display()
            )),
        }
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
    changed = false;
    let entries = report.collect(policy, config, storage, false, true);
    let limited = entries.len() > MAX_TARGETS_PER_PASS;
    for (uid, index) in entries.into_iter().take(MAX_TARGETS_PER_PASS) {
        if started.elapsed() >= PASS_BUDGET {
            return Ok(true);
        }
        let target = &report.targets[index];
        let result = if uid == crate::platform::current_uid() {
            external_reaper::pressure_apply(
                config,
                &storage.mount,
                policy.target_age(),
                &target.token,
            )
        } else {
            ipc::owner_apply(uid, &target.token)
        };
        match result {
            Ok(true) => {
                changed = true;
                report.reclaimed_targets.push(target.path.clone());
                report.measure(storage)?;
                if report.remaining_bytes == 0 {
                    return Ok(false);
                }
            }
            Ok(false) => report.notes.push(format!(
                "target changed or went busy: {}",
                target.path.display()
            )),
            Err(err) => report.notes.push(format!(
                "could not clear {}: {err:#}",
                target.path.display()
            )),
        }
    }
    if limited {
        return Ok(true);
    }
    if !report.notes.is_empty() {
        return Ok(false);
    }
    if changed && settle(storage, report)? {
        return Ok(true);
    }
    if report.remaining_bytes == 0 {
        return Ok(false);
    }
    if !config.auto_gc {
        report
            .notes
            .push("compiler cache eviction is disabled".into());
        return Ok(false);
    }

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
                )?
            } else {
                crate::reclaim_cache::evict_batch(
                    config,
                    policy.other_age(),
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
) -> Result<crate::reclaim_cache::Batch> {
    let (entry, uid) = registration(policy, kind, index)?;
    if uid == crate::platform::current_uid() {
        return local_registration(config, policy, storage, kind, index, max_bytes);
    }
    match ipc::registered_batch(uid, kind, index, max_bytes) {
        Err(err) if ipc::unreachable(&err) => {
            ipc::activate_owner(&entry.owner);
            ipc::registered_batch(uid, kind, index, max_bytes)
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
) -> Result<crate::reclaim_cache::Batch> {
    let path = registration_path(config, policy, storage, kind, index)?;
    match kind {
        RegistrationKind::Scratch => {
            crate::reclaim_cache::purge_registered_scratch(path, policy.other_age(), CACHE_BATCH)
        }
        RegistrationKind::SecondaryCache => crate::reclaim_cache::evict_batch(
            &secondary_config(config, path),
            policy.other_age(),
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
) -> Result<crate::reclaim_cache::Preview> {
    let path = registration_path(config, policy, storage, kind, index)?;
    match kind {
        RegistrationKind::Scratch => {
            crate::reclaim_cache::preview_registered_scratch(path, policy.other_age())
        }
        RegistrationKind::SecondaryCache => {
            crate::reclaim_cache::preview_evict(&secondary_config(config, path), policy.other_age())
        }
    }
}

fn preview_tiers(
    config: &Config,
    policy: &Policy,
    storage: &ManagedStorage,
    own_only: bool,
    report: &mut Report,
) {
    let own = crate::platform::current_uid();
    if !own_only {
        let result = directory_on_volume(storage, &config.cache_dir)
            .and_then(|_| crate::reclaim_cache::preview_staging(config, policy.other_age()));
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
                Some(uid) if uid == own => local_preview(config, policy, storage, kind, index),
                Some(uid) if !own_only => ipc::registered_preview(uid, kind, index),
                None if !own_only => Err(anyhow::anyhow!("unknown reclaim registration owner")),
                _ => continue,
            };
            add_tier_preview(report, tier, &registration.path, result);
        }
    }
    if !own_only {
        let result = directory_on_volume(storage, &config.cache_dir)
            .and_then(|_| crate::reclaim_cache::preview_evict(config, policy.other_age()));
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
