//! CLI handlers for `kache targets` managed-storage subcommands.

use crate::config::Config;
use anyhow::Result;
use std::path::Path;

#[cfg(unix)]
mod unix_cli {
    use super::*;
    use crate::compiler_store::Store;
    use crate::managed_targets::{
        directory::Directory,
        registry::Registry,
        transaction::{
            ProvisionOptions, ProvisionReport, RepairRecord, linked_plan, pin_linked_backing,
            provision as run_provision, repair_linked_consumer, same_placement,
        },
        unix::verify_mount,
    };
    use anyhow::{Context, ensure};
    use std::{collections::BTreeMap, ffi::OsString, path::PathBuf};

    fn captured_env() -> BTreeMap<OsString, OsString> {
        std::env::vars_os().collect()
    }

    fn resolve_cwd(path: Option<&Path>) -> Result<PathBuf> {
        let raw = match path {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            Some(p) => std::env::current_dir()?.join(p),
            None => std::env::current_dir()?,
        };
        std::fs::canonicalize(&raw)
            .with_context(|| format!("resolving workspace path {}", raw.display()))
    }

    fn resolve_cargo(env: &BTreeMap<OsString, OsString>) -> PathBuf {
        env.get(std::ffi::OsStr::new("CARGO"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cargo"))
    }

    fn resolve_cargo_home(env: &BTreeMap<OsString, OsString>) -> Result<PathBuf> {
        env.get(std::ffi::OsStr::new("CARGO_HOME"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env.get(std::ffi::OsStr::new("HOME"))
                    .map(|h| PathBuf::from(h).join(".cargo"))
            })
            .context("CARGO_HOME and HOME are unavailable")
    }

    pub(super) fn provision(
        config: &Config,
        path: Option<&Path>,
        dry_run: bool,
        ephemeral: bool,
        json: bool,
    ) -> Result<()> {
        let policy = Config::managed_storage()?
            .context("managed-storage is not configured in host or user config")?;
        let env = captured_env();
        let cwd = resolve_cwd(path)?;
        let cargo = resolve_cargo(&env);
        let cargo_home = resolve_cargo_home(&env)?;
        let registry = Registry::open_xdg(&env, &policy)?;

        let mut adopt_roots = config.external_target_roots.clone();
        let target_root = policy.target_root();
        if !adopt_roots.iter().any(|r| r == &target_root) {
            adopt_roots.push(target_root);
        }

        let report = run_provision(
            &policy,
            &registry,
            &cwd,
            &cargo,
            &cargo_home,
            &env,
            ProvisionOptions { dry_run, ephemeral },
            |backing_path| {
                let backing = Directory::open(backing_path)?;
                Ok(Store::open(config)?
                    .verify_adoption(backing.file())?
                    .is_some_and(|adoption| adoption.backing_path == backing_path))
            },
            |backing_path, backing_file| {
                let store = Store::open(config)?;
                let adoption = store.ensure_external_target_adopted_pinned(
                    backing_path,
                    &adopt_roots,
                    backing_file,
                )?;
                Ok(adoption.id)
            },
        )?;
        #[cfg(target_os = "linux")]
        if !dry_run {
            crate::reclaim::evidence(config);
        }

        if json {
            crate::machine::emit("targets-provision", &report, Vec::new())?;
        } else {
            match &report {
                ProvisionReport::OptOut { reason } => {
                    println!("Skipped managed target provisioning: {reason}.");
                }
                ProvisionReport::DryRun {
                    action,
                    source,
                    backing,
                } => {
                    println!(
                        "Dry-run ({action}): {} -> {}",
                        source.display(),
                        backing.display()
                    );
                }
                ProvisionReport::Provisioned {
                    source,
                    backing,
                    adoption_id,
                    switched_from,
                } => {
                    let adoption_note = match adoption_id {
                        Some(id) => format!(" (adopted #{id})"),
                        None => " (retain policy; not adopted)".to_string(),
                    };
                    if let Some(old) = switched_from {
                        println!(
                            "Switched {} from {} to {}{adoption_note}.",
                            source.display(),
                            old.display(),
                            backing.display()
                        );
                    } else {
                        println!(
                            "Provisioned {} -> {}{adoption_note}.",
                            source.display(),
                            backing.display()
                        );
                    }
                }
                ProvisionReport::PartialAdoptionFailed {
                    source,
                    backing,
                    error,
                } => {
                    eprintln!(
                        "Partial provision: linked {} -> {}, but adoption failed: {error}",
                        source.display(),
                        backing.display()
                    );
                }
            }
        }

        if let ProvisionReport::PartialAdoptionFailed { error, .. } = report {
            ensure!(false, "managed target adoption failed: {error}");
        }
        Ok(())
    }

    pub(super) fn absorb(
        config: &Config,
        path: &Path,
        dry_run: bool,
        yes: bool,
        json: bool,
    ) -> Result<()> {
        use crate::managed_targets::absorb::{
            AbsorbItemOutcome, AbsorbOptions, absorb as run_absorb,
        };

        let policy = Config::managed_storage()?
            .context("managed-storage is not configured in host or user config")?;
        let env = captured_env();
        let scan_root = resolve_cwd(Some(path))?;
        let cargo = resolve_cargo(&env);
        let cargo_home = resolve_cargo_home(&env)?;
        let registry = Registry::open_xdg(&env, &policy)?;

        let mut adopt_roots = config.external_target_roots.clone();
        let target_root = policy.target_root();
        if !adopt_roots.iter().any(|r| r == &target_root) {
            adopt_roots.push(target_root);
        }

        let report = run_absorb(
            &policy,
            &registry,
            &scan_root,
            &cargo,
            &cargo_home,
            &env,
            AbsorbOptions { dry_run, yes },
            |backing_path, backing_file| {
                let store = Store::open(config)?;
                let adoption = store.ensure_external_target_adopted_pinned(
                    backing_path,
                    &adopt_roots,
                    backing_file,
                )?;
                Ok(adoption.id)
            },
        )?;

        if json {
            crate::machine::emit("targets-absorb", &report, Vec::new())?;
        } else {
            for item in &report.items {
                match item {
                    AbsorbItemOutcome::DryRun { source, backing } => {
                        println!("dry-run: {} -> {}", source.display(), backing.display());
                    }
                    AbsorbItemOutcome::OptOut { workspace, reason } => {
                        println!("opt-out: {} ({reason})", workspace.display());
                    }
                    AbsorbItemOutcome::Migrated {
                        source,
                        backing,
                        adoption_id,
                    } => {
                        let note = match adoption_id {
                            Some(id) => format!("adopted #{id}"),
                            None => "retain policy".into(),
                        };
                        println!(
                            "migrated: {} -> {} ({note})",
                            source.display(),
                            backing.display()
                        );
                    }
                    AbsorbItemOutcome::PartialAdoptionFailed {
                        source,
                        backing,
                        error,
                    } => {
                        eprintln!(
                            "adoption-failed: {} -> {} ({error})",
                            source.display(),
                            backing.display()
                        );
                    }
                    AbsorbItemOutcome::Error { workspace, error } => {
                        eprintln!("error: {} ({error})", workspace.display());
                    }
                }
            }
            for err in &report.discovery_errors {
                eprintln!("discovery-error: {err}");
            }
            println!(
                "absorb: candidates={} migrated={} adopted={} adoption-failed={} opted-out={} errors={} discovery-errors={} dry-run={}",
                report.candidates,
                report.migrated,
                report.adopted,
                report.adoption_failed,
                report.opted_out,
                report.errors,
                report.discovery_errors.len(),
                if report.dry_run { "yes" } else { "no" },
            );
        }

        ensure!(
            !report.has_failures(),
            "absorb finished with errors={}, adoption_failed={}, discovery_errors={}",
            report.errors,
            report.adoption_failed,
            report.discovery_errors.len()
        );
        Ok(())
    }

    pub(super) fn status(config: &Config, apply: bool, json: bool) -> Result<()> {
        use crate::managed_targets::reconcile::{LifecyclePolicy, reconcile as run_reconcile};
        use std::time::{SystemTime, UNIX_EPOCH};

        let policy = Config::managed_storage()?
            .context("managed-storage is not configured in host or user config")?;
        let env = captured_env();
        let registry = Registry::open_xdg(&env, &policy)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let report = run_reconcile(
            &policy,
            &registry,
            LifecyclePolicy::default(),
            &env,
            now,
            !apply,
        )?;
        let adoptions = Store::read_adoptions(&config.into())
            .map(|a| a.len())
            .unwrap_or(0);

        if json {
            #[derive(serde::Serialize)]
            struct Body<'a> {
                report: &'a crate::managed_targets::reconcile::ReconcileReport,
                external_adoptions: usize,
            }
            crate::machine::emit(
                "targets-status",
                Body {
                    report: &report,
                    external_adoptions: adoptions,
                },
                Vec::new(),
            )?;
        } else {
            println!(
                "Managed targets: backings={} consumers={} pending-intents={} external-adoptions={}",
                report.backings.len(),
                report.consumers.len(),
                report.pending_intents,
                adoptions
            );
            for b in &report.backings {
                let adopt_label = match b.adoption_id {
                    Some(id) => format!("#{id}"),
                    None => "none".into(),
                };
                println!(
                    "  {} [class={:?}, adopt={}, live={}, gone={}, unknown={}, eligible={}] — {}",
                    b.backing.display(),
                    b.class,
                    adopt_label,
                    b.live_consumers,
                    b.removed_consumers,
                    b.unknown_consumers,
                    b.eligible_for_reap,
                    b.reason
                );
            }
        }
        Ok(())
    }

    pub(super) fn repair(
        config: &Config,
        path: Option<&Path>,
        apply: bool,
        json: bool,
    ) -> Result<()> {
        #[derive(Default, serde::Serialize)]
        struct Report {
            applied: bool,
            repairs: Vec<RepairRecord>,
            other_adoptions: Vec<i64>,
            missing: usize,
            unchanged: usize,
            skipped: Vec<(PathBuf, String)>,
        }

        let policy = Config::managed_storage()?
            .context("managed-storage is not configured in host or user config")?;
        let env = captured_env();
        let cargo = resolve_cargo(&env);
        let cargo_home = resolve_cargo_home(&env)?;
        let registry = Registry::open_xdg(&env, &policy)?;
        let workspace = path.map(|p| resolve_cwd(Some(p))).transpose()?;
        let inventory = registry.read()?;
        let mut consumers = inventory.consumers;
        for (key, intent) in inventory.intents {
            consumers.entry(key).or_insert(intent.consumer);
        }
        if let Some(workspace) = &workspace {
            ensure!(
                consumers.values().any(|c| &c.path == workspace),
                "no managed target registered for {}",
                workspace.display()
            );
        }
        let mut report = Report {
            applied: apply,
            ..Report::default()
        };
        let store = if matches!(
            policy.consent,
            crate::config::managed_storage::ManagedConsent::VerifiedIdle { .. }
        ) {
            Some(if apply {
                Store::open(config)?
            } else {
                Store::open_read_only(config)?
            })
        } else {
            None
        };
        for old in consumers.values() {
            if workspace.as_ref().is_some_and(|path| path != &old.path) {
                continue;
            }
            if matches!(std::fs::symlink_metadata(&old.path), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
                || crate::managed_targets::reconcile::is_positively_removed(&policy, old, &env)
            {
                report.missing += 1;
                continue;
            }
            let result = (|| {
                let plan = linked_plan(&policy, &old.path, &cargo, &cargo_home, &env)?;
                let current = &plan.consumer;
                if old.key() == current.key()
                    && old.backing_identity == current.backing_identity
                    && same_placement(old, current)
                    && old.orphaned_since_unix.is_none()
                {
                    return Ok(None);
                }
                repair_linked_consumer(&policy, &registry, old, plan, apply, |path, file, apply| {
                    let Some(store) = &store else {
                        return Ok(None);
                    };
                    Ok(store
                        .refresh_external_target_adoption_pinned(path, file, apply)?
                        .map(|adoption| adoption.id))
                })
                .map(Some)
            })();
            match result {
                Ok(Some(repair)) => report.repairs.push(repair),
                Ok(None) => report.unchanged += 1,
                Err(err) => report.skipped.push((old.path.clone(), format!("{err:#}"))),
            }
        }
        if workspace.is_none()
            && let Some(store) = &store
        {
            let mount = verify_mount(&policy)?;
            let target_root = policy.target_root();
            for adoption in store.list_adoptions()? {
                let path = &adoption.backing_path;
                if path == &target_root
                    || !path.starts_with(&target_root)
                    || report
                        .repairs
                        .iter()
                        .any(|item| item.adoption_id == Some(adoption.id))
                    || (adoption.btrfs_fsid.is_some() && adoption.identity.device == mount.device)
                    || matches!(std::fs::symlink_metadata(path), Err(err) if err.kind() == std::io::ErrorKind::NotFound)
                {
                    continue;
                }
                let result = (|| {
                    let backing = Directory::open(path)?;
                    backing.check(true, Some(mount.device))?;
                    let refreshed = store.refresh_external_target_adoption_pinned(
                        path,
                        backing.file(),
                        apply,
                    )?;
                    Ok::<_, anyhow::Error>(refreshed.is_some_and(|fresh| fresh != adoption))
                })();
                match result {
                    Ok(true) => report.other_adoptions.push(adoption.id),
                    Ok(false) => {}
                    Err(err) => report.skipped.push((path.clone(), format!("{err:#}"))),
                }
            }
        }
        if json {
            crate::machine::emit("targets-repair", &report, Vec::new())?;
        } else {
            let verb = if apply { "Repaired" } else { "Would repair" };
            for item in &report.repairs {
                let consent = item
                    .adoption_id
                    .map_or_else(|| "no adoption".to_string(), |id| format!("adoption #{id}"));
                println!(
                    "{verb} {} -> {} ({consent})",
                    item.path.display(),
                    item.backing.display()
                );
            }
            for (path, reason) in &report.skipped {
                eprintln!("Skipped {}: {reason}", path.display());
            }
            println!(
                "{verb} {} managed target(s); {} unchanged, {} missing, {} skipped.",
                report.repairs.len(),
                report.unchanged,
                report.missing,
                report.skipped.len()
            );
            if !report.other_adoptions.is_empty() {
                println!(
                    "{verb} {} other backing adoption(s).",
                    report.other_adoptions.len()
                );
            }
        }
        ensure!(
            report.skipped.is_empty(),
            "some managed targets could not be repaired"
        );
        Ok(())
    }

    pub(super) fn reap_preview(config: &Config, dry_run: bool, json: bool) -> Result<()> {
        use crate::managed_targets::reconcile::{LifecyclePolicy, reconcile as run_reconcile};
        use std::time::{SystemTime, UNIX_EPOCH};

        ensure!(
            dry_run,
            "interactive reaping is handled by the per-user daemon under verified-idle leases; pass --dry-run to preview eligible targets"
        );
        let policy = Config::managed_storage()?
            .context("managed-storage is not configured in host or user config")?;
        let env = captured_env();
        let registry = Registry::open_xdg(&env, &policy)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let report = run_reconcile(
            &policy,
            &registry,
            LifecyclePolicy::default(),
            &env,
            now,
            true,
        )?;
        let eligible: Vec<_> = report
            .backings
            .iter()
            .filter(|b| b.eligible_for_reap)
            .cloned()
            .collect();
        let external_adoptions = Store::read_adoptions(&config.into()).unwrap_or_default();

        if json {
            #[derive(serde::Serialize)]
            struct Body {
                dry_run: bool,
                eligible_managed: Vec<crate::managed_targets::reconcile::BackingLifecycle>,
                retained_managed: Vec<crate::managed_targets::reconcile::BackingLifecycle>,
                external_adoption_count: usize,
            }
            let retained = report
                .backings
                .into_iter()
                .filter(|b| !b.eligible_for_reap)
                .collect();
            crate::machine::emit(
                "targets-reap",
                Body {
                    dry_run: true,
                    eligible_managed: eligible,
                    retained_managed: retained,
                    external_adoption_count: external_adoptions.len(),
                },
                Vec::new(),
            )?;
        } else {
            println!(
                "Reap preview (dry-run): eligible-managed={} total-managed={} external-adoptions={}",
                eligible.len(),
                report.backings.len(),
                external_adoptions.len()
            );
            for b in &report.backings {
                let tag = if b.eligible_for_reap { "REAP" } else { "KEEP" };
                println!("  [{tag}] {} — {}", b.backing.display(), b.reason);
            }
        }
        Ok(())
    }

    pub(super) fn lease(
        config: &Config,
        path: Option<&Path>,
        label: Option<&str>,
        command: &[OsString],
    ) -> Result<()> {
        ensure!(!command.is_empty(), "lease requires a command after --");
        let policy = Config::managed_storage()?
            .context("managed-storage is not configured in host or user config")?;
        let env = captured_env();
        let cwd = resolve_cwd(path)?;
        let cargo = resolve_cargo(&env);
        let cargo_home = resolve_cargo_home(&env)?;
        let registry = Registry::open_xdg(&env, &policy)?;
        let plan = linked_plan(&policy, &cwd, &cargo, &cargo_home, &env)?;
        let current = &plan.consumer;
        ensure!(
            registry.read()?.consumers.values().any(|registered| {
                same_placement(registered, current)
                    && registered.workspace.same_object(&current.workspace)
                    && registered.worktree.same_object(&current.worktree)
                    && registered.common.same_object(&current.common)
                    && registered
                        .backing_identity
                        .as_ref()
                        .zip(current.backing_identity.as_ref())
                        .is_some_and(|(old, new)| old.same_object(new))
            }),
            "target registration is missing or changed; run kache targets repair --apply or kache targets provision"
        );

        let what = label
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| command[0].to_string_lossy().into_owned());
        let _lease = crate::target_use::shared(
            &registry.lease_scope(&current.namespace),
            &what,
            &mut std::io::stderr(),
        )?;
        let _cleanup_lease =
            crate::target_use::shared(&config.cache_dir, &what, &mut std::io::stderr())?;
        let _backing = pin_linked_backing(&policy, &plan)?;

        let status = std::process::Command::new(&command[0])
            .args(&command[1..])
            .current_dir(&cwd)
            .status()
            .with_context(|| format!("spawning leased command {}", command[0].to_string_lossy()))?;
        #[cfg(target_os = "linux")]
        {
            drop(_backing);
            drop(_cleanup_lease);
            drop(_lease);
            crate::reclaim::evidence(config);
        }
        if !status.success() {
            anyhow::bail!("leased command exited with {status}");
        }
        Ok(())
    }

    pub(super) fn pressure_status(config: &Config, json: bool) -> Result<()> {
        use crate::{
            config::managed_storage::ManagedMount,
            managed_targets::{
                pressure::{
                    BtrfsQuotaMode, PressurePolicy, btrfs_quota_mode, measure, prioritize_victims,
                },
                reconcile::{LifecyclePolicy, reconcile as run_reconcile},
            },
        };
        use std::time::{SystemTime, UNIX_EPOCH};

        let managed = Config::managed_storage()?;
        let (measure_path, expect_btrfs) = match &managed {
            Some(policy) => (
                policy.mount.clone(),
                matches!(policy.identity, ManagedMount::Btrfs { .. }),
            ),
            None => (config.cache_dir.clone(), false),
        };
        #[cfg(target_os = "linux")]
        let reclaim = crate::reclaim::configured()?;
        #[cfg(not(target_os = "linux"))]
        let reclaim: Option<()> = None;
        let policy = PressurePolicy::default();
        #[cfg(target_os = "linux")]
        let policy = reclaim.map_or(policy, |settings| PressurePolicy {
            start_utilization_pct: settings.start_used_percent,
            target_utilization_pct: settings.stop_used_percent,
            min_headroom_bytes: 0,
        });
        let snapshot = measure(&measure_path, policy, expect_btrfs)
            .with_context(|| format!("measuring volume pressure at {}", measure_path.display()))?;
        let quota_mode = if expect_btrfs || !snapshot.qgroups.is_empty() {
            btrfs_quota_mode(&measure_path)
        } else {
            None
        };

        let mut eligible_victims = Vec::new();
        let mut blocked_victims = Vec::new();
        if let Some(storage) = &managed.filter(|_| reclaim.is_none()) {
            let env = captured_env();
            if let Ok(registry) = Registry::open_xdg(&env, storage) {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if let Ok(rec) = run_reconcile(
                    storage,
                    &registry,
                    LifecyclePolicy::default(),
                    &env,
                    now,
                    true,
                ) {
                    for b in prioritize_victims(&rec.backings) {
                        eligible_victims.push(b.clone());
                    }
                    for b in &rec.backings {
                        if !b.eligible_for_reap {
                            blocked_victims.push(b.clone());
                        }
                    }
                }
            }
        }

        if json {
            #[derive(serde::Serialize)]
            struct Body {
                policy: PressurePolicy,
                #[cfg(target_os = "linux")]
                #[serde(skip_serializing_if = "Option::is_none")]
                reclaim: Option<&'static crate::reclaim::Policy>,
                quota_mode: Option<BtrfsQuotaMode>,
                snapshot: crate::managed_targets::pressure::PressureSnapshot,
                eligible_victims: Vec<crate::managed_targets::reconcile::BackingLifecycle>,
                blocked_victims: Vec<crate::managed_targets::reconcile::BackingLifecycle>,
            }
            crate::machine::emit(
                "pressure-status",
                Body {
                    policy,
                    #[cfg(target_os = "linux")]
                    reclaim,
                    quota_mode,
                    snapshot,
                    eligible_victims,
                    blocked_victims,
                },
                Vec::new(),
            )?;
        } else {
            println!("Pressure status for {}:", snapshot.path.display());
            println!(
                "  filesystem: total={} MiB avail={} MiB",
                snapshot.fs_total_bytes >> 20,
                snapshot.fs_avail_bytes >> 20
            );
            println!(
                "  effective:  limit={} MiB used={} MiB ({}%) headroom={} MiB",
                snapshot.effective_limit_bytes >> 20,
                snapshot.effective_used_bytes >> 20,
                snapshot.utilization_pct,
                snapshot.effective_headroom_bytes >> 20
            );
            if let Some(qg) = &snapshot.limiting_qgroup {
                println!("  limiting-qgroup: {qg}");
            }
            match quota_mode {
                Some(BtrfsQuotaMode::Squota) => {
                    println!("  quota-mode: squota (extent-owner accounting, not store size)")
                }
                Some(BtrfsQuotaMode::Qgroup) => println!("  quota-mode: qgroup (full accounting)"),
                None if expect_btrfs || !snapshot.qgroups.is_empty() => {
                    println!("  quota-mode: unknown")
                }
                None => {}
            }
            println!("  qgroup-health: {:?}", snapshot.qgroup_health);
            if reclaim.is_some() {
                println!(
                    "  reclaim: start={}% stop={}%; see kache reclaim --dry-run",
                    policy.start_utilization_pct, policy.target_utilization_pct
                );
            } else {
                println!(
                    "  hysteresis: start={}% target={}% min-headroom={} MiB",
                    policy.start_utilization_pct,
                    policy.target_utilization_pct,
                    policy.min_headroom_bytes >> 20
                );
                println!("  state: {:?}", snapshot.state);
                println!(
                    "  managed-victims: eligible={} blocked={}",
                    eligible_victims.len(),
                    blocked_victims.len()
                );
            }
        }
        Ok(())
    }
}

pub(crate) fn provision(
    config: &Config,
    path: Option<&Path>,
    dry_run: bool,
    ephemeral: bool,
    json: bool,
) -> Result<()> {
    #[cfg(unix)]
    {
        unix_cli::provision(config, path, dry_run, ephemeral, json)
    }
    #[cfg(not(unix))]
    {
        let _ = (config, path, dry_run, ephemeral, json);
        anyhow::bail!("managed target provisioning is only supported on Unix");
    }
}

pub(crate) fn absorb(
    config: &Config,
    path: &Path,
    dry_run: bool,
    yes: bool,
    json: bool,
) -> Result<()> {
    #[cfg(unix)]
    {
        unix_cli::absorb(config, path, dry_run, yes, json)
    }
    #[cfg(not(unix))]
    {
        let _ = (config, path, dry_run, yes, json);
        anyhow::bail!("managed target absorption is only supported on Unix");
    }
}

pub(crate) fn status(config: &Config, apply: bool, json: bool) -> Result<()> {
    #[cfg(unix)]
    {
        unix_cli::status(config, apply, json)
    }
    #[cfg(not(unix))]
    {
        let _ = (config, apply, json);
        anyhow::bail!("managed target status is only supported on Unix");
    }
}

pub(crate) fn reap_preview(config: &Config, dry_run: bool, json: bool) -> Result<()> {
    #[cfg(unix)]
    {
        unix_cli::reap_preview(config, dry_run, json)
    }
    #[cfg(not(unix))]
    {
        let _ = (config, dry_run, json);
        anyhow::bail!("managed target reap preview is only supported on Unix");
    }
}

pub(crate) fn repair(config: &Config, path: Option<&Path>, apply: bool, json: bool) -> Result<()> {
    #[cfg(unix)]
    {
        unix_cli::repair(config, path, apply, json)
    }
    #[cfg(not(unix))]
    {
        let _ = (config, path, apply, json);
        anyhow::bail!("managed target repair is only supported on Unix");
    }
}

pub(crate) fn lease(
    config: &Config,
    path: Option<&Path>,
    label: Option<&str>,
    command: &[std::ffi::OsString],
) -> Result<()> {
    #[cfg(unix)]
    {
        unix_cli::lease(config, path, label, command)
    }
    #[cfg(not(unix))]
    {
        let _ = (config, path, label, command);
        anyhow::bail!("managed target leases are only supported on Unix");
    }
}

pub(crate) fn pressure_status(config: &Config, json: bool) -> Result<()> {
    #[cfg(unix)]
    {
        unix_cli::pressure_status(config, json)
    }
    #[cfg(not(unix))]
    {
        let _ = (config, json);
        anyhow::bail!("quota pressure status is only supported on Unix");
    }
}
