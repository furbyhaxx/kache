//! Durable consumer reconciliation and lifecycle eligibility evaluation.
//!
//! Reconciliation compares the owner-private inventory against the live filesystem
//! and Git's `worktree list --porcelain -z`. Inaccessible roots are classified as
//! `Unknown` and never authorize deletion. Dry-run previews never mutate timestamps,
//! inventory, or `.usage` projections.

use super::{
    directory::Directory,
    registry::Registry,
    unix::{Consumer, ObjectId, git},
};
use crate::config::managed_storage::{ManagedConsent, ManagedStorage};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Configurable lifecycle grace and idle windows (in seconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LifecyclePolicy {
    /// Grace period after the last consumer of a backing is positively gone (default: 5 min).
    pub orphan_grace_secs: u64,
    /// Idle threshold for explicitly marked ephemeral agent worktrees (default: 30 min).
    pub ephemeral_idle_secs: u64,
    /// Idle threshold for ordinary live worktrees (default: 12 hours).
    pub ordinary_idle_secs: u64,
}

impl Default for LifecyclePolicy {
    fn default() -> Self {
        Self {
            orphan_grace_secs: 5 * 60,
            ephemeral_idle_secs: 30 * 60,
            ordinary_idle_secs: 12 * 60 * 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub(crate) enum ConsumerState {
    Live,
    Switched { current_target: Option<PathBuf> },
    Removed,
    Unknown { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReconciledConsumer {
    pub key: String,
    pub path: PathBuf,
    pub namespace: PathBuf,
    pub ephemeral: bool,
    pub state: ConsumerState,
    pub orphaned_since_unix: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum LifecycleClass {
    Orphaned,
    Ephemeral,
    Ordinary,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LeaseInfo {
    pub pid: u32,
    pub what: String,
    pub since: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BackingLifecycle {
    pub namespace: PathBuf,
    pub backing: PathBuf,
    pub exists: bool,
    pub adoption_id: Option<i64>,
    pub class: LifecycleClass,
    pub live_consumers: usize,
    pub removed_consumers: usize,
    pub unknown_consumers: usize,
    pub active_leases: Vec<LeaseInfo>,
    pub eligible_for_reap: bool,
    pub next_eligible_unix: Option<u64>,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ReconcileReport {
    pub dry_run: bool,
    pub observed_unix: u64,
    pub pending_intents: usize,
    pub stale_usage_links_pruned: usize,
    pub consumers: Vec<ReconciledConsumer>,
    pub backings: Vec<BackingLifecycle>,
}

fn git_worktrees(
    repo_hint: &Path,
    env: &BTreeMap<OsString, OsString>,
) -> Option<BTreeSet<PathBuf>> {
    let mut cmd = Command::new("git");
    cmd.env_clear().envs(
        env.iter()
            .filter(|(k, _)| !k.to_string_lossy().starts_with("GIT_")),
    );
    let output = cmd
        .args(["-c", "core.fsmonitor=false", "-C"])
        .arg(repo_hint)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .args(["worktree", "list", "--porcelain", "-z"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let mut paths = BTreeSet::new();
    for record in output.stdout.split(|b| *b == 0) {
        if let Some(rest) = record.strip_prefix(b"worktree ")
            && let Ok(text) = std::str::from_utf8(rest)
        {
            paths.insert(PathBuf::from(text));
        }
    }
    Some(paths)
}

fn root_accessible(policy: &ManagedStorage, workspace: &Path) -> std::result::Result<(), String> {
    let Some(root) = policy
        .repository_roots
        .iter()
        .find(|root| workspace.starts_with(root))
    else {
        return Err("workspace outside configured repository_roots".into());
    };
    match fs::metadata(root) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(format!(
            "repository root is not a directory: {}",
            root.display()
        )),
        Err(err) => Err(format!(
            "repository root inaccessible ({}): {err}",
            root.display()
        )),
    }
}

fn classify_consumer(
    policy: &ManagedStorage,
    consumer: &Consumer,
    env: &BTreeMap<OsString, OsString>,
) -> ConsumerState {
    if let Err(reason) = root_accessible(policy, &consumer.path) {
        return ConsumerState::Unknown { reason };
    }

    match fs::symlink_metadata(&consumer.path) {
        Ok(meta) if meta.is_dir() => {
            let Ok(id) = ObjectId::read(&consumer.path) else {
                return ConsumerState::Unknown {
                    reason: "failed to read workspace identity".into(),
                };
            };
            if !consumer.workspace.same_object(&id) {
                if superseded(consumer, &id, env) {
                    return ConsumerState::Removed;
                }
                return ConsumerState::Unknown {
                    reason: "workspace identity mismatch at accessible path; repair or re-provision to refresh"
                        .into(),
                };
            }
            let target_link = consumer.path.join("target");
            let expected_backing = policy.target_root().join(&consumer.namespace);
            match fs::symlink_metadata(&target_link) {
                Ok(lm) if lm.file_type().is_symlink() => match fs::read_link(&target_link) {
                    Ok(raw) => {
                        let resolved = if raw.is_absolute() {
                            raw
                        } else {
                            consumer.path.join(raw)
                        };
                        let normalized: PathBuf = resolved.components().collect();
                        if normalized == expected_backing {
                            ConsumerState::Live
                        } else {
                            ConsumerState::Switched {
                                current_target: Some(normalized),
                            }
                        }
                    }
                    Err(err) => ConsumerState::Unknown {
                        reason: format!("failed reading target symlink: {err}"),
                    },
                },
                Ok(_) => ConsumerState::Switched {
                    current_target: None,
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConsumerState::Switched {
                    current_target: None,
                },
                Err(err) => ConsumerState::Unknown {
                    reason: format!("failed inspecting target link: {err}"),
                },
            }
        }
        Ok(_) => ConsumerState::Removed,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Check if a parent repository still lists this worktree (e.g. moved/repaired).
            if let Some(parent) = consumer.path.parent()
                && parent.exists()
                && let Some(worktrees) = git_worktrees(parent, env)
                && worktrees.iter().any(|wt| {
                    let candidate = wt.join(&consumer.workspace_suffix);
                    ObjectId::read(&candidate).is_ok_and(|id| consumer.workspace.same_object(&id))
                })
            {
                return ConsumerState::Unknown {
                    reason: "worktree moved to a new path; re-provision to update path".into(),
                };
            }
            ConsumerState::Removed
        }
        Err(err) => ConsumerState::Unknown {
            reason: format!("workspace path inaccessible: {err}"),
        },
    }
}

/// A recreated directory took over the consumer's path, as when a worktree is removed and
/// added again. Only stable Btrfs identities prove the old directory is a different object,
/// and only the same repository's worktree list proves it did not move elsewhere.
fn superseded(consumer: &Consumer, current: &ObjectId, env: &BTreeMap<OsString, OsString>) -> bool {
    if consumer.workspace.btrfs.is_none() || current.btrfs.is_none() {
        return false;
    }
    let Ok(Some(common)) = git(
        &consumer.path,
        env,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    ) else {
        return false;
    };
    if !ObjectId::read(Path::new(&common)).is_ok_and(|id| consumer.common.same_object(&id)) {
        return false;
    }
    let Some(worktrees) = git_worktrees(&consumer.path, env) else {
        return false;
    };
    !worktrees.iter().any(|worktree| {
        ObjectId::read(&worktree.join(&consumer.workspace_suffix))
            .is_ok_and(|id| consumer.workspace.same_object(&id))
    })
}

/// Return `true` only when the consumer has positively disappeared from disk.
pub(crate) fn is_positively_removed(
    policy: &ManagedStorage,
    consumer: &Consumer,
    env: &BTreeMap<OsString, OsString>,
) -> bool {
    matches!(
        classify_consumer(policy, consumer, env),
        ConsumerState::Removed
    )
}

/// Reconcile registered consumers and evaluate per-backing lifecycle eligibility.
///
/// When `dry_run` is true, no registry state or `.usage` projections are modified.
pub(crate) fn reconcile(
    policy: &ManagedStorage,
    registry: &Registry,
    lifecycle: LifecyclePolicy,
    env: &BTreeMap<OsString, OsString>,
    now_unix: u64,
    dry_run: bool,
) -> Result<ReconcileReport> {
    policy.validate()?;
    let inventory = registry.read()?;

    let mut reconciled_consumers = Vec::with_capacity(inventory.consumers.len());
    let mut updated_consumers = inventory.consumers.clone();
    let mut stale_usage_links_pruned = 0usize;

    type NamespaceEntry = (String, Consumer, ConsumerState, Option<u64>);
    // Group consumers by backing namespace.
    let mut by_namespace: BTreeMap<PathBuf, Vec<NamespaceEntry>> = BTreeMap::new();

    for (key, consumer) in &inventory.consumers {
        let state = classify_consumer(policy, consumer, env);
        let orphaned_since = match &state {
            ConsumerState::Live | ConsumerState::Unknown { .. } => None,
            ConsumerState::Removed | ConsumerState::Switched { .. } => {
                Some(consumer.orphaned_since_unix.unwrap_or(now_unix))
            }
        };

        if !dry_run && let Some(entry) = updated_consumers.get_mut(key) {
            match &state {
                ConsumerState::Live => {
                    entry.last_seen_unix = Some(now_unix);
                    entry.orphaned_since_unix = None;
                }
                ConsumerState::Removed | ConsumerState::Switched { .. } => {
                    entry.orphaned_since_unix = orphaned_since;
                    let backing_path = policy.target_root().join(&entry.namespace);
                    if let Ok(backing_dir) = Directory::open(&backing_path)
                        && backing_dir.remove_usage_projection(key).is_ok()
                    {
                        stale_usage_links_pruned += 1;
                    }
                }
                ConsumerState::Unknown { .. } => {
                    // Never mark an unknown/inaccessible consumer as orphaned; clear any stale timer.
                    entry.orphaned_since_unix = None;
                }
            }
        }

        reconciled_consumers.push(ReconciledConsumer {
            key: key.clone(),
            path: consumer.path.clone(),
            namespace: consumer.namespace.clone(),
            ephemeral: consumer.ephemeral,
            state: state.clone(),
            orphaned_since_unix: orphaned_since,
        });

        by_namespace
            .entry(consumer.namespace.clone())
            .or_default()
            .push((key.clone(), consumer.clone(), state, orphaned_since));
    }

    if !dry_run && updated_consumers != inventory.consumers {
        registry.update(|inv| {
            for (key, updated) in &updated_consumers {
                if let Some(existing) = inv.consumers.get_mut(key) {
                    existing.last_seen_unix = updated.last_seen_unix;
                    existing.orphaned_since_unix = updated.orphaned_since_unix;
                }
            }
            Ok(())
        })?;
    }

    let lifecycle_consented = matches!(
        policy.consent,
        ManagedConsent::VerifiedIdle {
            lifecycle: true,
            ..
        }
    );

    let mut backings = Vec::with_capacity(by_namespace.len());
    for (namespace, group) in by_namespace {
        let backing = policy.target_root().join(&namespace);
        let exists = backing.is_dir();
        let adoption_id = group.iter().find_map(|(_, c, _, _)| c.adoption_id);

        let live_consumers = group
            .iter()
            .filter(|(_, _, s, _)| matches!(s, ConsumerState::Live))
            .count();
        let unknown_consumers = group
            .iter()
            .filter(|(_, _, s, _)| matches!(s, ConsumerState::Unknown { .. }))
            .count();
        let removed_consumers = group
            .iter()
            .filter(|(_, _, s, _)| {
                matches!(s, ConsumerState::Removed | ConsumerState::Switched { .. })
            })
            .count();

        let (class, next_eligible_unix, mut eligible_for_reap, mut reason) = if unknown_consumers
            > 0
        {
            (
                LifecycleClass::Unknown,
                None,
                false,
                "retained: one or more consumers are inaccessible/unknown".to_string(),
            )
        } else if live_consumers > 0 {
            let all_ephemeral = group
                .iter()
                .filter(|(_, _, s, _)| matches!(s, ConsumerState::Live))
                .all(|(_, c, _, _)| c.ephemeral);
            let latest_activity = group
                .iter()
                .filter(|(_, _, s, _)| matches!(s, ConsumerState::Live))
                .filter_map(|(_, c, _, _)| c.last_seen_unix)
                .max()
                .unwrap_or(now_unix);
            if all_ephemeral {
                let due = latest_activity.saturating_add(lifecycle.ephemeral_idle_secs);
                let ready = now_unix >= due;
                let msg = if ready {
                    "eligible: explicitly ephemeral consumer exceeded idle threshold".to_string()
                } else {
                    format!(
                        "retained: ephemeral consumer idle window expires in {}s",
                        due.saturating_sub(now_unix)
                    )
                };
                (LifecycleClass::Ephemeral, Some(due), ready, msg)
            } else {
                let due = latest_activity.saturating_add(lifecycle.ordinary_idle_secs);
                let ready = now_unix >= due;
                let msg = if ready {
                    "eligible: ordinary consumer exceeded idle threshold".to_string()
                } else {
                    format!(
                        "retained: live consumer active (idle window expires in {}s)",
                        due.saturating_sub(now_unix)
                    )
                };
                (LifecycleClass::Ordinary, Some(due), ready, msg)
            }
        } else {
            // Every registered consumer is positively removed or switched away.
            let last_orphaned = group
                .iter()
                .filter_map(|(_, _, _, orphaned)| *orphaned)
                .max()
                .unwrap_or(now_unix);
            let due = last_orphaned.saturating_add(lifecycle.orphan_grace_secs);
            let ready = now_unix >= due;
            let msg = if ready {
                "eligible: all consumers gone and orphan grace elapsed".to_string()
            } else {
                format!(
                    "retained: orphan grace expires in {}s",
                    due.saturating_sub(now_unix)
                )
            };
            (LifecycleClass::Orphaned, Some(due), ready, msg)
        };

        let lease_scope = registry.lease_scope(&namespace);
        let lease_blockers = crate::target_use::blockers_readonly(&lease_scope);
        let active_leases: Vec<LeaseInfo> = lease_blockers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|h| LeaseInfo {
                pid: h.pid,
                what: h.what.clone(),
                since: h.since,
            })
            .collect();

        if !exists {
            eligible_for_reap = false;
            reason = "backing directory does not exist".to_string();
        } else if lease_blockers.is_some() {
            eligible_for_reap = false;
            let summary = if active_leases.is_empty() {
                "active unnamed lease".to_string()
            } else {
                active_leases
                    .iter()
                    .map(|l| format!("pid {} ({})", l.pid, l.what))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            reason = format!("retained: active lease held by {summary}");
        } else if !lifecycle_consented {
            eligible_for_reap = false;
            reason =
                format!("retained: managed-storage consent disables lifecycle cleanup ({reason})");
        } else if adoption_id.is_none() {
            eligible_for_reap = false;
            reason = format!("retained: backing is not adopted ({reason})");
        }

        backings.push(BackingLifecycle {
            namespace,
            backing,
            exists,
            adoption_id,
            class,
            live_consumers,
            removed_consumers,
            unknown_consumers,
            active_leases,
            eligible_for_reap,
            next_eligible_unix,
            reason,
        });
    }

    Ok(ReconcileReport {
        dry_run,
        observed_unix: now_unix,
        pending_intents: inventory.intents.len(),
        stale_usage_links_pruned,
        consumers: reconciled_consumers,
        backings,
    })
}

/// Best-effort background reconciliation invoked during daemon maintenance passes.
pub(crate) fn periodic_tick() {
    let Ok(Some(policy)) = crate::config::Config::managed_storage() else {
        return;
    };
    if !policy.enabled {
        return;
    }
    let env: BTreeMap<OsString, OsString> = std::env::vars_os().collect();
    let Ok(registry) = Registry::open_xdg(&env, &policy) else {
        return;
    };
    let now = crate::maintenance::unix_now_secs();
    if let Err(err) = reconcile(
        &policy,
        &registry,
        LifecyclePolicy::default(),
        &env,
        now,
        false,
    ) {
        tracing::warn!(error = %err, "managed target reconciliation failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::managed_storage::{ManagedConsent, ManagedMount},
        managed_targets::{
            transaction::{ProvisionOptions, provision},
            unix::ObjectId,
        },
    };
    use std::process::Command;

    struct ReconcileFixture {
        root: tempfile::TempDir,
        state_root: tempfile::TempDir,
        policy: ManagedStorage,
        env: BTreeMap<OsString, OsString>,
    }

    impl ReconcileFixture {
        fn new() -> Self {
            let base = std::env::var_os("TMPDIR").unwrap_or_else(|| "/var/tmp".into());
            let root = tempfile::tempdir_in(&base).unwrap();
            let state_base = if Path::new("/dev/shm").exists() {
                PathBuf::from("/dev/shm")
            } else {
                PathBuf::from(&base)
            };
            let state_root = tempfile::tempdir_in(&state_base).unwrap();
            let mount = root.path().join("build");
            fs::create_dir(&mount).unwrap();
            let projects = root.path().join("projects");
            fs::create_dir(&projects).unwrap();
            let policy = ManagedStorage {
                enabled: true,
                mount: mount.clone(),
                target_dir: "target".into(),
                identity: ManagedMount::Generic {
                    device: ObjectId::read(&mount).unwrap().device,
                },
                repository_roots: vec![projects],
                consent: ManagedConsent::VerifiedIdle {
                    lifecycle: true,
                    pressure: true,
                },
            };
            let mut env: BTreeMap<_, _> = std::env::vars_os()
                .filter(|(k, _)| {
                    !k.to_string_lossy().starts_with("GIT_")
                        && !k.to_string_lossy().starts_with("CARGO_")
                })
                .collect();
            env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
            env.insert("HOME".into(), root.path().join("home").into_os_string());
            env.insert(
                "XDG_CONFIG_HOME".into(),
                root.path().join("config").into_os_string(),
            );
            Self {
                root,
                state_root,
                policy,
                env,
            }
        }

        fn projects(&self) -> PathBuf {
            self.root.path().join("projects")
        }

        fn registry(&self) -> Registry {
            Registry::open(self.state_root.path(), &self.policy).unwrap()
        }

        fn init_repo(&self, name: &str, branch: &str) -> PathBuf {
            let repo = self.projects().join(name);
            fs::create_dir_all(repo.join("src")).unwrap();
            fs::write(
                repo.join("Cargo.toml"),
                format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2024'\n[workspace]\n"),
            )
            .unwrap();
            fs::write(repo.join("src/lib.rs"), "").unwrap();
            for args in [
                vec!["init", "-b", branch],
                vec![
                    "remote",
                    "add",
                    "origin",
                    &format!("https://example.org/owner/{name}.git"),
                ],
                vec!["add", "."],
                vec![
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=f@example.org",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-m",
                    "init",
                ],
            ] {
                assert!(
                    Command::new("git")
                        .env_clear()
                        .envs(&self.env)
                        .current_dir(&repo)
                        .args(["-c", "core.hooksPath=/dev/null"])
                        .args(&args)
                        .output()
                        .unwrap()
                        .status
                        .success(),
                    "{args:?}"
                );
            }
            repo
        }
    }

    #[test]
    fn orphan_grace_shared_consumers_and_usage_pruning() {
        let f = ReconcileFixture::new();
        let repo = f.init_repo("shared", "dev");
        let worktree = f.projects().join("shared-wt");
        assert!(
            Command::new("git")
                .env_clear()
                .envs(&f.env)
                .current_dir(&repo)
                .args([
                    "-c",
                    "core.hooksPath=/dev/null",
                    "worktree",
                    "add",
                    "--force",
                    worktree.to_str().unwrap(),
                    "dev"
                ])
                .output()
                .unwrap()
                .status
                .success()
        );

        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");

        // Provision both consumers onto the same backing.
        provision(
            &f.policy,
            &reg,
            &repo,
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| Ok(10),
        )
        .unwrap();
        provision(
            &f.policy,
            &reg,
            &worktree,
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| Ok(10),
        )
        .unwrap();

        // Remove the linked worktree: surviving main consumer prevents orphan classification.
        fs::remove_dir_all(&worktree).unwrap();
        let report1 = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            1_000,
            false,
        )
        .unwrap();
        assert_eq!(report1.stale_usage_links_pruned, 1);
        assert_eq!(report1.backings.len(), 1);
        assert_eq!(report1.backings[0].class, LifecycleClass::Ordinary);
        assert_eq!(report1.backings[0].live_consumers, 1);
        assert_eq!(report1.backings[0].removed_consumers, 1);
        assert!(!report1.backings[0].eligible_for_reap);

        // Now remove the main repo too: becomes Orphaned, NOT eligible during 5 min grace.
        fs::remove_dir_all(&repo).unwrap();
        let dry = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            2_000,
            true,
        )
        .unwrap();
        assert_eq!(dry.backings[0].class, LifecycleClass::Orphaned);
        assert!(!dry.backings[0].eligible_for_reap);

        // Apply records orphaned_since_unix = 2_000.
        let at_t0 = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            2_000,
            false,
        )
        .unwrap();
        assert!(!at_t0.backings[0].eligible_for_reap);
        assert_eq!(at_t0.backings[0].next_eligible_unix, Some(2_300));

        // 5 minutes later (2_300): eligible for reap!
        let at_grace = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            2_300,
            true,
        )
        .unwrap();
        assert_eq!(at_grace.backings[0].class, LifecycleClass::Orphaned);
        assert!(at_grace.backings[0].eligible_for_reap);
    }

    #[test]
    fn active_run_lease_blocks_reap_even_after_worktree_removal() {
        let f = ReconcileFixture::new();
        let repo = f.init_repo("leased", "dev");
        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");

        provision(
            &f.policy,
            &reg,
            &repo,
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| Ok(30),
        )
        .unwrap();
        let namespace = reg
            .read()
            .unwrap()
            .consumers
            .values()
            .next()
            .unwrap()
            .namespace
            .clone();

        // Remove worktree and let orphan grace pass while a binary/build holds a lease.
        fs::remove_dir_all(&repo).unwrap();
        let _ = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            5_000,
            false,
        )
        .unwrap();

        let lease = crate::target_use::shared(
            &reg.lease_scope(&namespace),
            "cargo test --nocapture",
            &mut std::io::sink(),
        )
        .unwrap();

        let while_leased = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            6_000,
            true,
        )
        .unwrap();
        assert!(!while_leased.backings[0].eligible_for_reap);
        assert_eq!(while_leased.backings[0].active_leases.len(), 1);
        assert!(
            while_leased.backings[0]
                .reason
                .contains("cargo test --nocapture")
        );

        drop(lease);
        let after_drop = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            6_000,
            true,
        )
        .unwrap();
        assert!(after_drop.backings[0].eligible_for_reap);
        assert!(after_drop.backings[0].active_leases.is_empty());
    }

    #[test]
    fn explicit_ephemeral_policy_and_inaccessible_root_unknown_safety() {
        let f = ReconcileFixture::new();
        let repo = f.init_repo("agent-wt", "dev");
        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");

        provision(
            &f.policy,
            &reg,
            &repo,
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions {
                dry_run: false,
                ephemeral: true,
            },
            |_| Ok(false),
            |_, _| Ok(20),
        )
        .unwrap();

        // Force last_seen_unix = 10_000 to test deterministic 30-min idle window.
        reg.update(|inv| {
            for c in inv.consumers.values_mut() {
                c.last_seen_unix = Some(10_000);
            }
            Ok(())
        })
        .unwrap();

        let before = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            11_000,
            true,
        )
        .unwrap();
        assert_eq!(before.backings[0].class, LifecycleClass::Ephemeral);
        assert!(!before.backings[0].eligible_for_reap);

        let after = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            11_800,
            true,
        )
        .unwrap();
        assert_eq!(after.backings[0].class, LifecycleClass::Ephemeral);
        assert!(after.backings[0].eligible_for_reap);

        // If the repository root is unmounted/missing, consumer becomes Unknown, never Orphaned!
        let mut missing_root_policy = f.policy.clone();
        missing_root_policy.repository_roots = vec![f.root.path().join("unmounted")];
        let unknown = reconcile(
            &missing_root_policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            99_999,
            false,
        )
        .unwrap();
        assert_eq!(unknown.backings[0].class, LifecycleClass::Unknown);
        assert!(!unknown.backings[0].eligible_for_reap);
        assert!(unknown.backings[0].reason.contains("unknown"));
    }

    #[test]
    fn legacy_device_mismatch_at_accessible_path_is_unknown_and_clears_orphan_timer() {
        let f = ReconcileFixture::new();
        let repo = f.init_repo("legacy-reboot", "dev");
        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");

        provision(
            &f.policy,
            &reg,
            &repo,
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| Ok(40),
        )
        .unwrap();

        // Simulate a legacy pre-Btrfs-identity record whose st_dev changed across reboot
        // and had a stale orphan timer recorded previously.
        let mut legacy_key = String::new();
        let mut namespace = PathBuf::new();
        reg.update(|inv| {
            let (_, mut consumer) = inv.consumers.pop_first().unwrap();
            consumer.workspace.btrfs = None;
            consumer.worktree.btrfs = None;
            consumer.common.btrfs = None;
            consumer.workspace.device = consumer.workspace.device.wrapping_add(1);
            consumer.orphaned_since_unix = Some(1_000);
            legacy_key = consumer.key();
            namespace = consumer.namespace.clone();
            inv.consumers.insert(legacy_key.clone(), consumer);
            Ok(())
        })
        .unwrap();

        let backing = f.policy.target_root().join(&namespace);
        Directory::open(&backing)
            .unwrap()
            .publish_usage_projection(&legacy_key, &repo)
            .unwrap();
        let usage_link = backing
            .join(".usage")
            .join(blake3::hash(legacy_key.as_bytes()).to_hex().as_str());
        assert!(fs::symlink_metadata(&usage_link).is_ok());

        let consumer = reg
            .read()
            .unwrap()
            .consumers
            .get(&legacy_key)
            .unwrap()
            .clone();
        assert!(!is_positively_removed(&f.policy, &consumer, &f.env));

        let report = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            99_999,
            false,
        )
        .unwrap();
        assert_eq!(report.stale_usage_links_pruned, 0);
        assert!(matches!(
            report.consumers[0].state,
            ConsumerState::Unknown { .. }
        ));
        assert_eq!(report.consumers[0].orphaned_since_unix, None);
        assert_eq!(report.backings[0].class, LifecycleClass::Unknown);
        assert!(!report.backings[0].eligible_for_reap);
        // Stored orphan timer was cleared and usage projection was left untouched.
        assert_eq!(
            reg.read()
                .unwrap()
                .consumers
                .get(&legacy_key)
                .unwrap()
                .orphaned_since_unix,
            None
        );
        assert!(fs::symlink_metadata(&usage_link).is_ok());
    }

    #[test]
    fn worktree_recreated_at_the_same_path_supersedes_its_old_record() {
        let f = ReconcileFixture::new();
        let repo = f.init_repo("recreated", "dev");
        if ObjectId::read(&repo).unwrap().btrfs.is_none() {
            return;
        }
        let worktree = f.projects().join("recreated-wt");
        let git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .env_clear()
                    .envs(&f.env)
                    .current_dir(&repo)
                    .args(["-c", "core.hooksPath=/dev/null"])
                    .args(args)
                    .output()
                    .unwrap()
                    .status
                    .success(),
                "{args:?}"
            );
        };
        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");
        let provision_at = |path: &Path| {
            provision(
                &f.policy,
                &reg,
                path,
                cargo,
                &cargo_home,
                &f.env,
                ProvisionOptions::default(),
                |_| Ok(false),
                |_, _| Ok(50),
            )
            .unwrap();
        };
        let wt = worktree.to_str().unwrap();
        git(&["worktree", "add", "-b", "feat/one", wt]);
        provision_at(&worktree);
        let old = reg
            .read()
            .unwrap()
            .consumers
            .into_values()
            .find(|c| c.path == worktree)
            .unwrap();

        // The old worktree moved away and is still listed: not gone.
        let moved = f.projects().join("recreated-moved");
        git(&["worktree", "move", wt, moved.to_str().unwrap()]);
        git(&["worktree", "add", "-b", "feat/two", wt]);
        provision_at(&worktree);
        assert!(matches!(
            classify_consumer(&f.policy, &old, &f.env),
            ConsumerState::Unknown { .. }
        ));

        git(&["worktree", "remove", "--force", moved.to_str().unwrap()]);
        assert!(is_positively_removed(&f.policy, &old, &f.env));

        // A different repository at the path proves nothing about where the old directory went.
        git(&["worktree", "remove", "--force", wt]);
        let other = f.init_repo("recreated-wt", "dev");
        assert_eq!(other, worktree);
        assert!(matches!(
            classify_consumer(&f.policy, &old, &f.env),
            ConsumerState::Unknown { .. }
        ));
    }

    #[test]
    fn stable_btrfs_device_turnover_stays_live_in_reconcile() {
        let f = ReconcileFixture::new();
        let repo = f.init_repo("btrfs-reboot", "dev");
        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");

        provision(
            &f.policy,
            &reg,
            &repo,
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| Ok(41),
        )
        .unwrap();

        let live_id = ObjectId::read(&repo).unwrap();
        if live_id.btrfs.is_none() {
            // Non-Btrfs test mount: verify positive removal helper distinguishes removed vs live.
            let consumer = reg
                .read()
                .unwrap()
                .consumers
                .values()
                .next()
                .unwrap()
                .clone();
            assert!(!is_positively_removed(&f.policy, &consumer, &f.env));
            fs::remove_dir_all(&repo).unwrap();
            assert!(is_positively_removed(&f.policy, &consumer, &f.env));
            return;
        }

        // Simulate Btrfs st_dev renumbering on a stable Btrfs record; key and Live state survive.
        reg.update(|inv| {
            for consumer in inv.consumers.values_mut() {
                let before_key = consumer.key();
                consumer.workspace.device = consumer.workspace.device.wrapping_add(1);
                consumer.worktree.device = consumer.worktree.device.wrapping_add(1);
                consumer.common.device = consumer.common.device.wrapping_add(1);
                if let Some(backing) = consumer.backing_identity.as_mut() {
                    backing.device = backing.device.wrapping_add(1);
                }
                assert_eq!(consumer.key(), before_key);
            }
            Ok(())
        })
        .unwrap();

        let report = reconcile(
            &f.policy,
            &reg,
            LifecyclePolicy::default(),
            &f.env,
            5_000,
            false,
        )
        .unwrap();
        assert_eq!(report.consumers[0].state, ConsumerState::Live);
        assert_eq!(report.backings[0].class, LifecycleClass::Ordinary);
        assert_eq!(report.backings[0].live_consumers, 1);
    }
}
