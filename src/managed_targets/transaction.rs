//! Durable managed target provisioning and crash recovery.
//!
//! Provisioning persists an intent in the owner-private registry outside the build
//! filesystem before mutating backing directories or target links. Interrupted
//! stages recover idempotently on retry without claiming partial success.

use super::{
    directory::Directory,
    registry::Registry,
    unix::{Consumer, Decision, Operation, Plan, plan_with_intents, verify_mount},
};
use crate::config::managed_storage::{ManagedConsent, ManagedStorage};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::File,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ProvisionOptions {
    pub dry_run: bool,
    pub ephemeral: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub(crate) enum ProvisionReport {
    OptOut {
        reason: String,
    },
    DryRun {
        action: String,
        source: PathBuf,
        backing: PathBuf,
    },
    Provisioned {
        source: PathBuf,
        backing: PathBuf,
        adoption_id: Option<i64>,
        switched_from: Option<PathBuf>,
    },
    PartialAdoptionFailed {
        source: PathBuf,
        backing: PathBuf,
        error: String,
    },
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn open_target_root(policy: &ManagedStorage, mount_device: u64) -> Result<Directory> {
    let target_root = policy.target_root();
    match Directory::open(&target_root) {
        Ok(dir) => {
            dir.check(false, Some(mount_device))?;
            Ok(dir)
        }
        Err(err)
            if err.chain().any(|c| {
                c.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            }) =>
        {
            let mount = Directory::open(&policy.mount)?;
            mount.check(false, Some(mount_device))?;
            mount
                .create_child(policy.target_dir.as_ref(), mount_device)
                .with_context(|| {
                    format!(
                        "target root {} does not exist and could not be created",
                        target_root.display()
                    )
                })
        }
        Err(err) => Err(err),
    }
}

/// Provision or recover a managed target link for the Cargo workspace at `cwd`.
///
/// `adopted_backing` reports whether an existing backing carries recorded consent, which lets a
/// workspace return to a branch it provisioned before. `adopt` is invoked only when
/// `policy.consent` authorizes verified-idle cleanup and no adoption ID is already recorded for
/// this consumer/backing pair.
pub(crate) fn provision(
    policy: &ManagedStorage,
    registry: &Registry,
    cwd: &Path,
    cargo: &Path,
    cargo_home: &Path,
    env: &BTreeMap<OsString, OsString>,
    options: ProvisionOptions,
    adopted_backing: impl Fn(&Path) -> Result<bool>,
    mut adopt: impl FnMut(&Path, &File) -> Result<i64>,
) -> Result<ProvisionReport> {
    let inventory = registry.read()?;
    let consumers: Vec<_> = inventory.consumers.values().cloned().collect();
    let intents: Vec<_> = inventory.intents.values().cloned().collect();

    let plan = match plan_with_intents(
        policy,
        cwd,
        cargo,
        cargo_home,
        env,
        Operation::Provision,
        &consumers,
        &intents,
        &adopted_backing,
    )? {
        Decision::OptOut(reason) => return Ok(ProvisionReport::OptOut { reason }),
        Decision::Ready(plan) => *plan,
    };

    let action = match &plan.existing_link {
        None => "provision",
        Some(existing) if existing == &plan.backing => "verify-or-retry",
        Some(_) => "switch-branch",
    };

    if options.dry_run {
        return Ok(ProvisionReport::DryRun {
            action: action.into(),
            source: plan.source,
            backing: plan.backing,
        });
    }

    let consumer_key = plan.consumer.key();
    let existing_consumer = inventory.consumers.get(&consumer_key).cloned();

    // Stage 1: persist durable intent outside the build filesystem.
    registry.update(|inv| {
        inv.intents.insert(consumer_key.clone(), plan.clone());
        Ok(())
    })?;

    // Stage 2: revalidate mount and create/open backing directory without following symlinks.
    let mount = verify_mount(policy)?;
    ensure!(mount == plan.mount, "build mount identity changed");
    let target_root = open_target_root(policy, mount.device)?;
    let backing = target_root.ensure_subpath(&plan.consumer.namespace, mount.device)?;
    let backing_id = backing.identity()?;
    if let Some(expected) = &plan.consumer.backing_identity {
        ensure!(
            expected == &backing_id,
            "backing directory identity changed during provisioning"
        );
    }

    // Stage 3: publish or switch the workspace `target` symlink.
    let workspace_dir = Directory::open(&plan.consumer.path)?;
    workspace_dir.check(true, None)?;
    ensure!(
        workspace_dir.identity()? == plan.consumer.workspace,
        "workspace directory identity changed during provisioning"
    );

    let switched_from = match &plan.existing_link {
        None => {
            workspace_dir.publish_link("target".as_ref(), &backing)?;
            None
        }
        Some(existing) if existing == &plan.backing => {
            // Link already points to this backing; verify it is still a symlink to backing.
            let target = std::fs::read_link(&plan.source)?;
            let resolved = if target.is_absolute() {
                target
            } else {
                plan.consumer.path.join(target)
            };
            let normalized: PathBuf = resolved.components().collect();
            ensure!(
                normalized == plan.backing,
                "target symlink changed during provisioning"
            );
            None
        }
        Some(old_backing) => {
            workspace_dir.replace_link("target".as_ref(), &backing)?;
            Some(old_backing.clone())
        }
    };

    // Stage 4: update non-authoritative `.usage` compatibility projection.
    backing.publish_usage_projection(&consumer_key, &plan.consumer.path)?;
    if let Some(old_path) = &switched_from
        && let Ok(old_dir) = Directory::open(old_path)
    {
        let _ = old_dir.remove_usage_projection(&consumer_key);
    }

    // Stage 5: apply configured cleanup consent (adopt pinned backing when authorized).
    let needs_adoption = matches!(policy.consent, ManagedConsent::VerifiedIdle { .. });
    let reusable_adoption = existing_consumer
        .as_ref()
        .filter(|c| {
            c.backing_identity
                .as_ref()
                .is_some_and(|recorded| recorded.same_object(&backing_id))
        })
        .and_then(|c| c.adoption_id);

    let adoption_result: Result<Option<i64>> = if !needs_adoption {
        Ok(None)
    } else if let Some(id) = reusable_adoption {
        Ok(Some(id))
    } else {
        adopt(backing.path(), backing.file()).map(Some)
    };

    let now = now_unix();
    let mut consumer = plan.consumer.clone();
    consumer.backing_identity = Some(backing_id);
    consumer.ephemeral = options.ephemeral
        || existing_consumer
            .as_ref()
            .is_some_and(|existing| existing.ephemeral);
    consumer.last_seen_unix = Some(now);
    consumer.orphaned_since_unix = None;

    match adoption_result {
        Ok(adoption_id) => {
            consumer.adoption_id = adoption_id;
            // Stage 6: finalize consumer registration and clear pending intent.
            registry.update(|inv| {
                inv.consumers.insert(consumer_key.clone(), consumer);
                inv.intents.remove(&consumer_key);
                Ok(())
            })?;
            Ok(ProvisionReport::Provisioned {
                source: plan.source,
                backing: plan.backing,
                adoption_id,
                switched_from,
            })
        }
        Err(err) => {
            // Record the consumer so backing identity is tracked, but keep the pending
            // intent so operators and retries know adoption did not complete.
            consumer.adoption_id = None;
            registry.update(|inv| {
                inv.consumers.insert(consumer_key.clone(), consumer);
                Ok(())
            })?;
            Ok(ProvisionReport::PartialAdoptionFailed {
                source: plan.source,
                backing: plan.backing,
                error: format!("{err:#}"),
            })
        }
    }
}

pub(crate) fn linked_plan(
    policy: &ManagedStorage,
    cwd: &Path,
    cargo: &Path,
    cargo_home: &Path,
    env: &BTreeMap<OsString, OsString>,
) -> Result<Plan> {
    let plan = match plan_with_intents(
        policy,
        cwd,
        cargo,
        cargo_home,
        env,
        Operation::Linked,
        &[],
        &[],
        &|_| Ok(false),
    )? {
        Decision::Ready(plan) => *plan,
        Decision::OptOut(reason) => anyhow::bail!("workspace opted out: {reason}"),
    };
    ensure!(
        plan.existing_link.as_ref() == Some(&plan.backing)
            && plan.consumer.backing_identity.is_some(),
        "target does not link to an existing managed backing; run kache targets provision"
    );
    Ok(plan)
}

pub(crate) fn pin_linked_backing(policy: &ManagedStorage, plan: &Plan) -> Result<Directory> {
    let mount = verify_mount(policy)?;
    ensure!(mount == plan.mount, "build mount identity changed");
    let workspace = Directory::open(&plan.consumer.path)?;
    workspace.check(true, None)?;
    ensure!(
        workspace.identity()? == plan.consumer.workspace,
        "workspace directory identity changed"
    );
    let backing = Directory::open(&plan.backing)?;
    backing.check(true, Some(mount.device))?;
    ensure!(
        plan.consumer.backing_identity.as_ref() == Some(&backing.identity()?),
        "backing directory identity changed"
    );
    let raw = std::fs::read_link(&plan.source)?;
    let resolved = plan.consumer.path.join(raw);
    ensure!(
        resolved.components().eq(plan.backing.components()),
        "target symlink changed"
    );
    workspace.verify()?;
    backing.verify()?;
    Ok(backing)
}

pub(crate) fn same_placement(old: &Consumer, current: &Consumer) -> bool {
    old.namespace == current.namespace
        && old.workspace_suffix == current.workspace_suffix
        && old.provenance == current.provenance
}

fn legacy_local_provenance_matches(old: &Consumer, current: &Consumer) -> bool {
    for (prefix, before, after) in [
        ("local:", &old.common, &current.common),
        ("path:", &old.workspace, &current.workspace),
    ] {
        if before.btrfs.is_none()
            && after.btrfs.is_some()
            && old.provenance.strip_prefix(prefix)
                == Some(before.local_namespace_component().as_str())
            && current.provenance.strip_prefix(prefix)
                == Some(after.local_namespace_component().as_str())
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Serialize)]
pub(crate) struct RepairRecord {
    pub path: PathBuf,
    pub backing: PathBuf,
    pub previous_key: String,
    pub key: String,
    pub previous_backing_device: u64,
    pub backing_device: u64,
    pub adoption_id: Option<i64>,
}

pub(crate) fn repair_linked_consumer(
    policy: &ManagedStorage,
    registry: &Registry,
    old: &Consumer,
    plan: Plan,
    apply: bool,
    mut refresh_adoption: impl FnMut(&Path, &File, bool) -> Result<Option<i64>>,
) -> Result<RepairRecord> {
    let mut current = plan.consumer.clone();
    let previous_key = old.key();
    let key = current.key();
    let old_backing = old
        .backing_identity
        .as_ref()
        .context("no recorded backing identity")?;
    let new_backing = current
        .backing_identity
        .as_ref()
        .context("no live backing identity")?;
    ensure!(
        old.path == current.path
            && old.namespace == current.namespace
            && old.workspace_suffix == current.workspace_suffix
            && (old.provenance == current.provenance
                || legacy_local_provenance_matches(old, &current))
            && old.workspace.repair_matches(&current.workspace)
            && old.worktree.repair_matches(&current.worktree)
            && old.common.repair_matches(&current.common)
            && old_backing.repair_matches(new_backing),
        "registered workspace or backing changed; leaving it untouched"
    );
    let new_device = new_backing.device;
    let mut refresh = |backing: &Directory| {
        let id = refresh_adoption(backing.path(), backing.file(), apply)?;
        ensure!(
            old.adoption_id.is_none() || id == old.adoption_id,
            "registered adoption ID changed"
        );
        Ok(id)
    };
    let adoption_id = if !apply {
        refresh(&pin_linked_backing(policy, &plan)?)?
    } else {
        let _lease = crate::target_use::shared(
            &registry.lease_scope(&current.namespace),
            "repair",
            &mut std::io::stderr(),
        )?;
        let mut adoption_id = None;
        registry.update(|inventory| {
            let record = inventory
                .consumers
                .get(&previous_key)
                .or_else(|| inventory.intents.get(&previous_key).map(|p| &p.consumer))
                .context("registration disappeared during repair")?;
            ensure!(
                record.path == old.path
                    && same_placement(record, old)
                    && record.backing_identity == old.backing_identity
                    && record.adoption_id == old.adoption_id,
                "registration changed during repair"
            );
            ensure!(
                key == previous_key || !inventory.consumers.contains_key(&key),
                "repaired consumer key is already registered"
            );
            let backing = pin_linked_backing(policy, &plan)?;
            adoption_id = refresh(&backing)?;
            backing.publish_usage_projection(&key, &current.path)?;
            current.adoption_id = adoption_id;
            current.ephemeral = record.ephemeral;
            current.last_seen_unix = Some(now_unix());
            inventory.consumers.remove(&previous_key);
            inventory.consumers.insert(key.clone(), current);
            if inventory
                .intents
                .get(&previous_key)
                .is_some_and(|p| p.consumer.namespace == plan.consumer.namespace)
            {
                inventory.intents.remove(&previous_key);
            }
            Ok(())
        })?;
        if key != previous_key
            && let Ok(backing) = pin_linked_backing(policy, &plan)
        {
            let _ = backing.remove_usage_projection(&previous_key);
        }
        adoption_id
    };
    Ok(RepairRecord {
        path: plan.consumer.path,
        backing: plan.backing,
        previous_key,
        key,
        previous_backing_device: old_backing.device,
        backing_device: new_device,
        adoption_id,
    })
}

/// Recover any interrupted provisioning intent for `consumer_key` by inspecting state.
pub(crate) fn pending_intents(registry: &Registry) -> Result<BTreeMap<String, Plan>> {
    Ok(registry.read()?.intents)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::managed_storage::{ManagedConsent, ManagedMount};
    use crate::managed_targets::unix::ObjectId;
    use std::{fs, process::Command};

    struct TxFixture {
        root: tempfile::TempDir,
        state_root: tempfile::TempDir,
        policy: ManagedStorage,
        env: BTreeMap<OsString, OsString>,
    }

    impl TxFixture {
        fn new(consent: ManagedConsent) -> Self {
            let base = std::env::var_os("TMPDIR").unwrap_or_else(|| "/var/tmp".into());
            let root = tempfile::tempdir_in(&base).unwrap();
            // Registry must be on a different device than the build mount; use /dev/shm
            // (tmpfs) for state_root when /var/tmp is disk, or vice versa.
            let state_base = if Path::new("/dev/shm").exists() {
                PathBuf::from("/dev/shm")
            } else {
                PathBuf::from(&base)
            };
            let state_root = tempfile::tempdir_in(&state_base).unwrap();
            let mount = root.path().join("build");
            fs::create_dir(&mount).unwrap();
            let repo = root.path().join("repo");
            fs::create_dir(&repo).unwrap();
            fs::write(
                repo.join("Cargo.toml"),
                "[package]\nname='txfix'\nversion='0.1.0'\nedition='2024'\n[workspace]\n",
            )
            .unwrap();
            fs::create_dir(repo.join("src")).unwrap();
            fs::write(repo.join("src/lib.rs"), "").unwrap();
            let policy = ManagedStorage {
                enabled: true,
                mount: mount.clone(),
                target_dir: "target".into(),
                identity: ManagedMount::Generic {
                    device: ObjectId::read(&mount).unwrap().device,
                },
                repository_roots: vec![repo.clone()],
                consent,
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

        fn repo(&self) -> PathBuf {
            self.root.path().join("repo")
        }

        fn registry(&self) -> Registry {
            Registry::open(self.state_root.path(), &self.policy).unwrap()
        }

        fn git(&self, args: &[&str]) {
            assert!(
                Command::new("git")
                    .env_clear()
                    .envs(&self.env)
                    .current_dir(self.repo())
                    .args(["-c", "core.hooksPath=/dev/null"])
                    .args(args)
                    .output()
                    .unwrap()
                    .status
                    .success(),
                "{args:?}"
            );
        }

        fn init_git(&self, branch: &str) {
            self.git(&["init", "-b", branch]);
            self.git(&[
                "remote",
                "add",
                "origin",
                "https://example.org/owner/repo.git",
            ]);
            self.git(&["add", "."]);
            self.git(&[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=f@example.org",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                "init",
            ]);
        }
    }

    #[test]
    fn provision_dry_run_then_apply_and_branch_switch() {
        let f = TxFixture::new(ManagedConsent::Retain);
        f.init_git("feat/one");
        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");

        let dry = provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions {
                dry_run: true,
                ephemeral: false,
            },
            |_| Ok(false),
            |_, _| panic!("dry-run must not adopt"),
        )
        .unwrap();
        assert!(matches!(dry, ProvisionReport::DryRun { .. }));
        assert!(!f.repo().join("target").exists());
        assert!(reg.read().unwrap().consumers.is_empty());

        let applied = provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| panic!("retain consent must not adopt"),
        )
        .unwrap();
        let ProvisionReport::Provisioned {
            backing: first_backing,
            adoption_id,
            switched_from,
            ..
        } = applied
        else {
            panic!("{applied:?}");
        };
        assert_eq!(adoption_id, None);
        assert_eq!(switched_from, None);
        assert_eq!(
            fs::read_link(f.repo().join("target")).unwrap(),
            first_backing
        );
        assert!(first_backing.join(".usage").is_dir());
        assert!(pending_intents(&reg).unwrap().is_empty());
        assert_eq!(reg.read().unwrap().consumers.len(), 1);

        // Switch branch and re-provision: symlink transfers and old .usage entry is removed.
        f.git(&["checkout", "-b", "feat/two"]);
        let switched = provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| panic!("retain consent must not adopt"),
        )
        .unwrap();
        let ProvisionReport::Provisioned {
            backing: second_backing,
            switched_from,
            ..
        } = switched
        else {
            panic!("{switched:?}");
        };
        assert_eq!(switched_from, Some(first_backing.clone()));
        assert_eq!(
            fs::read_link(f.repo().join("target")).unwrap(),
            second_backing
        );
        assert!(
            fs::read_dir(first_backing.join(".usage"))
                .unwrap()
                .next()
                .is_none()
        );
        assert!(
            fs::read_dir(second_backing.join(".usage"))
                .unwrap()
                .next()
                .is_some()
        );

        // Leave every `feat/*` branch so no consumer vouches for the `feat` prefix either.
        f.git(&["checkout", "-b", "main"]);
        let ProvisionReport::Provisioned {
            backing: main_backing,
            ..
        } = provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| panic!("retain consent must not adopt"),
        )
        .unwrap()
        else {
            panic!("switch to main");
        };

        // Switching back finds the first backing without a consumer; only its recorded consent admits it.
        f.git(&["checkout", "feat/one"]);
        let unadopted = provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| panic!("retain consent must not adopt"),
        )
        .unwrap_err();
        assert!(
            unadopted
                .to_string()
                .contains("unregistered backing namespace")
        );
        let returned = provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |backing| Ok(backing == first_backing),
            |_, _| panic!("retain consent must not adopt"),
        )
        .unwrap();
        let ProvisionReport::Provisioned {
            backing,
            switched_from,
            ..
        } = returned
        else {
            panic!("{returned:?}");
        };
        assert_eq!(backing, first_backing);
        assert_eq!(switched_from, Some(main_backing.clone()));
        assert_eq!(fs::read_link(f.repo().join("target")).unwrap(), backing);

        // A new branch under a prefix whose branches were all left: their consent marks a container.
        let provision_with = |adopted: &dyn Fn(&Path) -> bool| {
            provision(
                &f.policy,
                &reg,
                &f.repo(),
                cargo,
                &cargo_home,
                &f.env,
                ProvisionOptions::default(),
                |backing| Ok(adopted(backing)),
                |_, _| panic!("retain consent must not adopt"),
            )
        };
        f.git(&["checkout", "main"]);
        provision_with(&|backing| backing == main_backing).unwrap();
        f.git(&["checkout", "-b", "feat/three"]);
        assert!(
            provision_with(&|_| false)
                .unwrap_err()
                .to_string()
                .contains("unregistered backing namespace")
        );
        let prefix = first_backing.parent().unwrap();
        assert!(
            provision_with(&|backing| backing == prefix || backing == first_backing)
                .unwrap_err()
                .to_string()
                .contains("unregistered backing namespace"),
            "consent for the prefix itself marks it as a payload"
        );
        let ProvisionReport::Provisioned { backing, .. } =
            provision_with(&|backing| backing == first_backing).unwrap()
        else {
            panic!("new branch under an adopted container");
        };
        assert_eq!(fs::read_link(f.repo().join("target")).unwrap(), backing);
    }

    #[test]
    fn partial_adoption_failure_keeps_intent_and_recovers_on_retry() {
        let f = TxFixture::new(ManagedConsent::VerifiedIdle {
            lifecycle: true,
            pressure: true,
        });
        f.init_git("dev");
        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");

        let partial = provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| anyhow::bail!("stale adoption #26 blocks overlap check"),
        )
        .unwrap();
        let ProvisionReport::PartialAdoptionFailed { error, backing, .. } = partial else {
            panic!("{partial:?}");
        };
        assert!(error.contains("stale adoption #26"));
        assert!(!pending_intents(&reg).unwrap().is_empty());
        assert_eq!(fs::read_link(f.repo().join("target")).unwrap(), backing);

        // Retry after stale record is resolved: recovers cleanly and clears intent.
        let recovered = provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |path, _| {
                assert_eq!(path, backing);
                Ok(42)
            },
        )
        .unwrap();
        let ProvisionReport::Provisioned { adoption_id, .. } = recovered else {
            panic!("{recovered:?}");
        };
        assert_eq!(adoption_id, Some(42));
        assert!(pending_intents(&reg).unwrap().is_empty());
        assert_eq!(
            reg.read()
                .unwrap()
                .consumers
                .values()
                .next()
                .unwrap()
                .adoption_id,
            Some(42)
        );
    }

    #[test]
    fn repair_preserves_the_link_payload_and_existing_consent() {
        let f = TxFixture::new(ManagedConsent::VerifiedIdle {
            lifecycle: true,
            pressure: true,
        });
        f.init_git("dev");
        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");
        provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| Ok(52),
        )
        .unwrap();
        reg.update(|inventory| {
            inventory
                .consumers
                .values_mut()
                .next()
                .unwrap()
                .orphaned_since_unix = Some(10);
            Ok(())
        })
        .unwrap();
        f.git(&["symbolic-ref", "HEAD", "refs/heads/renamed"]);
        let old = reg.read().unwrap().consumers.into_values().next().unwrap();
        let plan = linked_plan(&f.policy, &f.repo(), cargo, &cargo_home, &f.env).unwrap();
        assert!(plan.backing.ends_with("dev"));
        let payload = plan.backing.join("payload");
        fs::write(&payload, b"keep").unwrap();
        let preview =
            repair_linked_consumer(&f.policy, &reg, &old, plan.clone(), false, |_, _, apply| {
                assert!(!apply);
                Ok(Some(52))
            })
            .unwrap();
        assert_eq!(preview.adoption_id, Some(52));
        assert_eq!(
            reg.read().unwrap().consumers[&old.key()].orphaned_since_unix,
            Some(10)
        );

        let result = repair_linked_consumer(
            &f.policy,
            &reg,
            &old,
            plan.clone(),
            true,
            |path, _, apply| {
                assert_eq!(path, plan.backing);
                assert!(apply);
                Ok(Some(52))
            },
        )
        .unwrap();
        let registered = &reg.read().unwrap().consumers[&result.key];
        assert_eq!(registered.adoption_id, Some(52));
        assert_eq!(registered.orphaned_since_unix, None);
        assert_eq!(fs::read(&payload).unwrap(), b"keep");
        assert_eq!(fs::read_link(&plan.source).unwrap(), plan.backing);

        fs::rename(&plan.backing, plan.backing.with_extension("old")).unwrap();
        fs::create_dir(&plan.backing).unwrap();
        let replacement = linked_plan(&f.policy, &f.repo(), cargo, &cargo_home, &f.env).unwrap();
        let error = repair_linked_consumer(
            &f.policy,
            &reg,
            registered,
            replacement,
            false,
            |_, _, _| panic!("replacement must not receive consent"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("workspace or backing changed"));
    }

    #[test]
    fn interrupted_after_backing_creation_recovers_from_intent() {
        let f = TxFixture::new(ManagedConsent::Retain);
        f.init_git("dev");
        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");

        // Simulate crash after writing intent and creating backing directory, before linking.
        let Decision::Ready(plan) = plan_with_intents(
            &f.policy,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            Operation::Provision,
            &[],
            &[],
            &|_| Ok(false),
        )
        .unwrap() else {
            panic!();
        };
        reg.update(|inv| {
            inv.intents.insert(plan.consumer.key(), (*plan).clone());
            Ok(())
        })
        .unwrap();
        fs::create_dir_all(&plan.backing).unwrap();

        let recovered = provision(
            &f.policy,
            &reg,
            &f.repo(),
            cargo,
            &cargo_home,
            &f.env,
            ProvisionOptions::default(),
            |_| Ok(false),
            |_, _| panic!(),
        )
        .unwrap();
        assert!(matches!(recovered, ProvisionReport::Provisioned { .. }));
        assert_eq!(
            fs::read_link(f.repo().join("target")).unwrap(),
            plan.backing
        );
        assert!(pending_intents(&reg).unwrap().is_empty());
    }
}
