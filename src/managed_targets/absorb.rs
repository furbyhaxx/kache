//! Recursive managed-target absorption with idle verification and crash-safe staging.
//!
//! Absorbing migrates real (non-symlink) Cargo `target` directories under an approved
//! source root into managed branch backings without overwriting populated destinations
//! or migrating active Cargo builds.

use super::{
    directory::Directory,
    registry::Registry,
    transaction::open_target_root,
    unix::{Decision, ObjectId, Operation, plan_with_intents, verify_mount},
};
use crate::config::managed_storage::{ManagedConsent, ManagedStorage};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const CARGO_LOCKS: [&str; 3] = [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct AbsorbOptions {
    pub dry_run: bool,
    pub yes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub(crate) enum AbsorbItemOutcome {
    DryRun {
        source: PathBuf,
        backing: PathBuf,
    },
    OptOut {
        workspace: PathBuf,
        reason: String,
    },
    Migrated {
        source: PathBuf,
        backing: PathBuf,
        adoption_id: Option<i64>,
    },
    PartialAdoptionFailed {
        source: PathBuf,
        backing: PathBuf,
        error: String,
    },
    Error {
        workspace: PathBuf,
        error: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AbsorbReport {
    pub dry_run: bool,
    pub candidates: usize,
    pub migrated: usize,
    pub adopted: usize,
    pub adoption_failed: usize,
    pub opted_out: usize,
    pub errors: usize,
    pub discovery_errors: Vec<String>,
    pub items: Vec<AbsorbItemOutcome>,
}

impl AbsorbReport {
    pub fn has_failures(&self) -> bool {
        self.errors > 0 || self.adoption_failed > 0 || !self.discovery_errors.is_empty()
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Discover workspaces containing a non-symlink `target` directory under `root`.
/// Skips `.snapshots`, `.git`, `node_modules`, and never descends into `target` or symlinks.
pub(crate) fn discover_candidates(root: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let mut candidates = Vec::new();
    let mut errors = Vec::new();
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                errors.push(format!("{}: {err}", dir.display()));
                continue;
            }
        };
        let mut child_dirs = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) => {
                    errors.push(format!("{}: {err}", dir.display()));
                    continue;
                }
            };
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(err) => {
                    errors.push(format!("{}: {err}", entry.path().display()));
                    continue;
                }
            };
            if !file_type.is_dir() {
                // Symlinks (including symlinked `target`) and files are not descended into.
                continue;
            }
            let name = entry.file_name();
            if name == ".snapshots" || name == ".git" || name == "node_modules" {
                continue;
            }
            if name == "target" {
                if dir.join("Cargo.toml").is_file() {
                    candidates.push(dir.clone());
                }
                continue;
            }
            child_dirs.push(entry.path());
        }
        child_dirs.sort();
        child_dirs.reverse();
        stack.extend(child_dirs);
    }

    candidates.sort();
    candidates.dedup();
    (candidates, errors)
}

/// Acquire exclusive non-blocking flocks on every Cargo lock file under `source` (depth <= 4).
/// Held descriptors stay open until dropped so an active Cargo build cannot race absorption.
struct SourceIdleLocks {
    _held: Vec<File>,
}

impl SourceIdleLocks {
    fn acquire(source: &Path) -> Result<Self> {
        let mut held = Vec::new();
        let mut stack = vec![(source.to_path_buf(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            if depth > 4 {
                continue;
            }
            let entries = fs::read_dir(&dir)
                .with_context(|| format!("inspecting {} for Cargo locks", dir.display()))?;
            for entry in entries {
                let entry = entry?;
                let ft = entry.file_type()?;
                let path = entry.path();
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    stack.push((path, depth + 1));
                } else if ft.is_file()
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|n| CARGO_LOCKS.contains(&n))
                {
                    let file = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&path)
                        .with_context(|| format!("opening Cargo lock {}", path.display()))?;
                    file.try_lock().map_err(|_| {
                        anyhow::anyhow!(
                            "source target is busy (Cargo lock held: {})",
                            path.display()
                        )
                    })?;
                    held.push(file);
                }
            }
        }
        Ok(Self { _held: held })
    }
}

/// Recursively copy `src` contents into empty directory `dst` using reflink when available.
/// Symlinks are copied verbatim and never dereferenced.
fn copy_tree_reflink(src: &Path, dst: &Path) -> Result<()> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        let meta = fs::symlink_metadata(&src_path)?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            symlink(&link_target, &dst_path)?;
        } else if ft.is_dir() {
            fs::create_dir(&dst_path)?;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
            copy_tree_reflink(&src_path, &dst_path)?;
        } else if ft.is_file() {
            if kache_fs::try_reflink(&src_path, &dst_path).is_err() {
                fs::copy(&src_path, &dst_path)?;
            }
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(meta.mode() & 0o7777))?;
        } else {
            anyhow::bail!(
                "refusing to migrate special file in target: {}",
                src_path.display()
            );
        }
    }
    Ok(())
}

fn clear_directory_contents(dir: &Path) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_dir = entry.file_type().is_ok_and(|ft| ft.is_dir());
            if is_dir {
                let _ = fs::remove_dir_all(path);
            } else {
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn absorb_one(
    policy: &ManagedStorage,
    registry: &Registry,
    workspace: &Path,
    cargo: &Path,
    cargo_home: &Path,
    env: &BTreeMap<OsString, OsString>,
    dry_run: bool,
    adopt: &mut impl FnMut(&Path, &File) -> Result<i64>,
) -> AbsorbItemOutcome {
    let run = (|| -> Result<AbsorbItemOutcome> {
        let inventory = registry.read()?;
        let consumers: Vec<_> = inventory.consumers.values().cloned().collect();
        let intents: Vec<_> = inventory.intents.values().cloned().collect();

        let plan = match plan_with_intents(
            policy,
            workspace,
            cargo,
            cargo_home,
            env,
            Operation::Absorb,
            &consumers,
            &intents,
            &|_| Ok(false),
        )? {
            Decision::OptOut(reason) => {
                return Ok(AbsorbItemOutcome::OptOut {
                    workspace: workspace.to_path_buf(),
                    reason,
                });
            }
            Decision::Ready(plan) => *plan,
        };

        if dry_run {
            return Ok(AbsorbItemOutcome::DryRun {
                source: plan.source,
                backing: plan.backing,
            });
        }

        // Verify source is idle and hold Cargo locks across copy + swap.
        let _idle_locks = SourceIdleLocks::acquire(&plan.source)?;
        let expected_source = plan
            .source_identity
            .as_ref()
            .context("absorb plan missing source identity")?;
        ensure!(
            &ObjectId::read(&plan.source)? == expected_source,
            "source target identity changed before migration"
        );

        let consumer_key = plan.consumer.key();
        registry.update(|inv| {
            inv.intents.insert(consumer_key.clone(), plan.clone());
            Ok(())
        })?;

        let mount = verify_mount(policy)?;
        ensure!(mount == plan.mount, "build mount identity changed");
        let target_root = open_target_root(policy, mount.device)?;
        let backing = target_root.ensure_subpath(&plan.consumer.namespace, mount.device)?;
        ensure!(
            fs::read_dir(backing.path())?.next().is_none(),
            "absorb destination is populated: {}",
            backing.path().display()
        );

        // Stage payload into empty backing while keeping source intact.
        if let Err(err) = copy_tree_reflink(&plan.source, backing.path()) {
            clear_directory_contents(backing.path());
            return Err(err).context("staging target payload into managed backing");
        }

        let workspace_dir = Directory::open(&plan.consumer.path)?;
        workspace_dir.check(true, None)?;
        ensure!(
            workspace_dir.identity()? == plan.consumer.workspace,
            "workspace identity changed during absorb"
        );
        ensure!(
            &ObjectId::read(&plan.source)? == expected_source,
            "source target changed during staging"
        );

        // Move source aside on the same filesystem so it can be restored if link publication fails.
        let backup = plan
            .consumer
            .path
            .join(format!(".kache-absorb-old-{}", std::process::id()));
        ensure!(
            !backup.exists(),
            "stale absorb backup exists at {}",
            backup.display()
        );
        fs::rename(&plan.source, &backup)
            .with_context(|| format!("moving {} aside before linking", plan.source.display()))?;

        if let Err(err) = workspace_dir.publish_link("target".as_ref(), &backing) {
            let _ = fs::rename(&backup, &plan.source);
            clear_directory_contents(backing.path());
            return Err(err).context("publishing target link after staging");
        }

        // Link is live and synced; remove the old local target backup.
        drop(_idle_locks);
        if let Err(err) = fs::remove_dir_all(&backup) {
            return Err(err).with_context(|| {
                format!(
                    "target link published, but removing backup {} failed",
                    backup.display()
                )
            });
        }

        backing.publish_usage_projection(&consumer_key, &plan.consumer.path)?;

        let backing_id = backing.identity()?;
        let needs_adoption = matches!(policy.consent, ManagedConsent::VerifiedIdle { .. });
        let adoption_result: Result<Option<i64>> = if needs_adoption {
            adopt(backing.path(), backing.file()).map(Some)
        } else {
            Ok(None)
        };

        let mut consumer = plan.consumer.clone();
        consumer.backing_identity = Some(backing_id);
        consumer.last_seen_unix = Some(now_unix());
        consumer.orphaned_since_unix = None;

        match adoption_result {
            Ok(adoption_id) => {
                consumer.adoption_id = adoption_id;
                registry.update(|inv| {
                    inv.consumers.insert(consumer_key.clone(), consumer);
                    inv.intents.remove(&consumer_key);
                    Ok(())
                })?;
                Ok(AbsorbItemOutcome::Migrated {
                    source: plan.source,
                    backing: plan.backing,
                    adoption_id,
                })
            }
            Err(err) => {
                consumer.adoption_id = None;
                registry.update(|inv| {
                    inv.consumers.insert(consumer_key.clone(), consumer);
                    Ok(())
                })?;
                Ok(AbsorbItemOutcome::PartialAdoptionFailed {
                    source: plan.source,
                    backing: plan.backing,
                    error: format!("{err:#}"),
                })
            }
        }
    })();

    match run {
        Ok(item) => item,
        Err(err) => AbsorbItemOutcome::Error {
            workspace: workspace.to_path_buf(),
            error: format!("{err:#}"),
        },
    }
}

/// Recursively discover and absorb real Cargo `target` directories under `scan_root`.
pub(crate) fn absorb(
    policy: &ManagedStorage,
    registry: &Registry,
    scan_root: &Path,
    cargo: &Path,
    cargo_home: &Path,
    env: &BTreeMap<OsString, OsString>,
    options: AbsorbOptions,
    mut adopt: impl FnMut(&Path, &File) -> Result<i64>,
) -> Result<AbsorbReport> {
    policy.validate()?;
    ensure!(
        options.dry_run || options.yes,
        "absorb migrates target directories and replaces them with symlinks; pass --dry-run to preview or --yes to apply"
    );
    ensure!(
        scan_root.is_dir(),
        "absorb root is not a directory: {}",
        scan_root.display()
    );

    let (candidates, discovery_errors) = discover_candidates(scan_root);
    let mut report = AbsorbReport {
        dry_run: options.dry_run,
        candidates: candidates.len(),
        discovery_errors,
        ..AbsorbReport::default()
    };

    for workspace in candidates {
        let item = absorb_one(
            policy,
            registry,
            &workspace,
            cargo,
            cargo_home,
            env,
            options.dry_run,
            &mut adopt,
        );
        match &item {
            AbsorbItemOutcome::DryRun { .. } => {}
            AbsorbItemOutcome::OptOut { .. } => report.opted_out += 1,
            AbsorbItemOutcome::Migrated { adoption_id, .. } => {
                report.migrated += 1;
                if adoption_id.is_some() {
                    report.adopted += 1;
                }
            }
            AbsorbItemOutcome::PartialAdoptionFailed { .. } => {
                report.migrated += 1;
                report.adoption_failed += 1;
            }
            AbsorbItemOutcome::Error { .. } => report.errors += 1,
        }
        report.items.push(item);
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::managed_storage::{ManagedConsent, ManagedMount};
    use std::process::Command;

    struct AbsorbFixture {
        root: tempfile::TempDir,
        state_root: tempfile::TempDir,
        policy: ManagedStorage,
        env: BTreeMap<OsString, OsString>,
    }

    impl AbsorbFixture {
        fn new(consent: ManagedConsent) -> Self {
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

        fn projects(&self) -> PathBuf {
            self.root.path().join("projects")
        }

        fn registry(&self) -> Registry {
            Registry::open(self.state_root.path(), &self.policy).unwrap()
        }

        fn make_repo(&self, name: &str, branch: &str) -> PathBuf {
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
    fn absorb_requires_yes_skips_snapshots_and_migrates_cleanly() {
        let f = AbsorbFixture::new(ManagedConsent::VerifiedIdle {
            lifecycle: true,
            pressure: true,
        });
        let repo = f.make_repo("alpha", "dev");
        fs::create_dir_all(repo.join("target/debug")).unwrap();
        fs::write(repo.join("target/debug/artifact"), "payload-bytes").unwrap();
        symlink("artifact", repo.join("target/debug/alias")).unwrap();

        // Snapshot directory with a target must be skipped completely.
        let snap = f.projects().join(".snapshots/snap1/fake");
        fs::create_dir_all(snap.join("target")).unwrap();
        fs::write(snap.join("Cargo.toml"), "").unwrap();

        let reg = f.registry();
        let cargo = Path::new(env!("CARGO"));
        let cargo_home = f.root.path().join("cargo-home");

        // Refuses apply without --yes.
        assert!(
            absorb(
                &f.policy,
                &reg,
                &f.projects(),
                cargo,
                &cargo_home,
                &f.env,
                AbsorbOptions {
                    dry_run: false,
                    yes: false,
                },
                |_, _| Ok(1),
            )
            .is_err()
        );

        // Dry-run finds only `alpha`, skips `.snapshots`, mutates nothing.
        let dry = absorb(
            &f.policy,
            &reg,
            &f.projects(),
            cargo,
            &cargo_home,
            &f.env,
            AbsorbOptions {
                dry_run: true,
                yes: false,
            },
            |_, _| panic!("dry-run must not adopt"),
        )
        .unwrap();
        assert_eq!(dry.candidates, 1);
        assert!(!dry.has_failures());
        assert!(
            !fs::symlink_metadata(repo.join("target"))
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // Apply migrates payload + symlink verbatim, publishes link and adopts.
        let applied = absorb(
            &f.policy,
            &reg,
            &f.projects(),
            cargo,
            &cargo_home,
            &f.env,
            AbsorbOptions {
                dry_run: false,
                yes: true,
            },
            |_, _| Ok(77),
        )
        .unwrap();
        assert_eq!(applied.candidates, 1);
        assert_eq!(applied.migrated, 1);
        assert_eq!(applied.adopted, 1);
        assert!(!applied.has_failures());

        let link_dest = fs::read_link(repo.join("target")).unwrap();
        assert_eq!(
            fs::read_to_string(link_dest.join("debug/artifact")).unwrap(),
            "payload-bytes"
        );
        assert_eq!(
            fs::read_link(link_dest.join("debug/alias")).unwrap(),
            Path::new("artifact")
        );
        assert!(link_dest.join(".usage").is_dir());
    }

    #[test]
    fn busy_cargo_lock_refuses_absorb_and_preserves_source() {
        let f = AbsorbFixture::new(ManagedConsent::Retain);
        let repo = f.make_repo("busy", "dev");
        fs::create_dir_all(repo.join("target/debug")).unwrap();
        let lock_path = repo.join("target/debug/.cargo-lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        lock_file.lock().unwrap();
        fs::write(repo.join("target/debug/keep"), "alive").unwrap();

        let reg = f.registry();
        let report = absorb(
            &f.policy,
            &reg,
            &f.projects(),
            Path::new(env!("CARGO")),
            &f.root.path().join("cargo-home"),
            &f.env,
            AbsorbOptions {
                dry_run: false,
                yes: true,
            },
            |_, _| panic!(),
        )
        .unwrap();
        assert_eq!(report.errors, 1);
        assert!(report.has_failures());
        assert!(
            !fs::symlink_metadata(repo.join("target"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            fs::read_to_string(repo.join("target/debug/keep")).unwrap(),
            "alive"
        );
    }

    #[test]
    fn populated_destination_refuses_absorb_without_overwriting() {
        let f = AbsorbFixture::new(ManagedConsent::Retain);
        let repo = f.make_repo("collide", "dev");
        fs::create_dir_all(repo.join("target/debug")).unwrap();
        fs::write(repo.join("target/debug/src_file"), "source").unwrap();

        let existing_backing = f.policy.target_root().join("owner/collide/dev");
        fs::create_dir_all(&existing_backing).unwrap();
        fs::write(existing_backing.join("existing"), "do-not-clobber").unwrap();

        let reg = f.registry();
        let report = absorb(
            &f.policy,
            &reg,
            &f.projects(),
            Path::new(env!("CARGO")),
            &f.root.path().join("cargo-home"),
            &f.env,
            AbsorbOptions {
                dry_run: false,
                yes: true,
            },
            |_, _| panic!(),
        )
        .unwrap();
        assert_eq!(report.errors, 1);
        assert_eq!(
            fs::read_to_string(repo.join("target/debug/src_file")).unwrap(),
            "source"
        );
        assert_eq!(
            fs::read_to_string(existing_backing.join("existing")).unwrap(),
            "do-not-clobber"
        );
    }
}
