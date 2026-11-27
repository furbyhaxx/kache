use super::{registry::Registry, unix::*};
use crate::config::managed_storage::{ManagedConsent, ManagedMount, ManagedStorage};
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::BTreeMap, ffi::OsString, fs, os::unix::fs::symlink, path::Path, process::Command,
};

struct Fixture {
    root: tempfile::TempDir,
    policy: ManagedStorage,
    env: BTreeMap<OsString, OsString>,
}
impl Fixture {
    fn new() -> Self {
        let root =
            tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap_or_else(|| "/var/tmp".into()))
                .unwrap();
        let mount = root.path().join("build");
        fs::create_dir(&mount).unwrap();
        let repo = root.path().join("repo");
        fs::create_dir(&repo).unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname='fixture'\nversion='0.1.0'\nedition='2024'\n[workspace]\n",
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
            repository_roots: vec![
                repo.clone(),
                root.path().join("moved"),
                root.path().join("linked"),
            ],
            consent: ManagedConsent::Retain,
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
        Self { root, policy, env }
    }
    fn repo(&self) -> std::path::PathBuf {
        self.root.path().join("repo")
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
    fn init(&self) {
        self.git(&["init", "-b", "feat/app"]);
        self.git(&[
            "remote",
            "add",
            "origin",
            "https://example.org/owner/repo.git",
        ]);
    }
    fn plan(&self, consumers: &[Consumer]) -> anyhow::Result<Decision> {
        let cargo = Path::new(env!("CARGO"));
        plan(
            &self.policy,
            &self.repo(),
            cargo,
            &self.root.path().join("cargo-home"),
            &self.env,
            Operation::Provision,
            consumers,
        )
    }
    fn ready(&self) -> Plan {
        match self.plan(&[]).unwrap() {
            Decision::Ready(p) => *p,
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn independent_nested_workspaces_do_not_collide_with_the_branch_target() {
    let f = Fixture::new();
    f.init();
    let root = f.ready();
    fs::create_dir_all(&root.backing).unwrap();
    let mut backings = vec![root.backing.clone()];
    let mut consumers = vec![root.consumer];
    for name in ["chat", "cli"] {
        let workspace = f.repo().join("examples").join(name);
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::write(workspace.join("src/lib.rs"), "").unwrap();
        fs::copy(f.repo().join("Cargo.toml"), workspace.join("Cargo.toml")).unwrap();
        fs::create_dir(workspace.join("target")).unwrap();
        let Decision::Ready(p) = plan(
            &f.policy,
            &workspace,
            Path::new(env!("CARGO")),
            &f.root.path().join("cargo-home"),
            &f.env,
            Operation::Absorb,
            &consumers,
        )
        .unwrap() else {
            panic!("expected absorb plan");
        };
        assert!(p.backing.ends_with("feat/app"));
        assert!(
            backings
                .iter()
                .all(|b| !p.backing.starts_with(b) && !b.starts_with(&p.backing))
        );
        fs::create_dir_all(&p.backing).unwrap();
        backings.push(p.backing);
        consumers.push(p.consumer);
    }
}

#[test]
fn identity_survives_rename_and_planning_is_read_only() {
    let f = Fixture::new();
    let p = f.ready();
    assert_eq!(p.consumer.namespace.components().count(), 3);
    assert!(!p.backing.exists());
    assert!(!f.repo().join("Cargo.lock").exists());
    assert!(!f.repo().join("target").exists());
    let moved = f.root.path().join("moved");
    fs::rename(f.repo(), &moved).unwrap();
    let Decision::Ready(next) = plan(
        &f.policy,
        &moved,
        Path::new(env!("CARGO")),
        &f.root.path().join("cargo-home"),
        &f.env,
        Operation::Provision,
        &[],
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(p.consumer.key(), next.consumer.key());
}

#[test]
fn git_injection_unborn_and_detached_provenance() {
    let mut f = Fixture::new();
    f.init();
    f.env.insert("GIT_DIR".into(), "/not/a/repo".into());
    f.env.insert("GIT_WORK_TREE".into(), "/wrong".into());
    f.env.insert("GIT_CONFIG_COUNT".into(), "1".into());
    f.env
        .insert("GIT_CONFIG_KEY_0".into(), "remote.origin.url".into());
    f.env.insert(
        "GIT_CONFIG_VALUE_0".into(),
        "https://evil.test/owner/repo".into(),
    );
    let p = f.ready();
    assert_eq!(p.consumer.namespace, Path::new("owner/repo/feat/app"));
    assert_eq!(p.consumer.provenance, "example.org/owner/repo");
    f.env
        .retain(|k, _| !k.to_string_lossy().starts_with("GIT_"));
    f.git(&["add", "."]);
    f.git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=f@example.org",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "fixture",
    ]);
    f.git(&["checkout", "--detach"]);
    assert!(
        f.ready()
            .consumer
            .namespace
            .to_string_lossy()
            .contains("detached-")
    );
}

#[test]
fn refuses_namespace_remote_and_workspace_collisions() {
    let f = Fixture::new();
    f.init();
    let p = f.ready();
    f.git(&["symbolic-ref", "HEAD", "refs/heads/feat/app/sub"]);
    assert!(
        f.plan(std::slice::from_ref(&p.consumer))
            .unwrap_err()
            .to_string()
            .contains("overlapping")
    );
    f.git(&["symbolic-ref", "HEAD", "refs/heads/feat/app"]);
    f.git(&[
        "remote",
        "set-url",
        "origin",
        "https://other.example/owner/repo.git",
    ]);
    assert!(
        f.plan(std::slice::from_ref(&p.consumer))
            .unwrap_err()
            .to_string()
            .contains("incompatible")
    );
    f.git(&[
        "remote",
        "set-url",
        "origin",
        "https://example.org/owner/repo.git",
    ]);
    let mut incompatible = p.consumer.clone();
    incompatible.workspace_suffix = "nested".into();
    assert!(f.plan(&[incompatible]).is_err());
    fs::create_dir_all(&p.backing).unwrap();
    assert!(
        f.plan(&[])
            .unwrap_err()
            .to_string()
            .contains("unregistered")
    );
    let mut registered = p.consumer.clone();
    registered.backing_identity = Some(ObjectId::read(&p.backing).unwrap());
    assert!(matches!(
        f.plan(std::slice::from_ref(&registered)).unwrap(),
        Decision::Ready(_)
    ));
    fs::rename(&p.backing, p.backing.with_file_name("previous-backing")).unwrap();
    fs::create_dir(&p.backing).unwrap();
    assert!(
        f.plan(&[registered])
            .unwrap_err()
            .to_string()
            .contains("backing identity changed")
    );
}

#[test]
fn self_linked_legacy_backing_and_sibling_branch_cutover() {
    let f = Fixture::new();
    f.init();
    let p = match f.plan(&[]).unwrap() {
        Decision::Ready(plan) => plan,
        Decision::OptOut(_) => panic!("expected ready"),
    };
    // Legacy script created backing and target symlink without Kache registry entry.
    fs::create_dir_all(&p.backing).unwrap();
    std::os::unix::fs::symlink(&p.backing, f.repo().join("target")).unwrap();
    assert!(matches!(f.plan(&[]).unwrap(), Decision::Ready(_)));

    // Switching to a sibling branch under the same existing <owner>/<repo> container works
    // while an unregistered branch payload at the target namespace is still rejected.
    f.git(&["symbolic-ref", "HEAD", "refs/heads/main"]);
    let sibling_plan = match f.plan(&[]).unwrap() {
        Decision::Ready(plan) => plan,
        Decision::OptOut(_) => panic!("expected ready"),
    };
    fs::create_dir_all(&sibling_plan.backing).unwrap();
    assert!(
        f.plan(&[])
            .unwrap_err()
            .to_string()
            .contains("unregistered")
    );
}

#[test]
fn explicit_cargo_placement_is_an_opt_out_and_scripts_do_not_run() {
    let mut f = Fixture::new();
    fs::write(
        f.repo().join("build.rs"),
        "compile_error!(\"must not execute\");",
    )
    .unwrap();
    f.ready();
    for key in [
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_BUILD_DIR",
    ] {
        f.env.insert(key.into(), "elsewhere".into());
        assert!(matches!(f.plan(&[]).unwrap(), Decision::OptOut(_)));
        f.env.remove(std::ffi::OsStr::new(key));
    }
    fs::create_dir(f.repo().join(".cargo")).unwrap();
    for key in ["target-dir", "build-dir"] {
        fs::write(
            f.repo().join(".cargo/config.toml"),
            format!("[build]\n{key}='elsewhere'\n"),
        )
        .unwrap();
        assert!(matches!(f.plan(&[]).unwrap(), Decision::OptOut(_)));
    }
}

#[test]
fn rejects_symlinks_foreign_ownership_and_changed_mount() {
    let mut f = Fixture::new();
    symlink(f.root.path(), f.repo().join("target")).unwrap();
    assert!(f.plan(&[]).unwrap_err().to_string().contains("symlink"));
    fs::remove_file(f.repo().join("target")).unwrap();
    f.policy.identity = ManagedMount::Generic { device: u64::MAX };
    assert!(
        f.plan(&[])
            .unwrap_err()
            .to_string()
            .contains("device changed")
    );
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::fs::chown;
        chown(f.repo(), Some(65534), None).unwrap();
        assert!(checked_path(&f.repo(), true).is_err());
        chown(f.repo(), Some(0), None).unwrap();
    }
}

#[test]
#[cfg(target_os = "linux")]
fn registry_privacy_durability_and_quota_placement() {
    let mut f = Fixture::new();
    let state = f.root.path().join("state");
    assert!(
        Registry::open(&state, &f.policy)
            .err()
            .unwrap()
            .to_string()
            .contains("outside")
    );
    // Empty generic test mount only: no payload or compiler scratch on tmpfs.
    let mount = tempfile::tempdir_in("/dev/shm").unwrap();
    f.policy.mount = mount.path().into();
    f.policy.identity = ManagedMount::Generic {
        device: ObjectId::read(mount.path()).unwrap().device,
    };
    let p = f.ready();
    let registry = Registry::open(&state, &f.policy).unwrap();
    registry
        .update(|i| {
            i.consumers.insert(p.consumer.key(), p.consumer.clone());
            i.intents.insert("intent-1".into(), p.clone());
            Ok(())
        })
        .unwrap();
    drop(registry);
    let registry = Registry::open(&state, &f.policy).unwrap();
    let inventory = registry.read().unwrap();
    assert_eq!(
        inventory.consumers.get(&p.consumer.key()),
        Some(&p.consumer)
    );
    assert_eq!(inventory.intents.get("intent-1"), Some(&p));
    let file = state.join("kache/managed-targets/inventory.json");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        registry
            .update(|i| {
                i.consumers.clear();
                anyhow::bail!("interrupted")
            })
            .is_err()
    );
    assert_eq!(registry.read().unwrap().consumers.len(), 1);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(registry.read().is_err());
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&file).unwrap();
    symlink(f.repo().join("Cargo.toml"), &file).unwrap();
    assert!(registry.read().is_err());
    fs::remove_file(&file).unwrap();
    registry.update(|_| Ok(())).unwrap();
    let workers: Vec<_> = (0..4)
        .map(|n| {
            let state = state.clone();
            let policy = f.policy.clone();
            let p = p.clone();
            std::thread::spawn(move || {
                Registry::open(&state, &policy)
                    .unwrap()
                    .update(|i| {
                        i.intents.insert(format!("worker-{n}"), p);
                        Ok(())
                    })
                    .unwrap();
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(registry.read().unwrap().intents.len(), 4);
    fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_len(4_194_305)
        .unwrap();
    assert!(registry.read().unwrap_err().to_string().contains("bound"));
    fs::set_permissions(
        state.join("kache/managed-targets"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    assert!(Registry::open(&state, &f.policy).is_err());
}

#[test]
fn real_nested_workspaces_and_registered_worktrees() {
    let f = Fixture::new();
    f.init();
    f.git(&["add", "."]);
    f.git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=f@example.org",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "fixture",
    ]);
    let p = f.ready();
    let nested = f.repo().join("nested");
    fs::create_dir_all(nested.join("src")).unwrap();
    fs::write(
        nested.join("Cargo.toml"),
        "[workspace]\n[package]\nname='nested'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(nested.join("src/lib.rs"), "").unwrap();
    let Decision::Ready(nested_plan) = plan(
        &f.policy,
        &nested,
        Path::new(env!("CARGO")),
        &f.root.path().join("cargo-home"),
        &f.env,
        Operation::Provision,
        std::slice::from_ref(&p.consumer),
    )
    .unwrap() else {
        panic!("expected nested workspace plan");
    };
    assert_ne!(nested_plan.backing, p.backing);
    let worktree = f.root.path().join("linked");
    f.git(&[
        "worktree",
        "add",
        "--force",
        worktree.to_str().unwrap(),
        "feat/app",
    ]);
    let Decision::Ready(linked) = plan(
        &f.policy,
        &worktree,
        Path::new(env!("CARGO")),
        &f.root.path().join("cargo-home"),
        &f.env,
        Operation::Provision,
        std::slice::from_ref(&p.consumer),
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(linked.backing, p.backing);
    assert_ne!(linked.consumer.key(), p.consumer.key());
    assert_eq!(linked.consumer.common, p.consumer.common);
}

#[test]
fn absorb_snapshots_source_but_never_moves_it() {
    let f = Fixture::new();
    fs::create_dir(f.repo().join("target")).unwrap();
    fs::write(f.repo().join("target/payload"), "keep").unwrap();
    assert!(f.plan(&[]).is_err());
    let Decision::Ready(p) = plan(
        &f.policy,
        &f.repo(),
        Path::new(env!("CARGO")),
        &f.root.path().join("cargo-home"),
        &f.env,
        Operation::Absorb,
        &[],
    )
    .unwrap() else {
        panic!()
    };
    assert_eq!(p.source_identity, Some(ObjectId::read(&p.source).unwrap()));
    assert_eq!(
        fs::read_to_string(p.source.join("payload")).unwrap(),
        "keep"
    );
    assert!(!p.backing.exists());
}

#[test]
fn rejects_ambiguous_mount_and_unsafe_path_tail() {
    let mut f = Fixture::new();
    f.policy.identity = ManagedMount::Btrfs {
        uuid: "00000000-0000-0000-0000-000000000000".into(),
        subvolume: "/@build".into(),
    };
    assert!(f.plan(&[]).is_err());
    assert!(checked_path(&f.root.path().join("absent/../elsewhere"), true).is_err());
    if unsafe { libc::geteuid() } != 0 {
        assert!(checked_path(Path::new("/etc"), true).is_err());
    }
    assert!(
        Registry::open_xdg(
            &BTreeMap::from([("XDG_STATE_HOME".into(), "relative".into())]),
            &f.policy
        )
        .is_err()
    );
}
