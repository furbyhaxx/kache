//! Unit tests for generation-age pressure target preview and safe quarantine apply.

use super::{
    PressureCandidate,
    linux::{Backing, Quarantine, entries, rename_entry, set_while_admitting},
    pressure::{pressure_apply_at, pressure_candidates_at, pressure_observe_at},
};
use crate::{config::Config, store::Store};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const SIX_HOURS: Duration = Duration::from_secs(6 * 3600);

struct PressureFixture {
    _temp: tempfile::TempDir,
    config: Config,
    mount: PathBuf,
    target: PathBuf,
    workspace: PathBuf,
}

impl PressureFixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let mount = temp.path().join("vol");
        fs::create_dir_all(&mount).unwrap();
        let mut config = crate::test_support::test_config(temp.path().join("cache"));
        config.external_target_roots = vec![mount.clone()];
        let target = mount.join("backing-a");
        populate_target(&target, b"artifact payload bytes");
        let workspace = temp.path().join("workspace-a");
        fs::create_dir_all(&workspace).unwrap();
        symlink(&target, workspace.join("target")).unwrap();

        let store = Store::open(&config).unwrap();
        fs::set_permissions(&config.cache_dir, fs::Permissions::from_mode(0o700)).unwrap();
        store
            .adopt_external_target(&target, &config.external_target_roots)
            .unwrap();
        let snapshot =
            crate::store::filesystem::snapshot_workspace_target(&workspace, &mount, &[]).unwrap();
        assert!(
            store
                .observe_external_target(&workspace, &mount, &[], &snapshot)
                .unwrap()
        );

        Self {
            _temp: temp,
            config,
            mount,
            target,
            workspace,
        }
    }

    fn add_backing(&self, name: &str, payload: &[u8]) -> (PathBuf, PathBuf) {
        let target = self.mount.join(name);
        populate_target(&target, payload);
        let workspace = self._temp.path().join(format!("ws-{name}"));
        fs::create_dir_all(&workspace).unwrap();
        symlink(&target, workspace.join("target")).unwrap();

        let store = Store::open(&self.config).unwrap();
        store
            .adopt_external_target(&target, &self.config.external_target_roots)
            .unwrap();
        let snapshot =
            crate::store::filesystem::snapshot_workspace_target(&workspace, &self.mount, &[])
                .unwrap();
        assert!(
            store
                .observe_external_target(&workspace, &self.mount, &[], &snapshot)
                .unwrap()
        );
        (target, workspace)
    }

    fn generation_origin(&self) -> SystemTime {
        fs::symlink_metadata(self.target.join("debug"))
            .unwrap()
            .created()
            .unwrap_or_else(|_| SystemTime::now())
    }
}

fn populate_target(target: &Path, payload: &[u8]) {
    fs::create_dir_all(target.join("debug/deps")).unwrap();
    fs::set_permissions(target, fs::Permissions::from_mode(0o2755)).unwrap();
    fs::write(
        target.join("debug/deps/libdemo-0123456789abcdef.rlib"),
        payload,
    )
    .unwrap();
    fs::write(target.join("debug/.cargo-lock"), "").unwrap();
}

fn tree_snapshot(root: &Path) -> BTreeMap<PathBuf, (u64, i64, i64)> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, (u64, i64, i64)>) {
        let Ok(read_dir) = fs::read_dir(dir) else {
            return;
        };
        for entry in read_dir.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            out.insert(rel, (meta.len(), meta.mtime(), meta.mtime_nsec()));
            if meta.is_dir() && !meta.file_type().is_symlink() {
                walk(base, &path, out);
            }
        }
    }
    walk(root, root, &mut out);
    out
}

#[test]
fn generation_boundary_protects_under_six_hours_and_clears_at_six_hours() {
    let f = PressureFixture::new();
    let origin = f.generation_origin();
    let origin_secs = origin.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let before_boundary = UNIX_EPOCH + Duration::from_secs(origin_secs + 6 * 3600 - 1);
    let at_boundary = UNIX_EPOCH + Duration::from_secs(origin_secs + 6 * 3600);

    // 5h59m59s: blocked by generation age, apply refuses.
    let young =
        pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, before_boundary).unwrap();
    assert_eq!(young.len(), 1);
    assert_eq!(young[0].generation_age_secs, 6 * 3600 - 1);
    assert!(!young[0].inventory_incomplete);
    assert_eq!(young[0].eligible_in_secs, Some(1));
    let block = young[0].blocked.as_deref().expect("must be age-blocked");
    assert!(
        block.contains("too young") && block.contains("eligible in 1s"),
        "unexpected block reason: {block}"
    );
    assert!(
        !pressure_apply_at(
            &f.config,
            &f.mount,
            SIX_HOURS,
            &young[0].token,
            before_boundary
        )
        .unwrap()
    );
    assert!(
        f.target
            .join("debug/deps/libdemo-0123456789abcdef.rlib")
            .exists()
    );

    // 6h00m00s: eligible, apply clears contents while preserving backing inode & link.
    let backing_ino = fs::metadata(&f.target).unwrap().ino();
    let link_target = fs::read_link(f.workspace.join("target")).unwrap();
    let ready = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, at_boundary).unwrap();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].generation_age_secs, 6 * 3600);
    assert_eq!(ready[0].blocked, None);
    assert!(!ready[0].inventory_incomplete);
    assert_eq!(ready[0].eligible_in_secs, None);

    assert!(
        pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &ready[0].token, at_boundary).unwrap()
    );
    assert!(entries(&f.target).unwrap().is_empty());
    assert_eq!(fs::metadata(&f.target).unwrap().ino(), backing_ino);
    assert_eq!(
        fs::read_link(f.workspace.join("target")).unwrap(),
        link_target
    );
}

#[test]
fn older_generation_just_used_is_eligible_immediately_after_consumer_leaves() {
    let f = PressureFixture::new();
    let origin = f.generation_origin();
    let origin_secs = origin.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let now = UNIX_EPOCH + Duration::from_secs(origin_secs + 7 * 3600);

    // Simulate a build that finished 5 seconds ago on the 7h-old generation.
    let fresh = f.target.join("debug/deps/librecent-fedcba9876543210.rlib");
    fs::write(&fresh, b"recent build output").unwrap();
    let five_secs_ago = filetime::FileTime::from_unix_time((origin_secs + 7 * 3600 - 5) as i64, 0);
    filetime::set_file_mtime(&fresh, five_secs_ago).unwrap();

    let candidates = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, now).unwrap();
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].blocked, None);
    assert!(candidates[0].generation_age_secs >= 7 * 3600);
    assert_eq!(candidates[0].last_use_secs, 5);
    assert!(pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &candidates[0].token, now).unwrap());
    assert!(entries(&f.target).unwrap().is_empty());
}

#[test]
fn refill_starts_new_generation_and_invalidates_previous_token() {
    let f = PressureFixture::new();
    let origin = f.generation_origin();
    let origin_secs = origin.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let clear_time = UNIX_EPOCH + Duration::from_secs(origin_secs + 7 * 3600);

    let initial = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, true, clear_time).unwrap();
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].blocked, None);
    let old_token = initial[0].token.clone();

    assert!(pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &old_token, clear_time).unwrap());
    assert!(entries(&f.target).unwrap().is_empty());

    // Refill the cleared backing with new outputs.
    populate_target(&f.target, b"refilled artifact");

    // Old token must never clear the refilled generation.
    let refill_obs_time = clear_time + Duration::from_secs(600);
    assert!(
        !pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &old_token, refill_obs_time).unwrap()
    );
    assert!(
        f.target
            .join("debug/deps/libdemo-0123456789abcdef.rlib")
            .exists()
    );

    // Observing the refill starts a fresh generation clock.
    let refilled =
        pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, true, refill_obs_time).unwrap();
    assert_eq!(refilled.len(), 1);
    assert_ne!(refilled[0].token, old_token);
    assert_eq!(refilled[0].generation_age_secs, 0);
    assert!(
        refilled[0]
            .blocked
            .as_deref()
            .is_some_and(|b| b.contains("too young"))
    );

    // Still protected 1s before the new generation hits 6h.
    let almost_ready = refill_obs_time + SIX_HOURS - Duration::from_secs(1);
    let still_young =
        pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, almost_ready).unwrap();
    assert!(still_young[0].blocked.is_some());
    assert!(
        !pressure_apply_at(
            &f.config,
            &f.mount,
            SIX_HOURS,
            &still_young[0].token,
            almost_ready
        )
        .unwrap()
    );

    // Eligible once the new generation reaches 6h.
    let ready_time = refill_obs_time + SIX_HOURS;
    let ready = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, ready_time).unwrap();
    assert_eq!(ready[0].blocked, None);
    assert!(
        pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &ready[0].token, ready_time).unwrap()
    );
    assert!(entries(&f.target).unwrap().is_empty());
}

#[test]
fn preview_with_observe_false_makes_zero_filesystem_mutations() {
    let f = PressureFixture::new();
    let origin = f.generation_origin();
    let origin_secs = origin.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let now = UNIX_EPOCH + Duration::from_secs(origin_secs + 7 * 3600);

    // Ensure no target-use.lock, target-generations, or .cargo-build-lock exist beforehand.
    assert!(!f.config.cache_dir.join("target-use.lock").exists());
    assert!(!f.config.runtime_dir.join("target-generations").exists());
    assert!(!f.target.join("debug/.cargo-build-lock").exists());

    let cache_before = tree_snapshot(&f.config.cache_dir);
    let target_before = tree_snapshot(&f.target);

    let preview = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, now).unwrap();
    assert_eq!(preview.len(), 1);
    assert_eq!(preview[0].blocked, None);

    // Serde round-trip check on PressureCandidate.
    let json = serde_json::to_string(&preview[0]).unwrap();
    let decoded: PressureCandidate = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, preview[0]);

    assert_eq!(tree_snapshot(&f.config.cache_dir), cache_before);
    assert_eq!(tree_snapshot(&f.target), target_before);
    assert!(!f.config.cache_dir.join("target-use.lock").exists());
    assert!(!f.config.runtime_dir.join("target-generations").exists());
    assert!(!f.target.join("debug/.cargo-build-lock").exists());

    // observe=true persists the generation record.
    let observed = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, true, now).unwrap();
    assert_eq!(observed.len(), 1);
    assert!(f.config.runtime_dir.join("target-generations").is_dir());
}

#[test]
fn token_is_never_accepted_as_deletion_path() {
    let f = PressureFixture::new();
    let origin = f.generation_origin();
    let origin_secs = origin.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let now = UNIX_EPOCH + Duration::from_secs(origin_secs + 7 * 3600);

    let target_path_str = f.target.to_string_lossy().into_owned();
    assert!(!pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &target_path_str, now).unwrap());
    assert!(!pressure_apply_at(&f.config, &f.mount, SIX_HOURS, "/etc/passwd", now).unwrap());
    assert!(
        !pressure_apply_at(
            &f.config,
            &f.mount,
            SIX_HOURS,
            &format!("v1:{}", "0".repeat(64)),
            now
        )
        .unwrap()
    );
    assert!(
        f.target
            .join("debug/deps/libdemo-0123456789abcdef.rlib")
            .exists()
    );
}

#[test]
fn active_lease_cargo_lock_and_consumer_block_preview_and_apply() {
    let f = PressureFixture::new();
    let origin = f.generation_origin();
    let origin_secs = origin.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let now = UNIX_EPOCH + Duration::from_secs(origin_secs + 7 * 3600);

    let baseline = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, now).unwrap();
    assert_eq!(baseline[0].blocked, None);
    let token = baseline[0].token.clone();

    // 1. Active Kache shared lease blocks preview and apply.
    {
        let _lease =
            crate::target_use::shared(&f.config.cache_dir, "cargo test", &mut io::sink()).unwrap();
        let blocked = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, now).unwrap();
        assert!(
            blocked[0]
                .blocked
                .as_deref()
                .is_some_and(|b| b.contains("active lease") && b.contains("cargo test")),
            "expected lease block, got {:?}",
            blocked[0].blocked
        );
        assert!(!pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &token, now).unwrap());
        assert!(
            f.target
                .join("debug/deps/libdemo-0123456789abcdef.rlib")
                .exists()
        );
    }

    // 2. Active Cargo lock (.cargo-lock) blocks preview and apply.
    {
        let lock_file = File::open(f.target.join("debug/.cargo-lock")).unwrap();
        lock_file.try_lock().unwrap();
        let blocked = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, now).unwrap();
        assert_eq!(blocked[0].blocked.as_deref(), Some("Cargo locks are held"));
        assert!(!pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &token, now).unwrap());
        let _ = lock_file.unlock();
    }

    // 3. Open file descriptor (procfs consumer) blocks preview and apply.
    {
        let _open = File::open(f.target.join("debug/deps/libdemo-0123456789abcdef.rlib")).unwrap();
        let blocked = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, now).unwrap();
        assert!(
            blocked[0]
                .blocked
                .as_deref()
                .is_some_and(|b| b.contains("consumer")),
            "expected consumer block, got {:?}",
            blocked[0].blocked
        );
        assert!(!pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &token, now).unwrap());
    }

    // 4. Late consumer appearing during quarantine admission triggers safe rollback.
    let held = std::rc::Rc::new(std::cell::RefCell::new(None));
    let consumer = held.clone();
    set_while_admitting(Box::new(move |quarantine| {
        *consumer.borrow_mut() =
            Some(File::open(quarantine.join("debug/deps/libdemo-0123456789abcdef.rlib")).unwrap());
    }));
    assert!(!pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &token, now).unwrap());
    assert!(
        f.target
            .join("debug/deps/libdemo-0123456789abcdef.rlib")
            .exists()
    );
    drop(held.borrow_mut().take());

    // 5. Once all consumers leave, apply succeeds immediately.
    assert!(pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &token, now).unwrap());
    assert!(entries(&f.target).unwrap().is_empty());
}

#[test]
fn volume_scoping_orphan_status_and_no_four_per_hour_throttle() {
    let f = PressureFixture::new();
    let origin = f.generation_origin();
    let origin_secs = origin.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let now = UNIX_EPOCH + Duration::from_secs(origin_secs + 7 * 3600);

    // Add 5 more backings (total 6 > legacy 4-per-pass throttle) and orphan one of them.
    let mut extras = Vec::new();
    for i in 0..5 {
        extras.push(f.add_backing(&format!("backing-{i}"), &vec![b'x'; 4096 * (i + 1)]));
    }
    // Remove workspace symlink for backing-0 to make it orphaned.
    fs::remove_file(extras[0].1.join("target")).unwrap();

    // Add an adopted backing outside `mount` (under a sibling root).
    let other_mount = f._temp.path().join("other-vol");
    fs::create_dir_all(&other_mount).unwrap();
    let other_target = other_mount.join("outside");
    populate_target(&other_target, b"outside mount");
    let mut config_with_other = f.config.clone();
    config_with_other.external_target_roots.push(other_mount);
    let _store = Store::open(&config_with_other).unwrap();
    _store
        .adopt_external_target(&other_target, &config_with_other.external_target_roots)
        .unwrap();

    let candidates =
        pressure_candidates_at(&config_with_other, &f.mount, SIX_HOURS, false, now).unwrap();
    assert_eq!(
        candidates.len(),
        6,
        "outside-mount backing must be excluded"
    );
    assert!(candidates.iter().all(|c| c.path.starts_with(&f.mount)));

    let orphaned_candidate = candidates
        .iter()
        .find(|c| c.path == extras[0].0)
        .expect("orphaned backing present");
    assert!(orphaned_candidate.orphaned);
    assert_eq!(orphaned_candidate.blocked, None);

    let live_candidate = candidates
        .iter()
        .find(|c| c.path == f.target)
        .expect("live backing present");
    assert!(!live_candidate.orphaned);
    assert_eq!(live_candidate.blocked, None);

    // All 6 eligible targets can be applied with no 4-per-hour throttle.
    for candidate in &candidates {
        assert!(
            pressure_apply_at(
                &config_with_other,
                &f.mount,
                SIX_HOURS,
                &candidate.token,
                now
            )
            .unwrap()
        );
        assert!(entries(&candidate.path).unwrap().is_empty());
    }
    // Outside-mount target remained untouched.
    assert!(
        other_target
            .join("debug/deps/libdemo-0123456789abcdef.rlib")
            .exists()
    );
}

#[test]
fn pressure_observe_warms_generation_and_recovers_verified_quarantine_without_deleting() {
    let f = PressureFixture::new();
    let origin = f.generation_origin();
    let origin_secs = origin.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let now = UNIX_EPOCH + Duration::from_secs(origin_secs + 7 * 3600);

    // Simulate an interrupted verified quarantine left behind after a crash.
    {
        let backing = Backing::open(&f.target).unwrap();
        let store = Store::open(&f.config).unwrap();
        let adoption = store.verify_adoption(&backing.file).unwrap().unwrap();
        let quarantine = Quarantine::create(&backing, adoption.id).unwrap();
        rename_entry(
            &backing.file,
            &quarantine.file,
            std::ffi::OsStr::new("debug"),
        )
        .unwrap();
        quarantine.file.sync_all().unwrap();
        backing.file.sync_all().unwrap();
    }
    assert!(!f.target.join("debug").exists());

    // Read-only preview reports the interrupted quarantine as blocked without mutating.
    let preview = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, now).unwrap();
    assert_eq!(preview.len(), 1);
    assert!(preview[0].inventory_incomplete);
    assert_eq!(preview[0].eligible_in_secs, None);
    assert!(
        preview[0]
            .blocked
            .as_deref()
            .is_some_and(|b| b.contains("interrupted quarantine"))
    );
    assert!(!f.target.join("debug").exists());

    // Warm observation restores the verified quarantine and persists the generation record
    // without deleting the target outputs.
    let observed = pressure_observe_at(&f.config, &f.mount, now).unwrap();
    assert_eq!(observed, 1);
    assert!(
        f.target
            .join("debug/deps/libdemo-0123456789abcdef.rlib")
            .exists()
    );
    assert!(f.config.runtime_dir.join("target-generations").is_dir());
}

#[test]
fn replaced_backing_identity_marks_inventory_incomplete() {
    let f = PressureFixture::new();
    let origin = f.generation_origin();
    let origin_secs = origin.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let now = UNIX_EPOCH + Duration::from_secs(origin_secs + 7 * 3600);

    // Replace the adopted backing directory at the same path with a new inode.
    fs::remove_dir_all(&f.target).unwrap();
    populate_target(&f.target, b"impostor backing");

    let preview = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, now).unwrap();
    assert_eq!(preview.len(), 1);
    assert!(preview[0].inventory_incomplete);
    assert_eq!(preview[0].eligible_in_secs, None);
    assert!(
        preview[0]
            .blocked
            .as_deref()
            .is_some_and(|b| b.contains("identity verification failed"))
    );
    assert!(!pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &preview[0].token, now).unwrap());
    assert!(
        f.target
            .join("debug/deps/libdemo-0123456789abcdef.rlib")
            .exists()
    );
}

#[test]
fn young_orphan_bypasses_age_and_zero_min_age_still_protects_active_targets() {
    let f = PressureFixture::new();
    let (orphan_target, orphan_workspace) = f.add_backing("backing-orphan", b"orphan payload");
    let (active_target, _active_workspace) = f.add_backing("backing-active", b"active payload");

    // Remove the orphan workspace so its backing has no live checkout.
    fs::remove_dir_all(&orphan_workspace).unwrap();

    // Hold Cargo's lock on `active_target` to simulate a running build.
    let cargo_lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(active_target.join("debug/.cargo-lock"))
        .unwrap();
    cargo_lock.try_lock().unwrap();

    let now = f.generation_origin() + Duration::from_secs(60);

    // Under the normal 6h age gate:
    // - young orphan is immediately eligible;
    // - young idle live target is age-blocked;
    // - active target is blocked by its Cargo lock.
    let aged = pressure_candidates_at(&f.config, &f.mount, SIX_HOURS, false, now).unwrap();
    let orphan = aged.iter().find(|c| c.path == orphan_target).unwrap();
    let live_idle = aged.iter().find(|c| c.path == f.target).unwrap();
    let active = aged.iter().find(|c| c.path == active_target).unwrap();
    assert!(orphan.orphaned);
    assert_eq!(orphan.blocked, None);
    assert_eq!(orphan.eligible_in_secs, None);
    assert!(
        live_idle
            .blocked
            .as_deref()
            .is_some_and(|b| b.contains("too young"))
    );
    assert!(
        active
            .blocked
            .as_deref()
            .is_some_and(|b| b.contains("Cargo locks"))
    );

    // Orphan clears even with the 6h min_age.
    assert!(pressure_apply_at(&f.config, &f.mount, SIX_HOURS, &orphan.token, now).unwrap());
    assert!(entries(&orphan_target).unwrap().is_empty());

    // Under deficit fallback (Duration::ZERO):
    // - young idle live target becomes eligible and clears;
    // - actively locked target stays blocked and untouched.
    let relaxed = pressure_candidates_at(&f.config, &f.mount, Duration::ZERO, false, now).unwrap();
    let live_idle_relaxed = relaxed.iter().find(|c| c.path == f.target).unwrap();
    let active_relaxed = relaxed.iter().find(|c| c.path == active_target).unwrap();
    assert_eq!(live_idle_relaxed.blocked, None);
    assert!(
        active_relaxed
            .blocked
            .as_deref()
            .is_some_and(|b| b.contains("Cargo locks"))
    );
    assert!(
        pressure_apply_at(
            &f.config,
            &f.mount,
            Duration::ZERO,
            &live_idle_relaxed.token,
            now
        )
        .unwrap()
    );
    assert!(entries(&f.target).unwrap().is_empty());
    assert!(
        !pressure_apply_at(
            &f.config,
            &f.mount,
            Duration::ZERO,
            &active_relaxed.token,
            now
        )
        .unwrap()
    );
    assert!(
        active_target
            .join("debug/deps/libdemo-0123456789abcdef.rlib")
            .exists()
    );
    drop(cargo_lock);
}
