mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Read},
        os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
        process::{Command, Stdio},
    };

    const WINDOW: Duration = Duration::from_secs(1);

    type AdmissionHook = Box<dyn FnOnce(&Path)>;
    thread_local! {
        pub(super) static WHILE_ADMITTING: std::cell::Cell<Option<AdmissionHook>> = const { std::cell::Cell::new(None) };
    }

    pub(super) fn while_admitting(path: &Path) {
        if let Some(run) = WHILE_ADMITTING.take() {
            run(path);
        }
    }

    #[test]
    fn late_consumer_rolls_quarantine_back_without_resetting_idle() {
        if isolated("late_consumer_rolls_quarantine_back_without_resetting_idle") {
            return;
        }
        let mut f = Fixture::new(true);
        fs::write(f.target.join("debug/payload"), "keep intact").unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        let held = std::rc::Rc::new(std::cell::RefCell::new(None));
        let consumer = held.clone();
        let original = f.target.join("debug");
        WHILE_ADMITTING.set(Some(Box::new(move |quarantine| {
            assert!(
                !original.exists(),
                "entries must leave their original names before admission"
            );
            *consumer.borrow_mut() = Some(File::open(quarantine.join("debug/payload")).unwrap());
        })));
        assert!(f.reap().unwrap_err().to_string().contains("consumer"));
        assert_eq!(
            fs::read_to_string(f.target.join("debug/payload")).unwrap(),
            "keep intact"
        );
        assert_eq!(f.fingerprint_contents(), "fingerprint");
        assert_eq!(entries(&f.target).unwrap().len(), 1);
        drop(held.borrow_mut().take());
        assert!(f.reap().unwrap().is_some());
        assert!(entries(&f.target).unwrap().is_empty());
    }

    #[test]
    fn rollback_never_overwrites_recreated_names() {
        if isolated("rollback_never_overwrites_recreated_names") {
            return;
        }
        let mut f = Fixture::new(true);
        fs::write(f.target.join("debug/payload"), "original").unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        let target = f.target.clone();
        WHILE_ADMITTING.set(Some(Box::new(move |_| {
            fs::create_dir(target.join("debug")).unwrap();
            fs::write(target.join("debug/payload"), "new").unwrap();
        })));
        let error = format!("{:#}", f.reap().unwrap_err());
        assert!(error.contains("rollback incomplete"), "{error}");
        assert_eq!(
            fs::read_to_string(f.target.join("debug/payload")).unwrap(),
            "new"
        );
        let quarantine = entries(&f.target)
            .unwrap()
            .into_iter()
            .find(|path| path.file_name().is_some_and(is_quarantine_name))
            .unwrap();
        assert_eq!(
            fs::read_to_string(quarantine.join("debug/payload")).unwrap(),
            "original"
        );
        assert!(
            f.reap()
                .unwrap_err()
                .to_string()
                .contains("quarantine retained")
        );
    }

    #[test]
    fn crash_quarantine_is_restored_before_another_idle_window() {
        if isolated("crash_quarantine_is_restored_before_another_idle_window") {
            return;
        }
        let mut f = Fixture::new(true);
        fs::write(f.target.join("Cargo.toml"), "original root file").unwrap();
        assert_eq!(f.reap().unwrap(), None);
        let inode = fs::metadata(&f.target).unwrap().ino();
        let link = fs::read_link(f.workspace.join("target")).unwrap();
        {
            let backing = Backing::open(&f.target).unwrap();
            let quarantine =
                Quarantine::create(&backing, backing.validate(&f.store).unwrap()).unwrap();
            rename_entry(&backing.file, &quarantine.file, OsStr::new("debug")).unwrap();
            quarantine.file.sync_all().unwrap();
            backing.file.sync_all().unwrap();
        }
        f.state = State::new();
        assert_eq!(f.reap().unwrap(), None);
        assert_eq!(f.fingerprint_contents(), "fingerprint");
        assert_eq!(
            fs::read_to_string(f.target.join("Cargo.toml")).unwrap(),
            "original root file"
        );
        assert_eq!(entries(&f.target).unwrap().len(), 2);
        assert_eq!(fs::metadata(&f.target).unwrap().ino(), inode);
        assert_eq!(fs::read_link(f.workspace.join("target")).unwrap(), link);
        std::thread::sleep(Duration::from_millis(1200));
        assert!(f.reap().unwrap().is_some());
        assert!(entries(&f.target).unwrap().is_empty());
    }

    #[test]
    fn unverified_quarantines_are_retained_without_touching_contents() {
        if isolated("unverified_quarantines_are_retained_without_touching_contents") {
            return;
        }
        let mut f = Fixture::new(true);
        let quarantine = f.target.join(".kache-reap-deadbeef");
        fs::create_dir(&quarantine).unwrap();
        fs::write(quarantine.join("payload"), "unverified").unwrap();
        assert!(
            f.reap()
                .unwrap_err()
                .to_string()
                .contains("provenance is unverified")
        );
        assert_eq!(
            fs::read_to_string(quarantine.join("payload")).unwrap(),
            "unverified"
        );
        assert!(f.fingerprint().exists());
    }

    #[test]
    fn released_adoption_cannot_authorize_quarantine_recovery() {
        if isolated("released_adoption_cannot_authorize_quarantine_recovery") {
            return;
        }
        let mut f = Fixture::new(true);
        let backing = Backing::open(&f.target).unwrap();
        let adoption_id = backing.validate(&f.store).unwrap();
        let quarantine = Quarantine::create(&backing, adoption_id).unwrap();
        rename_entry(&backing.file, &quarantine.file, OsStr::new("debug")).unwrap();
        f.store.release_adoption(adoption_id).unwrap();
        f.store
            .adopt_external_target(&f.target, &f.config.external_target_roots)
            .unwrap();
        assert!(
            f.reap()
                .unwrap_err()
                .to_string()
                .contains("provenance is unverified")
        );
        assert!(quarantine.pinned.join("debug").is_dir());
        assert!(!f.target.join("debug").exists());
    }

    fn isolated(name: &str) -> bool {
        if std::env::var_os("KACHE_REAPER_TEST_NAMESPACE").is_some() {
            return false;
        }
        let cargo_home = tempfile::tempdir().unwrap();
        let output = Command::new("unshare")
            .args([
                "--user",
                "--map-root-user",
                "--pid",
                "--fork",
                "--mount-proc",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("external_reaper::linux::tests::{name}"),
                "--nocapture",
            ])
            .env("KACHE_REAPER_TEST_NAMESPACE", "1")
            .env("CARGO_HOME", cargo_home.path())
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .output()
            .unwrap();
        if name == "real_submount_in_private_namespace_is_kept"
            && !output.status.success()
            && output.stderr.starts_with(b"unshare:")
        {
            eprintln!("SKIP: private user/mount namespace unavailable");
            return true;
        }
        assert!(
            output.status.success(),
            "isolated test failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if output.stderr.windows(5).any(|bytes| bytes == b"SKIP:") {
            eprint!("{}", String::from_utf8_lossy(&output.stderr));
        }
        true
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        config: Config,
        store: Store,
        target: PathBuf,
        workspace: PathBuf,
        state: State,
    }

    impl Fixture {
        fn new(adopt: bool) -> Self {
            Self::from_temp(tempfile::tempdir().unwrap(), adopt)
        }

        fn from_temp(temp: tempfile::TempDir, adopt: bool) -> Self {
            let mut config = crate::test_support::test_config(temp.path().join("cache"));
            config.external_target_reap = true;
            config.target_cleanup_config_valid = true;
            config.external_target_roots = vec![temp.path().join("allowed")];
            let target = config.external_target_roots[0].join("backing");
            fs::create_dir_all(target.join("debug/build/serde/0123456789abcdef/fingerprint"))
                .unwrap();
            fs::set_permissions(&target, fs::Permissions::from_mode(0o2755)).unwrap();
            fs::write(
                target.join("debug/build/serde/0123456789abcdef/fingerprint/lib-serde"),
                "fingerprint",
            )
            .unwrap();
            let fingerprint =
                target.join("debug/build/serde/0123456789abcdef/fingerprint/lib-serde");
            let old =
                filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(3600));
            filetime::set_file_times(&fingerprint, old, old).unwrap();
            for lock in [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"] {
                fs::write(target.join("debug").join(lock), "").unwrap();
            }
            let workspace = temp.path().join("workspace");
            fs::create_dir(&workspace).unwrap();
            symlink(&target, workspace.join("target")).unwrap();
            let store = Store::open(&config).unwrap();
            fs::set_permissions(&config.cache_dir, fs::Permissions::from_mode(0o700)).unwrap();
            if adopt {
                store
                    .adopt_external_target(&target, &config.external_target_roots)
                    .unwrap();
                let snapshot = crate::store::filesystem::snapshot_workspace_target(
                    &workspace,
                    &config.external_target_roots[0],
                    &[],
                )
                .unwrap();
                assert!(
                    store
                        .observe_external_target(
                            &workspace,
                            &config.external_target_roots[0],
                            &[],
                            &snapshot
                        )
                        .unwrap()
                );
            }
            Self {
                _temp: temp,
                config,
                store,
                target,
                workspace,
                state: State::new(),
            }
        }

        fn reap(&mut self) -> anyhow::Result<Option<usize>> {
            let backing = Backing::open(&self.target)?;
            let adoption_id = backing.validate(&self.store)?;
            reap(
                &self.config,
                &self.store,
                &backing,
                adoption_id,
                WINDOW,
                &mut self.state,
            )
        }

        fn fingerprint(&self) -> PathBuf {
            self.target
                .join("debug/build/serde/0123456789abcdef/fingerprint/lib-serde")
        }

        fn fingerprint_contents(&self) -> String {
            // Inspect rollback without simulating a Cargo freshness read.
            let mut file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOATIME)
                .open(self.fingerprint())
                .unwrap();
            let before = file.metadata().unwrap();
            let mut contents = String::new();
            file.read_to_string(&mut contents).unwrap();
            let after = file.metadata().unwrap();
            assert_eq!(
                (before.atime(), before.atime_nsec()),
                (after.atime(), after.atime_nsec())
            );
            contents
        }

        fn rediscover(&self, target: &Path) {
            let link = self.workspace.join("target");
            fs::remove_file(&link).unwrap();
            symlink(target, &link).unwrap();
            let snapshot = crate::store::filesystem::snapshot_workspace_target(
                &self.workspace,
                &self.config.external_target_roots[0],
                &[],
            )
            .unwrap();
            assert!(
                self.store
                    .observe_external_target(
                        &self.workspace,
                        &self.config.external_target_roots[0],
                        &[],
                        &snapshot
                    )
                    .unwrap()
            );
        }
    }

    #[test]
    fn renamed_and_rediscovered_adoption_is_cleaned() {
        let mut f = Fixture::new(true);
        let adoption = f.store.list_adoptions().unwrap().remove(0);
        let other = f.target.with_file_name("other");
        fs::create_dir(&other).unwrap();
        fs::write(other.join("keep"), "another adoption").unwrap();
        f.store
            .adopt_external_target(&other, &f.config.external_target_roots)
            .unwrap();
        let moved = f.target.with_file_name("renamed");
        let inode = fs::metadata(&f.target).unwrap().ino();
        fs::rename(&f.target, &moved).unwrap();
        f.rediscover(&moved);

        f.config.external_target_reap_max_per_pass = 1;
        assert!(super::run(&f.config, Trigger::Shutdown));
        assert_eq!(
            entries(&f.config.cache_dir.join("unit-watch-verified"))
                .unwrap()
                .len(),
            1
        );
        f.config.external_target_reap_interval_minutes = 0;
        assert!(super::run(&f.config, Trigger::Shutdown));
        assert_eq!(
            entries(&f.config.cache_dir.join("unit-watch-verified"))
                .unwrap()
                .len(),
            2
        );
        std::thread::sleep(Duration::from_millis(1200));
        let (path, result) =
            reap_adoption(&f.config, &f.store, &adoption, WINDOW, &mut f.state).unwrap();
        assert_eq!(path, moved);
        assert!(result.unwrap() > 0);
        assert!(entries(&moved).unwrap().is_empty());
        assert_eq!(fs::metadata(&moved).unwrap().ino(), inode);
        assert_eq!(fs::read_link(f.workspace.join("target")).unwrap(), moved);
        assert!(f.workspace.join("target").is_dir());
        assert!(other.join("keep").exists());
    }

    #[test]
    fn replaced_original_path_never_cleans_another_adoption() {
        let mut f = Fixture::new(true);
        let adoption = f.store.list_adoptions().unwrap().remove(0);
        let other = f.target.with_file_name("other");
        let other_fingerprint =
            other.join("debug/build/serde/0123456789abcdef/fingerprint/lib-serde");
        fs::create_dir_all(other_fingerprint.parent().unwrap()).unwrap();
        fs::copy(f.fingerprint(), &other_fingerprint).unwrap();
        let old =
            filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(3600));
        filetime::set_file_times(&other_fingerprint, old, old).unwrap();
        for lock in [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"] {
            fs::write(other.join("debug").join(lock), "").unwrap();
        }
        let other_adoption = f
            .store
            .adopt_external_target(&other, &f.config.external_target_roots)
            .unwrap();
        assert_ne!(adoption.id, other_adoption.id);
        let moved = f.target.with_file_name("renamed");
        fs::rename(&f.target, &moved).unwrap();
        fs::rename(&other, &f.target).unwrap();
        f.rediscover(&moved);

        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        let (path, result) =
            reap_adoption(&f.config, &f.store, &adoption, WINDOW, &mut f.state).unwrap();
        assert!(f.fingerprint().exists(), "another adoption was cleaned");
        assert_eq!(path, moved);
        assert_eq!(result, None);
        std::thread::sleep(Duration::from_millis(1200));
        let (_, result) =
            reap_adoption(&f.config, &f.store, &adoption, WINDOW, &mut f.state).unwrap();
        assert!(result.unwrap() > 0);
        assert!(entries(&moved).unwrap().is_empty());
        assert!(f.fingerprint().exists());
    }

    #[test]
    fn historical_path_can_now_belong_to_the_current_adoption() {
        let mut f = Fixture::new(true);
        let adoption = f.store.list_adoptions().unwrap().remove(0);
        let other = f.target.with_file_name("other");
        fs::create_dir(&other).unwrap();
        f.store
            .adopt_external_target(&other, &f.config.external_target_roots)
            .unwrap();
        f.rediscover(&other);
        let moved = f.target.with_file_name("moved");
        let other_moved = f.target.with_file_name("other-moved");
        fs::rename(&f.target, &moved).unwrap();
        fs::rename(&other, &other_moved).unwrap();
        fs::rename(&moved, &other).unwrap();

        let (path, result) =
            reap_adoption(&f.config, &f.store, &adoption, WINDOW, &mut f.state).unwrap();
        assert_eq!(path, other);
        assert_eq!(result, None);
        assert!(other_moved.is_dir());
    }

    #[test]
    fn stale_observation_does_not_authorize_another_adoption() {
        let mut f = Fixture::new(true);
        let adoption = f.store.list_adoptions().unwrap().remove(0);
        let other = f.target.with_file_name("other");
        fs::create_dir(&other).unwrap();
        fs::write(other.join("keep"), "another adoption").unwrap();
        f.store
            .adopt_external_target(&other, &f.config.external_target_roots)
            .unwrap();
        let observed = f.target.with_file_name("observed");
        let unobserved = f.target.with_file_name("unobserved");
        fs::rename(&f.target, &observed).unwrap();
        f.rediscover(&observed);
        fs::rename(&observed, &unobserved).unwrap();
        fs::rename(&other, &observed).unwrap();

        assert!(reap_adoption(&f.config, &f.store, &adoption, WINDOW, &mut f.state).is_err());
        assert!(observed.join("keep").exists());
        assert!(
            unobserved
                .join("debug/build/serde/0123456789abcdef/fingerprint/lib-serde")
                .exists()
        );
    }

    #[test]
    fn quarantine_guard_rechecks_moved_profiles_and_locks() {
        if isolated("quarantine_guard_rechecks_moved_profiles_and_locks") {
            return;
        }
        let f = Fixture::new(true);
        let now = SystemTime::now();
        let watch = |at| {
            unit_prune::best_effort_watch(
                &f.config.cache_dir,
                &f.target,
                at,
                UNIX_EPOCH,
                WINDOW,
                b"quarantine-test",
                LIMITS,
            )
        };
        assert!(watch(now).is_none());
        std::thread::sleep(Duration::from_millis(1200));
        let guard = watch(SystemTime::now()).unwrap();
        let quarantine = f.target.join(".kache-reap-0123456789abcdef");
        fs::create_dir(&quarantine).unwrap();
        fs::rename(f.target.join("debug"), quarantine.join("debug")).unwrap();
        assert!(guard.locks_match_quarantined(&f.target, &quarantine));
        assert!(!guard.locks_match(&f.target));
        let lock = quarantine.join("debug/.cargo-lock");
        let saved = quarantine.join("saved-lock");
        fs::rename(&lock, &saved).unwrap();
        fs::write(&lock, "replacement").unwrap();
        assert!(!guard.locks_match_quarantined(&f.target, &quarantine));
        fs::remove_file(&lock).unwrap();
        fs::rename(&saved, &lock).unwrap();
        assert!(guard.locks_match_quarantined(&f.target, &quarantine));
        let moved = f.target.with_file_name("moved");
        fs::rename(&f.target, &moved).unwrap();
        fs::create_dir(&f.target).unwrap();
        assert!(
            !guard.locks_match_quarantined(&f.target, &moved.join(quarantine.file_name().unwrap()))
        );
    }

    #[test]
    fn quarantine_is_excluded_from_cargo_observations() {
        if isolated("quarantine_is_excluded_from_cargo_observations") {
            return;
        }
        let f = Fixture::new(true);
        let quarantine = f.target.join(".kache-reap-0123456789abcdef");
        fs::create_dir(&quarantine).unwrap();
        fs::rename(f.target.join("debug"), quarantine.join("debug")).unwrap();
        let lock = File::open(quarantine.join("debug/.cargo-lock")).unwrap();
        lock.lock().unwrap();
        assert!(!crate::cli::target_in_use(&f.target));
        assert!(unit_prune::profiles(&f.target).is_empty());
        let now = SystemTime::now();
        let watch = |at| {
            unit_prune::best_effort_watch(
                &f.config.cache_dir,
                &f.target,
                at,
                UNIX_EPOCH,
                WINDOW,
                b"quarantine-test",
                LIMITS,
            )
        };
        assert!(watch(now).is_none());
        std::thread::sleep(Duration::from_millis(1200));
        assert!(watch(SystemTime::now()).is_some());
    }

    #[test]
    fn idle_contents_are_removed_but_backing_and_workspace_links_survive() {
        if isolated("idle_contents_are_removed_but_backing_and_workspace_links_survive") {
            return;
        }
        let mut f = Fixture::new(true);
        let inode = fs::metadata(&f.target).unwrap().ino();
        assert_eq!(fs::metadata(&f.target).unwrap().mode() & 0o7777, 0o2755);
        let link = fs::read_link(f.workspace.join("target")).unwrap();
        let adoption = f.store.list_adoptions().unwrap().remove(0);
        let usage = f.target.join(".usage");
        fs::create_dir(&usage).unwrap();
        let backlink = usage.join("a".repeat(64));
        symlink(&f.workspace, &backlink).unwrap();
        let stale = usage.join("b".repeat(64));
        let missing = f.workspace.join("deleted-checkout");
        symlink(&missing, &stale).unwrap();
        let usage_inode = fs::metadata(&usage).unwrap().ino();
        fs::write(f.target.join("Cargo.toml"), "disposable").unwrap();
        fs::create_dir(f.target.join(".git")).unwrap();
        fs::write(f.target.join(".git/config"), "disposable").unwrap();
        let outside = f.workspace.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "outside consent").unwrap();
        symlink(&outside, f.target.join("unknown-link")).unwrap();
        fs::create_dir(f.target.join("debug/deps")).unwrap();
        symlink(&outside, f.target.join("debug/deps/unknown-link")).unwrap();
        fs::create_dir(f.target.join("other")).unwrap();
        symlink(outside.join("keep"), f.target.join("other/.cargo-lock")).unwrap();
        assert_eq!(f.reap().unwrap(), None);
        assert!(f.fingerprint().exists());
        std::thread::sleep(Duration::from_millis(1200));
        let original = f.target.join("debug");
        WHILE_ADMITTING.set(Some(Box::new(move |quarantine| {
            assert!(
                !original.exists(),
                "deletion must operate on renamed entries"
            );
            assert!(quarantine.join("debug").is_dir());
            assert_eq!(fs::metadata(quarantine).unwrap().mode() & 0o7777, 0o700);
        })));
        assert!(f.reap().unwrap().unwrap() > 0);
        assert_eq!(entries(&f.target).unwrap(), vec![usage.clone()]);
        assert_eq!(fs::metadata(&usage).unwrap().ino(), usage_inode);
        assert_eq!(fs::read_link(backlink).unwrap(), f.workspace);
        assert_eq!(fs::read_link(stale).unwrap(), missing);
        assert_eq!(
            fs::read_to_string(outside.join("keep")).unwrap(),
            "outside consent"
        );
        assert_eq!(fs::metadata(&f.target).unwrap().ino(), inode);
        assert_eq!(fs::read_link(f.workspace.join("target")).unwrap(), link);
        assert!(f.workspace.join("target").is_dir());
        let file = File::open(&f.target).unwrap();
        let verified = f.store.verify_adoption(&file).unwrap().unwrap();
        assert_eq!(verified.id, adoption.id);
        assert_eq!(verified.identity, adoption.identity);
        assert_eq!(f.store.list_adoptions().unwrap().len(), 1);
    }

    #[test]
    fn usage_symlink_is_payload_and_never_traversed() {
        if isolated("usage_symlink_is_payload_and_never_traversed") {
            return;
        }
        let mut f = Fixture::new(true);
        let outside = f.workspace.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "outside consent").unwrap();
        symlink(&outside, f.target.join(".usage")).unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        assert!(f.reap().unwrap().unwrap() > 0);
        assert!(entries(&f.target).unwrap().is_empty());
        assert_eq!(
            fs::read_to_string(outside.join("keep")).unwrap(),
            "outside consent"
        );
    }

    #[test]
    fn malformed_usage_does_not_shelter_payload() {
        if isolated("malformed_usage_does_not_shelter_payload") {
            return;
        }
        for kind in ["regular", "directory", "uppercase", "short", "overflow"] {
            let mut f = Fixture::new(true);
            let usage = f.target.join(".usage");
            fs::create_dir(&usage).unwrap();
            match kind {
                "regular" => fs::write(usage.join("a".repeat(64)), "not a backlink").unwrap(),
                "directory" => {
                    let payload = usage.join("a".repeat(64));
                    fs::create_dir(&payload).unwrap();
                    fs::write(payload.join("artifact"), "disposable").unwrap();
                }
                "uppercase" => symlink(&f.workspace, usage.join("A".repeat(64))).unwrap(),
                "short" => symlink(&f.workspace, usage.join("a".repeat(63))).unwrap(),
                "overflow" => {
                    for index in 0..4097 {
                        symlink(&f.workspace, usage.join(format!("{index:064x}"))).unwrap();
                    }
                }
                _ => unreachable!(),
            }
            symlink(&f.workspace, usage.join("b".repeat(64))).unwrap();
            assert_eq!(f.reap().unwrap(), None, "{kind}");
            std::thread::sleep(Duration::from_millis(1200));
            assert!(f.reap().unwrap().unwrap() > 0, "{kind}");
            assert!(entries(&f.target).unwrap().is_empty(), "{kind}");
            assert!(f.workspace.is_dir(), "{kind}");
        }
    }

    #[test]
    fn usage_payload_appearing_during_admission_rolls_back() {
        if isolated("usage_payload_appearing_during_admission_rolls_back") {
            return;
        }
        let mut f = Fixture::new(true);
        let usage = f.target.join(".usage");
        fs::create_dir(&usage).unwrap();
        symlink(&f.workspace, usage.join("a".repeat(64))).unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        WHILE_ADMITTING.set(Some(Box::new(move |_| {
            fs::write(usage.join("payload"), "late data").unwrap();
        })));
        assert!(format!("{:#}", f.reap().unwrap_err()).contains(".usage projection changed"));
        assert!(f.fingerprint().exists());
        assert!(f.target.join(".usage/payload").exists());
        assert!(
            !entries(&f.target)
                .unwrap()
                .iter()
                .any(|path| path.file_name().is_some_and(is_quarantine_name))
        );
    }

    #[test]
    fn usage_symlink_swap_during_admission_rolls_back() {
        if isolated("usage_symlink_swap_during_admission_rolls_back") {
            return;
        }
        let mut f = Fixture::new(true);
        let usage = f.target.join(".usage");
        fs::create_dir(&usage).unwrap();
        let saved = f.workspace.join("saved-usage");
        let outside = f.workspace.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), "outside consent").unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        let destination = outside.clone();
        WHILE_ADMITTING.set(Some(Box::new(move |_| {
            fs::rename(&usage, saved).unwrap();
            symlink(destination, usage).unwrap();
        })));
        assert!(format!("{:#}", f.reap().unwrap_err()).contains(".usage projection changed"));
        assert!(f.fingerprint().exists());
        assert_eq!(
            fs::read_to_string(outside.join("keep")).unwrap(),
            "outside consent"
        );
        assert_eq!(fs::read_link(f.target.join(".usage")).unwrap(), outside);
    }

    #[test]
    fn fingerprint_free_contents_become_eligible_after_observation() {
        if isolated("fingerprint_free_contents_become_eligible_after_observation") {
            return;
        }
        let mut f = Fixture::new(true);
        fs::remove_dir_all(f.target.join("debug")).unwrap();
        fs::write(f.target.join("unknown"), "disposable").unwrap();
        let inode = fs::metadata(&f.target).unwrap().ino();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        assert!(f.reap().unwrap().is_some());
        assert!(entries(&f.target).unwrap().is_empty());
        assert_eq!(fs::metadata(&f.target).unwrap().ino(), inode);
        assert!(f.workspace.join("target").is_dir());
    }

    #[test]
    fn unreadable_fingerprint_file_does_not_prevent_cleanup() {
        if isolated("unreadable_fingerprint_file_does_not_prevent_cleanup") {
            return;
        }
        let mut f = Fixture::new(true);
        fs::set_permissions(f.fingerprint(), fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        assert!(f.reap().unwrap().is_some());
        assert!(!f.fingerprint().exists());
    }

    #[test]
    fn new_profile_restarts_a_fingerprint_free_watch() {
        if isolated("new_profile_restarts_a_fingerprint_free_watch") {
            return;
        }
        let mut f = Fixture::new(true);
        fs::remove_dir_all(f.target.join("debug")).unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        let fingerprint = f.fingerprint();
        fs::create_dir_all(fingerprint.parent().unwrap()).unwrap();
        fs::write(&fingerprint, "new fingerprint").unwrap();
        let old =
            filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(3600));
        filetime::set_file_times(&fingerprint, old, old).unwrap();
        assert_eq!(f.reap().unwrap(), None);
        assert!(fingerprint.exists());
        std::thread::sleep(Duration::from_millis(1200));
        assert!(f.reap().unwrap().is_some());
    }

    #[test]
    fn busy_fingerprint_free_target_restarts_its_idle_window() {
        if isolated("busy_fingerprint_free_target_restarts_its_idle_window") {
            return;
        }
        let mut f = Fixture::new(true);
        fs::remove_dir_all(f.target.join("debug/build")).unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        let lock = File::open(f.target.join("debug/.cargo-lock")).unwrap();
        lock.lock().unwrap();
        assert!(f.reap().unwrap_err().to_string().contains("Cargo locks"));
        lock.unlock().unwrap();
        drop(lock);
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        assert!(f.reap().unwrap().is_some());
    }

    #[test]
    fn restarting_state_preserves_the_cargo_idle_window() {
        let mut f = Fixture::new(true);
        assert_eq!(f.reap().unwrap(), None);
        let records = f.config.cache_dir.join("unit-watch-verified");
        assert_eq!(entries(&records).unwrap().len(), 1);
        std::thread::sleep(Duration::from_millis(300));
        f.state = State::new();
        std::thread::sleep(Duration::from_millis(900));
        assert!(f.reap().unwrap().is_some());
        assert!(!f.fingerprint().exists());
        assert!(f.workspace.join("target").is_dir());
    }

    #[test]
    fn readoption_restarts_the_idle_window() {
        if isolated("readoption_restarts_the_idle_window") {
            return;
        }
        let mut f = Fixture::new(true);
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        let id = f.store.list_adoptions().unwrap()[0].id;
        f.store.release_adoption(id).unwrap();
        let next = f
            .store
            .adopt_external_target(&f.target, &f.config.external_target_roots)
            .unwrap();
        assert_ne!(id, next.id);
        assert_eq!(f.reap().unwrap(), None);
        assert!(f.fingerprint().exists());
        std::thread::sleep(Duration::from_millis(1200));
        assert!(f.reap().unwrap().is_some());
    }

    #[test]
    fn shared_cargo_fingerprint_read_restarts_the_idle_window() {
        if isolated("shared_cargo_fingerprint_read_restarts_the_idle_window") {
            return;
        }
        let mount_dir = tempfile::tempdir().unwrap();
        let mount = mount_dir.path().join("atime");
        fs::create_dir(&mount).unwrap();
        let output = Command::new("mount")
            .args(["-t", "tmpfs", "-o", "strictatime", "tmpfs"])
            .arg(&mount)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "cannot mount fixture: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut f = Fixture::from_temp(tempfile::tempdir_in(&mount).unwrap(), true);
        fs::remove_dir_all(f.target.join("debug/build")).unwrap();
        let fingerprint = f
            .target
            .join("debug/.fingerprint/serde-0123456789abcdef/lib-serde");
        fs::create_dir_all(fingerprint.parent().unwrap()).unwrap();
        fs::write(&fingerprint, "fingerprint").unwrap();
        let old =
            filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(3600));
        filetime::set_file_times(&fingerprint, old, old).unwrap();

        assert_eq!(f.reap().unwrap(), None);
        let armed = filetime::FileTime::from_last_access_time(&fs::metadata(&fingerprint).unwrap());
        std::thread::sleep(Duration::from_millis(1200));
        assert_eq!(fs::read(&fingerprint).unwrap(), b"fingerprint");
        let accessed =
            filetime::FileTime::from_last_access_time(&fs::metadata(&fingerprint).unwrap());
        assert!(accessed > armed, "fingerprint read was not observable");
        assert_eq!(f.reap().unwrap(), None);
        assert!(fingerprint.exists());
        std::thread::sleep(Duration::from_millis(1200));
        assert!(f.reap().unwrap().is_some());
        assert!(!fingerprint.exists());
        drop(f);
        assert!(
            Command::new("umount")
                .arg(&mount)
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn fingerprint_reads_restart_the_window() {
        if isolated("fingerprint_reads_restart_the_window") {
            return;
        }
        let mut active = Fixture::new(true);
        if !unit_prune::verified_shows_reads(&active.target).unwrap() {
            return;
        }
        assert_eq!(active.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        fs::read(active.fingerprint()).unwrap();
        assert_eq!(active.reap().unwrap(), None);
        assert!(active.fingerprint().exists());
    }

    #[test]
    fn unadopted_and_identity_replaced_backings_are_kept() {
        let mut unadopted = Fixture::new(false);
        assert!(
            unadopted
                .reap()
                .unwrap_err()
                .to_string()
                .contains("not adopted")
        );
        let mut replaced = Fixture::new(true);
        fs::rename(&replaced.target, replaced.target.with_file_name("old")).unwrap();
        fs::create_dir(&replaced.target).unwrap();
        fs::set_permissions(&replaced.target, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(replaced.target.join("keep"), "new identity").unwrap();
        assert!(
            replaced
                .reap()
                .unwrap_err()
                .to_string()
                .contains("not adopted")
        );
        assert!(replaced.target.join("keep").exists());
    }

    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn running_binary(path: &Path) -> Child {
        let child = Child(Command::new(path).arg("30").spawn().unwrap());
        let maps = PathBuf::from(format!("/proc/{}/maps", child.0.id()));
        for _ in 0..100 {
            if fs::read_to_string(&maps).is_ok_and(|text| text.contains(path.to_str().unwrap())) {
                return child;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("child did not map the target executable");
    }

    #[test]
    fn non_cargo_consumer_blocks_without_resetting_cargo_idle() {
        if isolated("non_cargo_consumer_blocks_without_resetting_cargo_idle") {
            return;
        }
        let mut f = Fixture::new(true);
        let artifact = f.target.join("sleep");
        fs::copy("/usr/bin/sleep", &artifact).unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        let child = running_binary(&artifact);
        assert!(f.reap().unwrap_err().to_string().contains("consumer"));
        drop(child);
        assert!(f.reap().unwrap().is_some());
        assert!(!artifact.exists());
    }

    #[test]
    fn consumer_does_not_delay_starting_cargo_idle_observation() {
        if isolated("consumer_does_not_delay_starting_cargo_idle_observation") {
            return;
        }
        let mut f = Fixture::new(true);
        let artifact = f.target.join("sleep");
        fs::copy("/usr/bin/sleep", &artifact).unwrap();
        let child = running_binary(&artifact);
        assert!(f.reap().unwrap_err().to_string().contains("consumer"));
        std::thread::sleep(Duration::from_millis(1200));
        drop(child);
        assert!(f.reap().unwrap().is_some());
        assert!(!artifact.exists());
    }

    #[test]
    fn child_open_descriptor_and_cargo_locks_keep_the_backing() {
        if isolated("child_open_descriptor_and_cargo_locks_keep_the_backing") {
            return;
        }
        let mut f = Fixture::new(true);
        let mut child = Child(
            Command::new("python3")
                .arg("-c")
                .arg(
                    "import sys; f=open(sys.argv[1]); print('ready', flush=True); sys.stdin.read()",
                )
                .arg(f.fingerprint())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut line = String::new();
        BufReader::new(child.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "ready");
        assert!(f.reap().unwrap_err().to_string().contains("consumer"));
        assert!(f.fingerprint().exists());
        drop(child);
        let mut mapped = Child(Command::new("python3").arg("-c")
            .arg("import sys,mmap,os\nf=open(sys.argv[1]); m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ); f.close()\nfor fd in os.listdir('/proc/self/fd'):\n try:\n  if os.readlink('/proc/self/fd/'+fd)==sys.argv[1]: os.close(int(fd))\n except OSError: pass\nprint('ready',flush=True); sys.stdin.read()")
            .arg(f.fingerprint()).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap());
        line.clear();
        BufReader::new(mapped.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "ready");
        assert!(format!("{:#}", f.reap().unwrap_err()).contains("mapped consumer"));
        drop(mapped);
        let lock = File::open(f.target.join("debug/.cargo-lock")).unwrap();
        lock.lock().unwrap();
        assert!(
            f.reap()
                .unwrap_err()
                .to_string()
                .contains("Cargo locks are held")
        );
        lock.unlock().unwrap();
    }

    #[test]
    fn unverified_asides_and_sibling_names_are_retained() {
        if isolated("unverified_asides_and_sibling_names_are_retained") {
            return;
        }
        let mut f = Fixture::new(true);
        let inside = f.target.join(".kache-reaping-123-456");
        let sibling = f.target.with_file_name(".kache-reaping-unrelated");
        fs::create_dir(&inside).unwrap();
        fs::create_dir(&sibling).unwrap();
        fs::write(inside.join("payload"), "disposable").unwrap();
        fs::write(sibling.join("payload"), "keep").unwrap();
        assert!(
            f.reap()
                .unwrap_err()
                .to_string()
                .contains("reap aside retained")
        );
        assert!(f.fingerprint().exists());
        assert_eq!(
            fs::read_to_string(inside.join("payload")).unwrap(),
            "disposable"
        );
        assert_eq!(fs::read_to_string(sibling.join("payload")).unwrap(), "keep");
        assert!(f.workspace.join("target").is_dir());
        let id = f.store.list_adoptions().unwrap()[0].id;
        f.store.release_adoption(id).unwrap();
        assert!(f.reap().is_err());
        assert!(sibling.join("payload").exists());
    }

    #[test]
    fn mountinfo_rejects_submounts_but_accepts_aliases_and_decodes_paths() {
        let base = b"1 0 0:1 / / rw - tmpfs tmpfs rw\n";
        assert!(mounts_clear(Path::new("/target"), base).is_ok());
        let mut submount = base.to_vec();
        submount.extend_from_slice(b"2 1 0:2 / /target/sub rw - tmpfs tmpfs rw\n");
        assert!(mounts_clear(Path::new("/target"), &submount).is_err());
        for line in [
            "2 1 0:2 / /target rw - tmpfs tmpfs rw\n",
            "2 1 0:1 /target /alias rw - tmpfs tmpfs rw\n",
        ] {
            let mut text = base.to_vec();
            text.extend_from_slice(line.as_bytes());
            assert!(mounts_clear(Path::new("/target"), &text).is_ok());
        }
        let aliases = mount_aliases(
            Path::new("/target"),
            b"1 0 0:1 / / rw - tmpfs tmpfs rw\n2 1 0:1 /target /alias rw - tmpfs tmpfs rw\n",
        )
        .unwrap();
        assert!(aliases.contains(&PathBuf::from("/alias")));
        assert!(aliases.contains(&PathBuf::from("/target")));
        let fake_proc = tempfile::tempdir().unwrap();
        let fds = fake_proc.path().join("1234567/fd");
        fs::create_dir_all(&fds).unwrap();
        symlink("/alias/bin", fds.join("3")).unwrap();
        assert!(consumers_clear_in(fake_proc.path(), &aliases, &[]).is_err());
        assert_eq!(
            decoded(br"/space\040tab\011newline\012slash\134").unwrap(),
            Path::new("/space tab\tnewline\nslash\\")
        );
        assert!(decoded(br"/bad\057").is_err());
        assert!(mounts_clear(Path::new("/target"), b"invalid").is_err());
        assert!(under(
            Path::new("/target/a (deleted)"),
            Path::new("/target")
        ));
        assert!(!under(Path::new("/target-other/a"), Path::new("/target")));
        assert!(under(Path::new("/target (deleted)"), Path::new("/target")));
        assert!(under(
            Path::new("/target (deleted)"),
            Path::new("/target (deleted)")
        ));
    }

    #[test]
    fn fresh_state_start_times_rotate_bounded_adoption_batches() {
        let f = Fixture::new(true);
        for index in 1..5 {
            let path = f.target.with_file_name(format!("adoption-{index}"));
            fs::create_dir(&path).unwrap();
            f.store
                .adopt_external_target(&path, &f.config.external_target_roots)
                .unwrap();
        }
        let adoptions = f.store.list_adoptions().unwrap();
        assert_eq!(adoptions.len(), 5);
        let ids: Vec<_> = adoptions.iter().map(|adoption| adoption.id).collect();
        let batch = |state: &mut State| {
            let mut adoptions = adoptions.clone();
            state.rotate_adoptions(&mut adoptions, 4);
            adoptions
                .into_iter()
                .take(4)
                .map(|adoption| adoption.id)
                .collect::<Vec<_>>()
        };

        let start = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let batches: Vec<_> = (0..10)
            .map(|index| {
                let time = start + Duration::from_secs(index * 600);
                batch(&mut State::new_at(time))
            })
            .collect();
        let starts: HashSet<_> = batches.iter().map(|batch| batch[0]).collect();
        assert!(starts.len() > 1, "restart batches never rotated");
        let seen: HashSet<_> = batches.iter().flatten().copied().collect();
        assert_eq!(seen.len(), 5);

        let subsecond_starts: HashSet<_> = (0..10)
            .map(|nanos| {
                let time = start + Duration::from_nanos(nanos);
                batch(&mut State::new_at(time))[0]
            })
            .collect();
        assert!(subsecond_starts.len() > 1, "subsecond time had no effect");

        let mut state = State::new_at(start);
        let first = batch(&mut state);
        let second = batch(&mut state);
        let omitted = ids.iter().copied().find(|id| !first.contains(id)).unwrap();
        assert_eq!(second[0], omitted);
        assert_eq!(&second[1..], &first[..3]);
    }

    #[test]
    fn interval_and_pass_limit_rotate_adoptions_without_starvation() {
        if isolated("interval_and_pass_limit_rotate_adoptions_without_starvation") {
            return;
        }
        let mut f = Fixture::new(true);
        if !unit_prune::verified_shows_reads(&f.target).unwrap() {
            return;
        }
        let other = f.target.with_file_name("second");
        let fingerprint = other.join("debug/build/serde/0123456789abcdef/fingerprint/lib-serde");
        fs::create_dir_all(fingerprint.parent().unwrap()).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(f.fingerprint(), &fingerprint).unwrap();
        let old =
            filetime::FileTime::from_system_time(SystemTime::now() - Duration::from_secs(3600));
        filetime::set_file_times(&fingerprint, old, old).unwrap();
        for lock in [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"] {
            fs::write(other.join("debug").join(lock), "").unwrap();
        }
        f.store
            .adopt_external_target(&other, &f.config.external_target_roots)
            .unwrap();
        f.config.external_target_reap_max_per_pass = 1;
        assert!(super::run(&f.config, Trigger::Shutdown));
        let records = f.config.cache_dir.join("unit-watch-verified");
        assert_eq!(entries(&records).unwrap().len(), 1);
        assert!(!super::run(&f.config, Trigger::Shutdown));
        assert_eq!(entries(&records).unwrap().len(), 1);
        f.config.external_target_reap_interval_minutes = 0;
        assert!(super::run(&f.config, Trigger::Shutdown));
        assert_eq!(entries(&records).unwrap().len(), 2);
        assert!(f.fingerprint().exists());
        assert!(fingerprint.exists());
    }

    #[test]
    fn unreadable_processes_do_not_hide_readable_maps() {
        let temp = tempfile::tempdir().unwrap();
        let process = temp.path().join("1234567");
        fs::create_dir(&process).unwrap();
        fs::write(process.join("fd"), "not a readable descriptor directory").unwrap();
        fs::write(process.join("maps"), "mapped /backing/open\n").unwrap();
        assert!(consumers_clear_at(temp.path(), Path::new("/backing"), &[]).is_err());
        fs::write(process.join("maps"), "mapped /other/open\n").unwrap();
        assert!(consumers_clear_at(temp.path(), Path::new("/backing"), &[]).is_ok());
        for name in ["cwd", "exe"] {
            symlink("/backing/consumer", process.join(name)).unwrap();
            assert!(
                consumers_clear_at(temp.path(), Path::new("/backing"), &[]).is_err(),
                "{name}"
            );
            fs::remove_file(process.join(name)).unwrap();
        }
        fs::write(process.join("maps"), "mapped /back\\slash/open\n").unwrap();
        assert!(consumers_clear_at(temp.path(), Path::new("/back\\slash"), &[]).is_err());
    }

    #[test]
    fn non_owner_maintenance_observes_its_adopted_target() {
        if isolated("non_owner_maintenance_observes_its_adopted_target") {
            return;
        }
        let mut f = Fixture::new(true);
        if !unit_prune::verified_shows_reads(&f.target).unwrap() {
            return;
        }
        // SAFETY: geteuid has no preconditions.
        f.config.maintenance_owner = Some(unsafe { libc::geteuid() }.wrapping_add(1).to_string());
        crate::maintenance::run(&f.config, Trigger::Shutdown);
        let records = f.config.cache_dir.join("unit-watch-verified");
        assert_eq!(entries(&records).unwrap().len(), 1);
        assert!(f.fingerprint().exists());
    }

    #[test]
    fn disabled_or_invalid_configuration_keeps_contents() {
        let mut f = Fixture::new(true);
        f.config.external_target_reap = false;
        assert!(!super::run(&f.config, Trigger::Shutdown));
        f.config.external_target_reap = true;
        f.config.target_cleanup_config_valid = false;
        assert!(!super::run(&f.config, Trigger::Shutdown));
        assert!(f.fingerprint().exists());
    }

    #[test]
    fn bind_alias_does_not_prevent_cleanup() {
        if isolated("bind_alias_does_not_prevent_cleanup") {
            return;
        }
        let mut f = Fixture::new(true);
        fs::copy("/usr/bin/sleep", f.target.join("sleep")).unwrap();
        let alias = f.workspace.join("bound");
        fs::create_dir(&alias).unwrap();
        let initial = f.reap();
        let output = Command::new("mount")
            .arg("--bind")
            .arg(&f.target)
            .arg(&alias)
            .output()
            .unwrap();
        if !output.status.success() {
            eprintln!(
                "SKIP: private bind mount unavailable: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        std::thread::sleep(Duration::from_millis(1200));
        let consumer = running_binary(&alias.join("sleep"));
        let busy = f.reap();
        drop(consumer);
        let cleaned = f.reap();
        let unmounted = Command::new("umount").arg(&alias).status().unwrap();
        assert!(unmounted.success());
        assert_eq!(initial.unwrap(), None);
        assert!(busy.unwrap_err().to_string().contains("consumer"));
        assert!(cleaned.unwrap().is_some());
        assert!(f.workspace.join("target").is_dir());
        assert!(!f.fingerprint().exists());
    }

    #[test]
    fn unrelated_mount_change_does_not_restart_the_idle_window() {
        if isolated("unrelated_mount_change_does_not_restart_the_idle_window") {
            return;
        }
        let mut f = Fixture::new(true);
        let source = f.workspace.join("unrelated-source");
        let destination = f.workspace.join("unrelated-mount");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&destination).unwrap();
        assert_eq!(f.reap().unwrap(), None);
        std::thread::sleep(Duration::from_millis(1200));
        let output = Command::new("mount")
            .arg("--bind")
            .arg(&source)
            .arg(&destination)
            .output()
            .unwrap();
        if !output.status.success() {
            eprintln!(
                "SKIP: private bind mount unavailable: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let cleaned = f.reap();
        let unmounted = Command::new("umount").arg(&destination).status().unwrap();
        assert!(unmounted.success());
        assert!(cleaned.unwrap().is_some());
        assert!(!f.fingerprint().exists());
    }

    #[test]
    fn real_submount_in_private_namespace_is_kept() {
        if isolated("real_submount_in_private_namespace_is_kept") {
            return;
        }
        let mut f = Fixture::new(true);
        let mount = f.target.join("submount");
        fs::create_dir(&mount).unwrap();
        let output = Command::new("mount")
            .args(["-t", "tmpfs", "tmpfs"])
            .arg(&mount)
            .output()
            .unwrap();
        if !output.status.success() {
            eprintln!(
                "SKIP: private tmpfs mount unavailable: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let result = f.reap();
        assert!(
            Command::new("umount")
                .arg(&mount)
                .status()
                .unwrap()
                .success()
        );
        assert!(result.unwrap_err().to_string().contains("contains a mount"));
        assert!(f.fingerprint().exists());
    }
}
