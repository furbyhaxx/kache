//! Process-held lock that keeps target cleanup out of running Cargo commands.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MAX_HOLDER_BYTES: usize = 64;

/// Unlock explicitly before closing: a concurrent fork can briefly inherit
/// the descriptor, even though it closes on exec. A shared lease also leaves
/// a record naming its command, so cleanup can say what it waits for.
pub(crate) struct Lease {
    file: File,
    record: Option<PathBuf>,
}

impl Lease {
    fn new(file: File) -> Self {
        Self { file, record: None }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(record) = &self.record {
            let _ = std::fs::remove_file(record);
        }
        let _ = self.file.unlock();
    }
}

/// A running command that holds a shared lease, from its record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Holder {
    pub(crate) pid: u32,
    /// What the command is, such as `cargo run` or a test binary's name.
    pub(crate) what: String,
    /// When it took the lease, in seconds since the epoch.
    pub(crate) since: u64,
}

/// The exclusive lease cleanup holds. Recorded reservations remove their
/// diagnostic before the lock goes, so they never take the next holder's.
pub(crate) struct Reservation {
    holder: Option<PathBuf>,
    _lease: Lease,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if let Some(holder) = &self.holder {
            let _ = std::fs::remove_file(holder);
        }
    }
}

fn open(cache_dir: &Path) -> io::Result<File> {
    std::fs::create_dir_all(cache_dir)?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(cache_dir.join("target-use.lock"))
}

fn holder_record(cache_dir: &Path) -> PathBuf {
    cache_dir.join("target-use.holder")
}

/// One file per shared lease, named by its process and the time it was taken.
fn holders_dir(cache_dir: &Path) -> PathBuf {
    cache_dir.join("target-use.holders")
}

fn current_boot_id() -> Option<&'static str> {
    static BOOT_ID: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    BOOT_ID
        .get_or_init(|| {
            #[cfg(target_os = "linux")]
            {
                std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            }
            #[cfg(not(target_os = "linux"))]
            {
                None
            }
        })
        .as_deref()
}

fn record_holder(cache_dir: &Path, what: &str) -> Option<PathBuf> {
    let dir = holders_dir(cache_dir);
    std::fs::create_dir_all(&dir).ok()?;
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let pid = std::process::id();
    let record = dir.join(format!("{pid}-{}", since.as_nanos()));
    // A tab cannot appear in the time or boot id, so `what` keeps any characters.
    let payload = match current_boot_id() {
        Some(boot_id) => format!("{}\tboot:{boot_id}\t{what}", since.as_secs()),
        None => format!("{}\t{what}", since.as_secs()),
    };
    std::fs::write(&record, payload).ok()?;
    Some(record)
}

fn parse_holder_with_boot(name: &str, text: &str) -> Option<(Holder, Option<String>)> {
    let pid = name.split('-').next()?.parse().ok()?;
    let (since, rest) = text.split_once('\t')?;
    let since = since.parse().ok()?;
    if let Some(after_prefix) = rest.strip_prefix("boot:")
        && let Some((boot_id, what)) = after_prefix.split_once('\t')
    {
        return Some((
            Holder {
                pid,
                what: what.trim().to_owned(),
                since,
            },
            Some(boot_id.to_owned()),
        ));
    }
    Some((
        Holder {
            pid,
            what: rest.trim().to_owned(),
            since,
        },
        None,
    ))
}

#[cfg(test)]
fn parse_holder(name: &str, text: &str) -> Option<Holder> {
    parse_holder_with_boot(name, text).map(|(holder, _)| holder)
}

/// Directory for a target-scoped lease under `lease_root`, isolating unrelated builds.
pub(crate) fn target_scope(lease_root: &Path, target_key: &str) -> PathBuf {
    let digest = blake3::hash(target_key.as_bytes()).to_hex();
    lease_root.join(digest.as_str())
}

/// The commands holding shared leases now, oldest first. A record left by a
/// process that is gone or from a previous boot is removed.
pub(crate) fn holders(cache_dir: &Path) -> Vec<Holder> {
    let Ok(entries) = std::fs::read_dir(holders_dir(cache_dir)) else {
        return Vec::new();
    };
    let boot_id = current_boot_id();
    let mut holders = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some((holder, recorded_boot)) = std::fs::read_to_string(entry.path())
            .ok()
            .and_then(|text| parse_holder_with_boot(&name, &text))
        else {
            continue;
        };
        let boot_matches = match (boot_id, recorded_boot.as_deref()) {
            (Some(now_boot), Some(rec_boot)) => now_boot == rec_boot,
            _ => true,
        };
        if boot_matches && crate::daemon::process_is_alive(holder.pid) {
            holders.push(holder);
        } else {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    holders.sort_by_key(|holder| (holder.since, holder.pid));
    holders
}

/// Who keeps cleanup from deleting now: `None` when nothing does, otherwise
/// the commands holding shared leases (empty when none left a record, such
/// as another cleanup or an older Kache). The probe takes the lock for an
/// instant and records nothing.
pub(crate) fn blockers(cache_dir: &Path) -> Option<Vec<Holder>> {
    let file = open(cache_dir).ok()?;
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            None
        }
        Err(_) => Some(holders(cache_dir)),
    }
}

/// Read-only blocker probe that never creates lock files or removes stale records.
/// Used by `--dry-run` previews and status queries.
pub(crate) fn blockers_readonly(cache_dir: &Path) -> Option<Vec<Holder>> {
    let lock_path = cache_dir.join("target-use.lock");
    let file = OpenOptions::new().read(true).open(&lock_path).ok()?;
    match file.try_lock() {
        Ok(()) => {
            let _ = file.unlock();
            None
        }
        Err(_) => {
            let boot_id = current_boot_id();
            let mut found = Vec::new();
            if let Ok(entries) = std::fs::read_dir(holders_dir(cache_dir)) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let Some((holder, recorded_boot)) = std::fs::read_to_string(entry.path())
                        .ok()
                        .and_then(|text| parse_holder_with_boot(&name, &text))
                    else {
                        continue;
                    };
                    let boot_matches = match (boot_id, recorded_boot.as_deref()) {
                        (Some(now_boot), Some(rec_boot)) => now_boot == rec_boot,
                        _ => true,
                    };
                    if boot_matches && crate::daemon::process_is_alive(holder.pid) {
                        found.push(holder);
                    }
                }
            }
            found.sort_by_key(|h| (h.since, h.pid));
            Some(found)
        }
    }
}

/// Hold while Cargo or a target runner may still use build output. While
/// cleanup holds the lock, `notice` gets one line saying so before the wait.
/// `what` names the command to a cleanup that has to skip targets for it.
pub(crate) fn shared(cache_dir: &Path, what: &str, notice: &mut dyn Write) -> io::Result<Lease> {
    let file = open(cache_dir)?;
    match file.try_lock_shared() {
        Ok(()) => {}
        // One write, so the line stays whole beside other processes' output.
        Err(TryLockError::WouldBlock) => {
            let _ = notice.write_all(waiting(cache_dir).as_bytes());
            file.lock_shared()?;
        }
        Err(TryLockError::Error(error)) => return Err(error),
    }
    let mut lease = Lease::new(file);
    lease.record = record_holder(cache_dir, what);
    Ok(lease)
}

/// [`shared`] for a command started with `args`. The line goes to stderr
/// unless a `-q` or `--quiet` before any `--` asked Cargo to be quiet: Cargo
/// then hides its own lock waits, and passes a test binary `--quiet`.
pub(crate) fn shared_for<'a>(
    cache_dir: &Path,
    what: &str,
    args: impl IntoIterator<Item = &'a OsStr>,
) -> io::Result<Lease> {
    if quiet(args) {
        shared(cache_dir, what, &mut io::sink())
    } else {
        shared(cache_dir, what, &mut io::stderr())
    }
}

fn quiet<'a>(args: impl IntoIterator<Item = &'a OsStr>) -> bool {
    args.into_iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "-q" || arg == "--quiet")
}

/// Holder diagnostics can outlive the process that recorded them.
fn waiting(cache_dir: &Path) -> String {
    let pid = (|| {
        let path = holder_record(cache_dir);
        if !std::fs::metadata(&path).ok()?.is_file() {
            return None;
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // The path can become a FIFO after the type check.
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options.open(path).ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut text = String::new();
        file.take((MAX_HOLDER_BYTES + 1) as u64)
            .read_to_string(&mut text)
            .ok()?;
        if text.len() > MAX_HOLDER_BYTES {
            return None;
        }
        text.trim().parse::<u32>().ok()
    })();
    match pid {
        Some(pid) => format!(
            "kache: waiting for target cleanup to finish (last recorded cleanup pid {pid})\n"
        ),
        None => "kache: waiting for target cleanup to finish\n".to_owned(),
    }
}

/// Reserve deletion without waiting for a running command, recording its holder.
pub(crate) fn try_exclusive(cache_dir: &Path) -> io::Result<Option<Reservation>> {
    let Some(mut reservation) = try_exclusive_unrecorded(cache_dir)? else {
        return Ok(None);
    };
    let holder = holder_record(cache_dir);
    let _ = std::fs::write(&holder, std::process::id().to_string());
    reservation.holder = Some(holder);
    Ok(Some(reservation))
}

/// Exclude global cleanup while allowing users of unrelated managed targets.
#[cfg(target_os = "linux")]
pub(crate) fn try_shared_reservation(cache_dir: &Path) -> io::Result<Option<Reservation>> {
    let file = open(cache_dir)?;
    match file.try_lock_shared() {
        Ok(()) => Ok(Some(Reservation {
            holder: None,
            _lease: Lease::new(file),
        })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// Reserve without creating or removing a holder diagnostic; an old one may remain.
pub(crate) fn try_exclusive_unrecorded(cache_dir: &Path) -> io::Result<Option<Reservation>> {
    let file = open(cache_dir)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(Reservation {
            holder: None,
            _lease: Lease::new(file),
        })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Hands each write to the test as it happens.
    struct Said(std::sync::mpsc::Sender<Vec<u8>>);

    impl Write for Said {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let _ = self.0.send(bytes.to_vec());
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn naming(pid: u32) -> String {
        format!("kache: waiting for target cleanup to finish (last recorded cleanup pid {pid})\n")
    }

    #[test]
    fn a_shared_lease_names_its_command_until_it_ends() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(blockers(dir.path()), None);
        let run = shared(dir.path(), "cargo run", &mut io::sink()).unwrap();
        let named = holders(dir.path());
        assert_eq!(named.len(), 1);
        assert_eq!(
            (named[0].pid, named[0].what.as_str()),
            (std::process::id(), "cargo run")
        );
        assert_eq!(blockers(dir.path()), Some(named));
        drop(run);
        assert!(holders(dir.path()).is_empty());
        assert_eq!(blockers(dir.path()), None);
        // The probe leaves no record of its own behind.
        assert!(try_exclusive(dir.path()).unwrap().is_some());
    }

    #[test]
    fn an_unrecorded_reservation_leaves_the_holder_path_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let holder = holder_record(dir.path());
        let reservation = try_exclusive_unrecorded(dir.path()).unwrap().unwrap();
        assert!(!holder.exists());
        assert!(try_exclusive(dir.path()).unwrap().is_none());
        drop(reservation);
        assert!(!holder.exists());

        std::fs::write(&holder, "existing diagnostic").unwrap();
        let reservation = try_exclusive_unrecorded(dir.path()).unwrap().unwrap();
        assert_eq!(
            std::fs::read_to_string(&holder).unwrap(),
            "existing diagnostic"
        );
        drop(reservation);
        assert_eq!(
            std::fs::read_to_string(&holder).unwrap(),
            "existing diagnostic"
        );

        let reservation = try_exclusive(dir.path()).unwrap().unwrap();
        assert_eq!(waiting(dir.path()), naming(std::process::id()));
        drop(reservation);
        assert!(!holder.exists());
    }

    #[test]
    fn an_unrecorded_reservation_does_not_claim_a_stale_pid_is_the_holder() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(holder_record(dir.path()), "42").unwrap();
        let _reservation = try_exclusive_unrecorded(dir.path()).unwrap().unwrap();
        assert_eq!(
            waiting(dir.path()),
            "kache: waiting for target cleanup to finish (last recorded cleanup pid 42)\n"
        );
    }

    #[test]
    fn a_record_left_by_a_gone_process_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let records = holders_dir(dir.path());
        std::fs::create_dir_all(&records).unwrap();
        // PID 1 never names a lease holder, and garbage parses as nothing.
        std::fs::write(records.join("1-5"), "5\tcargo run").unwrap();
        std::fs::write(records.join("garbage"), "no tab").unwrap();
        assert!(holders(dir.path()).is_empty());
        assert!(!records.join("1-5").exists());
        assert_eq!(
            parse_holder("42-9", "17\tcargo test --all"),
            Some(Holder {
                pid: 42,
                what: "cargo test --all".to_owned(),
                since: 17
            })
        );
        assert_eq!(parse_holder("x-9", "17\tcargo"), None);
    }

    #[test]
    fn a_running_command_blocks_cleanup_until_it_exits() {
        let dir = tempfile::tempdir().unwrap();
        let first = shared(dir.path(), "cargo build", &mut io::sink()).unwrap();
        let second = shared(dir.path(), "cargo build", &mut io::sink()).unwrap();
        assert!(try_exclusive(dir.path()).unwrap().is_none());
        drop(first);
        assert!(try_exclusive(dir.path()).unwrap().is_none());
        drop(second);
        assert!(try_exclusive(dir.path()).unwrap().is_some());
    }

    #[test]
    fn a_command_says_it_waits_for_cleanup_then_runs_once_cleanup_ends() {
        let dir = tempfile::tempdir().unwrap();
        let cleanup = try_exclusive(dir.path()).unwrap().unwrap();
        let (said, heard) = std::sync::mpsc::channel();
        let cache = dir.path().to_path_buf();
        let command =
            std::thread::spawn(move || shared(&cache, "cargo build", &mut Said(said)).unwrap());
        let line = heard
            .recv_timeout(Duration::from_secs(10))
            .expect("the command never said it was waiting");
        assert_eq!(String::from_utf8(line).unwrap(), naming(std::process::id()));
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !command.is_finished(),
            "the command started while cleanup held the lock"
        );
        drop(cleanup);
        let lease = command.join().unwrap();
        assert!(
            try_exclusive(dir.path()).unwrap().is_none(),
            "the command runs without its lease"
        );
        drop(lease);
        assert!(heard.try_recv().is_err(), "more than one line");
    }

    #[test]
    fn a_command_takes_a_free_lock_without_a_word() {
        let dir = tempfile::tempdir().unwrap();
        let mut said = Vec::new();
        let first = shared(dir.path(), "cargo build", &mut said).unwrap();
        let second = shared(dir.path(), "cargo build", &mut said).unwrap();
        assert!(said.is_empty(), "{}", String::from_utf8_lossy(&said));
        drop((first, second));
    }

    #[test]
    fn the_wait_names_the_cleanup_process_only_while_it_holds_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let anonymous = "kache: waiting for target cleanup to finish\n";
        assert_eq!(waiting(dir.path()), anonymous);
        let cleanup = try_exclusive(dir.path()).unwrap().unwrap();
        assert_eq!(waiting(dir.path()), naming(std::process::id()));
        drop(cleanup);
        assert_eq!(waiting(dir.path()), anonymous);
        std::fs::write(holder_record(dir.path()), "not a pid").unwrap();
        assert_eq!(waiting(dir.path()), anonymous);
        std::fs::write(holder_record(dir.path()), "  123\n").unwrap();
        assert_eq!(waiting(dir.path()), naming(123));
        std::fs::write(holder_record(dir.path()), "0".repeat(65)).unwrap();
        assert_eq!(waiting(dir.path()), anonymous);
        std::fs::remove_file(holder_record(dir.path())).unwrap();
        std::fs::create_dir(holder_record(dir.path())).unwrap();
        assert_eq!(waiting(dir.path()), anonymous);
    }

    #[test]
    fn target_scoped_leases_isolate_unrelated_targets() {
        let root = tempfile::tempdir().unwrap();
        let scope_a = target_scope(root.path(), "owner/repo/branch-a");
        let scope_b = target_scope(root.path(), "owner/repo/branch-b");
        assert_ne!(scope_a, scope_b);

        let lease_a = shared(&scope_a, "cargo test", &mut io::sink()).unwrap();
        assert!(try_exclusive(&scope_a).unwrap().is_none());
        assert!(blockers_readonly(&scope_a).is_some());
        // Unrelated target B is not blocked and readonly probe creates no files.
        assert!(blockers_readonly(&scope_b).is_none());
        assert!(!scope_b.exists());
        assert!(try_exclusive(&scope_b).unwrap().is_some());

        drop(lease_a);
        assert!(blockers_readonly(&scope_a).is_none());
        assert!(try_exclusive(&scope_a).unwrap().is_some());
    }

    #[test]
    fn stale_boot_id_record_is_rejected_even_for_live_pid() {
        if current_boot_id().is_none() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let hdir = holders_dir(dir.path());
        std::fs::create_dir_all(&hdir).unwrap();
        let stale = hdir.join(format!("{}-1", std::process::id()));
        std::fs::write(
            &stale,
            "100\tboot:00000000-0000-0000-0000-000000000000\tcargo build",
        )
        .unwrap();
        assert!(holders(dir.path()).is_empty());
        assert!(!stale.exists());
    }

    #[test]
    fn quiet_cargo_hides_the_wait() {
        let is_quiet = |args: &[&str]| quiet(args.iter().map(OsStr::new));
        assert!(!is_quiet(&["build"]));
        assert!(is_quiet(&["build", "-q"]));
        assert!(is_quiet(&["--quiet", "test"]));
        // What follows `--` belongs to the program Cargo runs.
        assert!(!is_quiet(&["run", "--", "-q"]));
    }

    #[cfg(unix)]
    #[test]
    fn closing_a_lease_releases_an_inherited_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let lease = shared(dir.path(), "cargo build", &mut io::sink()).unwrap();
        let inherited = lease.file.try_clone().unwrap();
        drop(lease);
        assert!(try_exclusive(dir.path()).unwrap().is_some());
        drop(inherited);
    }
}
