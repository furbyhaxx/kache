//! Find Cargo targets in the Git worktrees of repositories kache knows.
//!
//! This runs during quiet daemon maintenance, at most hourly, never in a
//! compiler wrapper or a command. Every tracked target's workspace
//! leads to its repository, and from there to the other repositories in the
//! same folders. Git lists each repository's worktrees and, in each, the
//! directories it ignores; every ignored `target/` Cargo has tagged is
//! recorded. Explicit repository roots also supply worktrees for external
//! inventory without tracking their targets. Ignored target symlinks under
//! configured external roots are recorded separately as untrusted observations.
//! Discovery does not claim completeness of source roots or aliases, or authorize cleanup.

use crate::config::Config;
use crate::maintenance::{Trigger, is_quiet, unix_now_secs};
use crate::store::Store;
use anyhow::Result;
#[cfg(target_os = "linux")]
use std::collections::VecDeque;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const GIT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_INVENTORY_BYTES: u64 = 1 << 20;
const MAX_GIT_METADATA_BYTES: u64 = 1 << 16;
/// How long Git may take to list one worktree's ignored directories.
const LISTING_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LISTING_BYTES: u64 = 4 << 20;
/// External workspace candidates one discovery pass may inspect.
const MAX_EXTERNAL_RECORDS: usize = 8;
/// Source roots one discovery pass may probe for external inventory.
const MAX_EXTERNAL_SOURCES: usize = 16;
/// Configured repository roots and directory entries inspected per pass.
const MAX_REPOSITORY_ROOTS: usize = 16;
const MAX_REPOSITORY_ENTRIES_PER_ROOT: usize = 32;
#[cfg(target_os = "linux")]
const MAX_PENDING_CONFIGURED_REPOSITORIES: usize = 32;
#[cfg(target_os = "linux")]
const MAX_CONFIGURED_EXPIRED_ATTEMPTS: u8 = 3;
/// Repositories one discovery pass may ask Git about.
const DISCOVERY_STEPS: usize = 2_000;
/// How long one discovery pass may spend.
const DISCOVERY_TIME: Duration = Duration::from_secs(20);
/// How long what a pass found counts as current.
const FRESH_FOR: Duration = Duration::from_secs(3600);
/// Holds the Unix time discovery last ran, so a restarted daemon keeps the
/// hourly pace. A new install or an upgrade has none, and discovers at its
/// first quiet check.
const LAST_RUN_FILE: &str = "target-discovery.last";

/// When this process last ran discovery, for a volume too full to keep
/// [`LAST_RUN_FILE`]: `0` before the first run.
static LAST_RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(not(target_os = "linux"))]
static REPOSITORY_TURN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[derive(Clone, Copy)]
struct ExternalRoots<'a> {
    targets: &'a [PathBuf],
    repositories: &'a [PathBuf],
}

/// Whether a run last at `last` (Unix seconds, `0` for never) is stale at
/// `now`. A clock set back behind it does not stop discovery.
fn stale(last: u64, now: u64) -> bool {
    last == 0 || now < last || now - last >= FRESH_FOR.as_secs()
}

/// Whether to discover now: a periodic check (never the shutdown pass) on a
/// quiet machine, when both the recorded and the remembered last run are
/// stale.
fn due(periodic: bool, quiet: bool, recorded: u64, remembered: u64, now: u64) -> bool {
    periodic && quiet && stale(recorded, now) && stale(remembered, now)
}

/// The maintenance step: on a quiet machine, discover when the last run is
/// an hour old or there is none, and record when. `true` when it ran, so the
/// pass leaves its other walks for the next check.
pub(crate) fn run(config: &Config, trigger: Trigger<'_>) -> bool {
    let now = unix_now_secs();
    let record = config.cache_dir.join(LAST_RUN_FILE);
    let recorded = std::fs::read_to_string(&record)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0);
    let remembered = LAST_RUN.load(std::sync::atomic::Ordering::Relaxed);
    let periodic = matches!(trigger, Trigger::Periodic(_));
    let quiet = is_quiet(
        crate::scheduler::permits_in_use(&config.cache_dir),
        trigger.idle_for(),
    );
    if !due(periodic, quiet, recorded, remembered, now) {
        return false;
    }
    // Recorded before the pass, so a pass that fails waits an hour too.
    LAST_RUN.store(now, std::sync::atomic::Ordering::Relaxed);
    if let Err(error) = crate::atomic::atomic_replace(&record, now.to_string().as_bytes()) {
        tracing::warn!("cannot record the target discovery time: {error:#}");
    }
    let roots = ExternalRoots {
        targets: &config.external_target_roots,
        repositories: &config.external_repository_roots,
    };
    match Store::open(config).and_then(|store| discover(&store, roots, DISCOVERY_TIME, now)) {
        Ok(0) => {}
        Ok(found) => tracing::info!("found {found} target directories in Git worktrees"),
        Err(error) => tracing::warn!("target discovery failed: {error:#}"),
    }
    true
}

#[derive(Debug, PartialEq, Eq)]
struct Worktree {
    path: PathBuf,
    bare: bool,
    locked: bool,
    prunable: bool,
}

fn push_worktree(trees: &mut Vec<Worktree>, current: Option<(Worktree, bool, bool)>) {
    if let Some((tree, zero_head, branch)) = current
        && (!cfg!(target_os = "linux") || !zero_head || branch)
    {
        trees.push(tree);
    }
}

/// Parse Git's NUL-delimited porcelain records. An unknown attribute does not
/// change the meaning of the attributes used for cleanup decisions.
fn parse_worktrees(bytes: &[u8]) -> Vec<Worktree> {
    let mut trees = Vec::new();
    let mut current: Option<(Worktree, bool, bool)> = None;
    for field in bytes.split(|byte| *byte == 0) {
        if field.is_empty() {
            push_worktree(&mut trees, current.take());
            continue;
        }
        if let Some(path) = field.strip_prefix(b"worktree ") {
            push_worktree(&mut trees, current.take());
            #[cfg(unix)]
            let path = {
                use std::os::unix::ffi::OsStringExt;
                Some(PathBuf::from(std::ffi::OsString::from_vec(path.to_vec())))
            };
            #[cfg(not(unix))]
            let path = String::from_utf8(path.to_vec()).ok().map(PathBuf::from);
            current = path.map(|path| {
                (
                    Worktree {
                        path,
                        bare: false,
                        locked: false,
                        prunable: false,
                    },
                    false,
                    false,
                )
            });
        } else if let Some((tree, zero_head, branch)) = current.as_mut() {
            tree.bare |= field == b"bare";
            tree.locked |= field == b"locked" || field.starts_with(b"locked ");
            tree.prunable |= field == b"prunable" || field.starts_with(b"prunable ");
            // An unreadable HEAD can be all zero even when Git exits successfully.
            *zero_head |= field
                .strip_prefix(b"HEAD ")
                .is_some_and(|hash| !hash.is_empty() && hash.iter().all(|byte| *byte == b'0'));
            *branch |= field.starts_with(b"branch ");
        }
    }
    push_worktree(&mut trees, current);
    trees
}

/// `git -C dir <args>`'s output, or `None` if Git fails, outruns `timeout`
/// or `deadline`, or writes `max_bytes` or more. The repository's own
/// filesystem monitor is switched off: discovery reads repositories no build
/// ran in, and a configured `core.fsmonitor` is a program Git would run.
fn git_output(
    dir: &Path,
    args: &[&str],
    timeout: Duration,
    deadline: Instant,
    max_bytes: u64,
) -> Option<Vec<u8>> {
    let timeout = timeout.min(deadline.checked_duration_since(Instant::now())?);
    let mut child = Command::new("git")
        .args(["-c", "core.fsmonitor=false", "-C"])
        .arg(dir)
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let reader = match std::thread::Builder::new()
        .name("kache-git-discovery".into())
        .spawn(move || {
            let mut bytes = Vec::new();
            stdout.take(max_bytes).read_to_end(&mut bytes).ok()?;
            Some(bytes)
        }) {
        Ok(reader) => reader,
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    };
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if deadline.checked_duration_since(Instant::now()).is_none() {
                    break None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break None,
        }
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let bytes = reader.join().ok().flatten()?;
    if !status?.success() || bytes.len() as u64 == max_bytes {
        return None;
    }
    Some(bytes)
}

fn inventory(
    workspace: &Path,
    deadline: Instant,
    homes: &[PathBuf],
) -> Option<(Vec<Worktree>, bool)> {
    let bytes = git_output(
        workspace,
        &["worktree", "list", "--porcelain", "-z"],
        GIT_TIMEOUT,
        deadline,
        MAX_INVENTORY_BYTES,
    )?;
    let mut complete = true;
    let trees = parse_worktrees(&bytes)
        .into_iter()
        .filter_map(|mut tree| match tree.path.canonicalize() {
            Ok(path) => {
                tree.path = path;
                Some(tree)
            }
            Err(_) => {
                if readable(&tree, homes) {
                    complete = false;
                }
                None
            }
        })
        .collect();
    Some((trees, complete && Instant::now() < deadline))
}

/// Where `seed` sits in its own worktree, relative to that worktree's root:
/// the nearest of its ancestors among `roots`.
fn seed_suffix(seed: &Path, roots: &HashSet<&Path>) -> Option<PathBuf> {
    let root = seed.ancestors().find(|dir| roots.contains(dir))?;
    seed.strip_prefix(root).ok().map(Path::to_path_buf)
}

/// The roots of `trees`, for [`seed_suffix`].
fn roots_of(trees: &[Worktree]) -> HashSet<&Path> {
    trees.iter().map(|tree| tree.path.as_path()).collect()
}

/// The workspaces at `suffix` in each of `trees` that has one.
fn workspaces_at<'a>(
    suffix: &'a Path,
    trees: &'a [&'a Worktree],
) -> impl Iterator<Item = PathBuf> + 'a {
    trees
        .iter()
        // `join("")` would add a trailing separator to the worktree's root.
        .map(move |tree| {
            if suffix.as_os_str().is_empty() {
                tree.path.clone()
            } else {
                tree.path.join(suffix)
            }
        })
        .filter(|workspace| {
            std::fs::symlink_metadata(workspace).is_ok_and(|meta| meta.file_type().is_dir())
                && workspace.join("Cargo.toml").is_file()
        })
}

/// Whether discovery may read `tree`: available to Git, and not shielded.
fn readable(tree: &Worktree, homes: &[PathBuf]) -> bool {
    !tree.bare && !tree.locked && !tree.prunable && !shielded(&tree.path, homes)
}

/// Map the source workspace's path relative to its Git worktree into each
/// sibling. A repository may contain more than one Cargo workspace.
#[cfg(test)]
fn sibling_workspaces(seed: &Path, trees: &[Worktree]) -> Vec<PathBuf> {
    let available: Vec<_> = trees.iter().filter(|tree| readable(tree, &[])).collect();
    seed_suffix(seed, &roots_of(trees))
        .map(|suffix| workspaces_at(&suffix, &available).collect())
        .unwrap_or_default()
}

/// The `target/` directories among a worktree's ignored ones, as Git lists
/// them with `ls-files --others --ignored --directory`: paths relative to
/// the worktree, NUL-separated, a directory with a trailing slash. Git does
/// not descend into an ignored directory, so a target inside another one
/// (`node_modules/…/target`, `target/package/…/target`) is not listed.
fn ignored_target_dirs(worktree: &Path, listing: &[u8]) -> Vec<PathBuf> {
    listing
        .split(|byte| *byte == 0)
        .filter_map(|entry| entry.strip_suffix(b"/"))
        .filter(|dir| *dir == b"target" || dir.ends_with(b"/target"))
        .filter_map(|dir| std::str::from_utf8(dir).ok())
        .map(|dir| worktree.join(dir))
        .collect()
}

#[derive(Default)]
struct TargetListing {
    targets: Vec<(PathBuf, PathBuf)>,
    links: Vec<PathBuf>,
    sources: Vec<PathBuf>,
    complete: bool,
}

/// Cargo-tagged ignored directories and, when requested, ignored target links.
fn targets_in_worktree(worktree: &Path, deadline: Instant, include_links: bool) -> TargetListing {
    let Some(listing) = git_output(
        worktree,
        &[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
        ],
        LISTING_TIMEOUT,
        deadline,
        MAX_LISTING_BYTES,
    ) else {
        return TargetListing::default();
    };
    let dirs = ignored_target_dirs(worktree, &listing);
    let sources = if include_links {
        dirs.iter()
            .filter_map(|target| target.parent().map(Path::to_path_buf))
            .collect()
    } else {
        Vec::new()
    };
    let targets = dirs
        .into_iter()
        .filter(|target| crate::machine::cargo_tagged(target))
        .filter_map(|target| Some((target.clone(), target.parent()?.to_path_buf())))
        .collect();
    let links = if include_links {
        listing
            .split(|byte| *byte == 0)
            .filter(|entry| *entry == b"target" || entry.ends_with(b"/target"))
            .take_while(|_| Instant::now() < deadline)
            .filter_map(|entry| std::str::from_utf8(entry).ok())
            .map(|entry| worktree.join(entry))
            .filter(|target| {
                std::fs::symlink_metadata(target).is_ok_and(|meta| meta.file_type().is_symlink())
            })
            .filter_map(|target| target.parent().map(Path::to_path_buf))
            .collect()
    } else {
        Vec::new()
    };
    TargetListing {
        targets,
        links,
        sources,
        complete: Instant::now() < deadline,
    }
}

/// Places discovery never reads: the filesystem root, the home folder
/// itself (a dotfiles repository there would be listed whole), and folders
/// macOS asks the user about before an app reads them. Discovery neither
/// lists them, nor asks Git about them, nor crawls them. `homes` is the home
/// folder as spelled and as resolved, so a symlinked home is still matched.
fn shielded(dir: &Path, homes: &[PathBuf]) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;

        if homes.iter().any(|home| {
            dir.strip_prefix(home)
                .ok()
                .and_then(|relative| relative.components().next())
                .is_some_and(|part| part.as_os_str().as_bytes().starts_with(b"."))
        }) {
            return true;
        }
    }
    const PROTECTED: [&str; 9] = [
        "Desktop",
        "Documents",
        "Downloads",
        "Library",
        "Pictures",
        "Music",
        "Movies",
        "Applications",
        "Public",
    ];
    dir.parent().is_none()
        || homes.iter().any(|home| {
            dir == home
                || PROTECTED
                    .iter()
                    .any(|name| dir.starts_with(home.join(name)))
        })
}

#[cfg(target_os = "linux")]
struct MountRecord {
    id: u64,
    device: Vec<u8>,
    root: Option<PathBuf>,
    point: PathBuf,
}

#[cfg(target_os = "linux")]
fn mount_path(field: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;

    let mut decoded = Vec::with_capacity(field.len());
    let mut bytes = field.iter().copied();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        decoded.push(match [bytes.next()?, bytes.next()?, bytes.next()?] {
            [b'0', b'1', b'1'] => b'\t',
            [b'0', b'1', b'2'] => b'\n',
            [b'0', b'4', b'0'] => b' ',
            [b'1', b'3', b'4'] => b'\\',
            _ => return None,
        });
    }
    let path = PathBuf::from(std::ffi::OsString::from_vec(decoded));
    (path.is_absolute()
        && !path
            .components()
            .any(|component| component == std::path::Component::ParentDir))
    .then_some(path)
}

#[cfg(target_os = "linux")]
fn mount_records() -> Option<Vec<MountRecord>> {
    let mut input = Vec::new();
    std::fs::File::open("/proc/self/mountinfo")
        .ok()?
        .take((4 << 20) + 1)
        .read_to_end(&mut input)
        .ok()?;
    if input.len() > 4 << 20 {
        return None;
    }
    input
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let mut fields = line.split(|byte| *byte == b' ');
            let id = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
            fields.next()?;
            let device = fields.next()?.to_vec();
            let root = mount_path(fields.next()?);
            let point = mount_path(fields.next()?)?;
            Some(MountRecord {
                id,
                device,
                root,
                point,
            })
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn mount_is_safe(file: &std::fs::File, homes: &[PathBuf]) -> Option<bool> {
    use std::os::fd::AsRawFd;

    let fd = file.as_raw_fd();
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).ok()?;
    let id: u64 = info
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())?;
    let path = std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()?;
    let records = mount_records()?;
    let mount = records.iter().find(|record| record.id == id)?;
    let root = mount.root.as_ref()?;
    let source = root.join(path.strip_prefix(&mount.point).ok()?);
    let mut aliases = Vec::new();
    let mut source_known = root == Path::new("/");
    for record in &records {
        if record.device != mount.device {
            continue;
        }
        let peer_root = record.root.as_ref()?;
        let Ok(suffix) = source.strip_prefix(peer_root) else {
            continue;
        };
        source_known |= record.id != mount.id && root != peer_root && root.starts_with(peer_root);
        aliases.push(record.point.join(suffix));
    }
    if !source_known {
        return None;
    }
    for alias in aliases {
        if shielded(&alias, homes) || homes.iter().any(|home| home.starts_with(&alias)) {
            return Some(false);
        }
        if records
            .iter()
            .any(|record| record.point != alias && record.point.starts_with(&alias))
        {
            return None;
        }
    }
    Some(true)
}

#[cfg(target_os = "linux")]
fn warn_mount_unknown() {
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| tracing::warn!("cannot verify discovery mount ancestry; skipping root"));
}

#[cfg(target_os = "linux")]
struct MountApproval {
    observer: kache_fs::MountChangeObserver,
    safe: bool,
}

#[cfg(target_os = "linux")]
fn verified_mounts(file: &std::fs::File, homes: &[PathBuf], mounts: &mut MountApproval) -> bool {
    use kache_fs::MountChange::{Invalidated, Unchanged};

    match mounts.observer.check() {
        Ok(Unchanged) => mounts.safe,
        Ok(Invalidated) => {
            mounts.safe = false;
            if mounts.observer.acknowledge().is_err() {
                warn_mount_unknown();
                return false;
            }
            let safe = match mount_is_safe(file, homes) {
                Some(safe) => safe,
                None => {
                    warn_mount_unknown();
                    return false;
                }
            };
            if !matches!(mounts.observer.check(), Ok(Unchanged)) {
                warn_mount_unknown();
                return false;
            }
            mounts.safe = safe;
            safe
        }
        Err(_) => {
            mounts.safe = false;
            warn_mount_unknown();
            false
        }
    }
}

struct ApprovedDirectory {
    path: PathBuf,
    #[cfg(target_os = "linux")]
    file: std::fs::File,
    #[cfg(target_os = "linux")]
    identity: kache_fs::InodeId,
    #[cfg(target_os = "linux")]
    homes: Vec<PathBuf>,
    #[cfg(target_os = "linux")]
    mounts: std::sync::Mutex<MountApproval>,
}

impl ApprovedDirectory {
    fn access_path(&self) -> PathBuf {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;

            PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.path.clone()
        }
    }

    fn command_path(&self) -> PathBuf {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;

            // Git cannot use /proc/self/fd because this descriptor closes on exec.
            PathBuf::from(format!(
                "/proc/{}/fd/{}",
                std::process::id(),
                self.file.as_raw_fd()
            ))
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.path.clone()
        }
    }

    fn verify(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            if !kache_fs::handle_identity(&self.file)
                .is_ok_and(|identity| identity == self.identity)
                || !std::fs::read_link(self.access_path())
                    .is_ok_and(|path| !shielded(&path, &self.homes))
            {
                return false;
            }
            match self.mounts.lock() {
                Ok(mut mounts) => verified_mounts(&self.file, &self.homes, &mut mounts),
                Err(_) => {
                    warn_mount_unknown();
                    false
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            true
        }
    }
}

fn approve_directory(
    path: &Path,
    homes: &[PathBuf],
    is_local: &dyn Fn(&Path) -> bool,
) -> Option<ApprovedDirectory> {
    approve_directory_after_resolution(path, homes, is_local, &|| {})
}

fn approve_directory_after_resolution(
    path: &Path,
    homes: &[PathBuf],
    is_local: &dyn Fn(&Path) -> bool,
    after_resolution: &dyn Fn(),
) -> Option<ApprovedDirectory> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        if shielded(path, homes) {
            return None;
        }
        let mut mounts = match kache_fs::MountChangeObserver::new() {
            Ok(observer) => MountApproval {
                observer,
                safe: false,
            },
            Err(_) => {
                warn_mount_unknown();
                return None;
            }
        };
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        let identity = kache_fs::handle_identity(&file).ok()?;
        let descriptor_path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        let resolved = std::fs::read_link(&descriptor_path).ok()?;
        if shielded(&resolved, homes) {
            return None;
        }
        after_resolution();
        if !is_local(&resolved)
            || kache_fs::file_identity(path).ok()? != identity
            || shielded(&std::fs::read_link(&descriptor_path).ok()?, homes)
            || crate::cache_fs::probe(&descriptor_path).is_local != Some(true)
            || !verified_mounts(&file, homes, &mut mounts)
        {
            return None;
        }
        let path = std::fs::read_link(&descriptor_path).ok()?;
        if shielded(&path, homes) {
            return None;
        }
        Some(ApprovedDirectory {
            path,
            file,
            identity,
            homes: homes.to_vec(),
            mounts: std::sync::Mutex::new(mounts),
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (homes, is_local, after_resolution);
        Some(ApprovedDirectory {
            path: path.to_path_buf(),
        })
    }
}

/// Git repositories directly in `dir`: children holding a `.git` directory
/// or worktree file, read one entry at a time until `deadline`.
fn repositories_in(
    dir: PathBuf,
    deadline: Instant,
    homes: &[PathBuf],
) -> impl Iterator<Item = ApprovedDirectory> {
    let is_local = |path: &Path| crate::cache_fs::probe(path).is_local == Some(true);
    let approved = approve_directory(&dir, homes, &is_local);
    let entries = approved
        .as_ref()
        .filter(|root| root.verify())
        .and_then(|root| std::fs::read_dir(root.access_path()).ok());
    let homes = homes.to_vec();
    entries
        .into_iter()
        .flatten()
        .take_while(move |_| deadline.checked_duration_since(Instant::now()).is_some())
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(move |entry| {
            let root = approved.as_ref().filter(|root| root.verify())?;
            let path = root.access_path().join(entry.file_name());
            let child = approve_directory(&path, &homes, &is_local)?;
            if !child.verify()
                || std::fs::symlink_metadata(child.access_path().join(".git")).is_err()
            {
                return None;
            }
            Some(child)
        })
}

#[cfg(test)]
fn bare_repository(
    path: &Path,
    deadline: Instant,
    homes: &[PathBuf],
    is_local: &dyn Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if Instant::now() >= deadline || shielded(path, homes) || !is_local(path) {
        return None;
    }
    let approved = approve_directory(path, homes, is_local)?;
    bare_repository_approved(&approved, deadline, homes, is_local).map(|common| common.path)
}

fn bare_repository_approved(
    approved: &ApprovedDirectory,
    deadline: Instant,
    homes: &[PathBuf],
    is_local: &dyn Fn(&Path) -> bool,
) -> Option<ApprovedDirectory> {
    let path = &approved.path;
    if Instant::now() >= deadline
        || shielded(path, homes)
        || !is_local(path)
        || !approved.verify()
        || !approved.access_path().join("HEAD").is_file()
    {
        return None;
    }
    let common_file = path.join("commondir");
    let anchored_common_file = approved.access_path().join("commondir");
    let (common, has_common_file) = match std::fs::symlink_metadata(&anchored_common_file) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            (approved.access_path(), false)
        }
        Ok(metadata) if metadata.file_type().is_file() => {
            if shielded(&common_file, homes) || !is_local(&common_file) || !approved.verify() {
                return None;
            }
            let text = read_git_metadata(&anchored_common_file).ok()??;
            if text.trim().is_empty() {
                return None;
            }
            (approved.access_path().join(text.trim()), true)
        }
        _ => return None,
    };
    #[cfg(not(target_os = "linux"))]
    let common = {
        let common = common.canonicalize().ok()?;
        if shielded(&common, homes) || !is_local(&common) {
            return None;
        }
        common
    };
    let approved_common = approve_directory(&common, homes, is_local)?;
    if !approved.verify() || !approved_common.verify() {
        return None;
    }
    let output = git_output(
        &approved.command_path(),
        &["--git-dir=.", "rev-parse", "--is-bare-repository"],
        GIT_TIMEOUT,
        deadline,
        MAX_INVENTORY_BYTES,
    )?;
    let bare = match std::str::from_utf8(&output).ok()?.trim() {
        "true" => true,
        // An explicit Git directory reports split bare repositories as worktrees.
        "false" if has_common_file => {
            let output = git_output(
                &approved.command_path(),
                &["rev-parse", "--is-bare-repository"],
                GIT_TIMEOUT,
                deadline,
                MAX_INVENTORY_BYTES,
            )?;
            std::str::from_utf8(&output).ok()?.trim() == "true"
        }
        _ => false,
    };
    bare.then_some(approved_common)
}

#[derive(Default)]
struct RepositoryCursors {
    next_root: usize,
    directories: HashMap<PathBuf, RepositoryCursor>,
}

struct RepositoryCursor {
    identity: kache_fs::InodeId,
    entries: std::fs::ReadDir,
}

struct ConfiguredCandidate {
    #[cfg(target_os = "linux")]
    root: PathBuf,
    #[cfg(target_os = "linux")]
    root_identity: kache_fs::InodeId,
    #[cfg(target_os = "linux")]
    child_name: Option<std::ffi::OsString>,
    #[cfg(target_os = "linux")]
    expired_attempts: u8,
    directory: ApprovedDirectory,
}

struct CandidateScan<'a> {
    max_candidates: usize,
    visited: Option<&'a mut HashSet<PathBuf>>,
}

fn pinned_cursor_identity(root: &ApprovedDirectory) -> Option<kache_fs::InodeId> {
    #[cfg(target_os = "linux")]
    {
        Some(root.identity)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // A pathname identity does not bind an iterator to its parent.
        let _ = root;
        None
    }
}

#[cfg(any(test, not(target_os = "linux")))]
fn configured_repositories(
    roots: &[PathBuf],
    deadline: Instant,
    homes: &[PathBuf],
    turn: u64,
    is_local: &dyn Fn(&Path) -> bool,
) -> Vec<ApprovedDirectory> {
    #[cfg(target_os = "linux")]
    {
        static CURSORS: std::sync::LazyLock<std::sync::Mutex<RepositoryCursors>> =
            std::sync::LazyLock::new(|| std::sync::Mutex::new(RepositoryCursors::default()));
        let Ok(mut cursors) = CURSORS.lock() else {
            return Vec::new();
        };
        configured_repositories_using(roots, deadline, homes, turn, is_local, Some(&mut cursors))
    }
    #[cfg(not(target_os = "linux"))]
    {
        configured_repositories_using(roots, deadline, homes, turn, is_local, None)
    }
}

fn discard_cursor(cursors: &mut Option<&mut RepositoryCursors>, root: &Path) {
    if let Some(cursors) = cursors {
        cursors.directories.remove(root);
    }
}

#[cfg(any(test, not(target_os = "linux")))]
fn configured_repositories_using(
    roots: &[PathBuf],
    deadline: Instant,
    homes: &[PathBuf],
    turn: u64,
    is_local: &dyn Fn(&Path) -> bool,
    cursors: Option<&mut RepositoryCursors>,
) -> Vec<ApprovedDirectory> {
    configured_candidates_using(
        roots,
        deadline,
        homes,
        turn,
        is_local,
        cursors,
        CandidateScan {
            max_candidates: usize::MAX,
            visited: None,
        },
    )
    .into_iter()
    .map(|candidate| candidate.directory)
    .collect()
}

fn configured_candidates_using(
    roots: &[PathBuf],
    deadline: Instant,
    homes: &[PathBuf],
    turn: u64,
    is_local: &dyn Fn(&Path) -> bool,
    mut cursors: Option<&mut RepositoryCursors>,
    mut scan: CandidateScan<'_>,
) -> Vec<ConfiguredCandidate> {
    if let Some(cursors) = &mut cursors {
        cursors.directories.retain(|root, _| roots.contains(root));
    }
    if roots.is_empty() || scan.max_candidates == 0 {
        return Vec::new();
    }
    if let Some(cursors) = &mut cursors {
        cursors.next_root %= roots.len();
    }
    let offset = (turn % roots.len() as u64) as usize;
    let mut repositories = Vec::new();
    let mut visited = HashSet::new();
    for index in (offset..roots.len())
        .chain(0..offset)
        .take(MAX_REPOSITORY_ROOTS)
    {
        if Instant::now() >= deadline || repositories.len() >= scan.max_candidates {
            break;
        }
        let configured_root = &roots[index];
        // Admit in configuration order so a full cursor table cannot starve a root.
        let scheduled = if let Some(cursors) = &mut cursors {
            let scheduled =
                cursors.next_root == index && cursors.directories.len() < MAX_REPOSITORY_ROOTS;
            if scheduled {
                cursors.next_root = (index + 1) % roots.len();
            }
            scheduled
        } else {
            false
        };
        if cursors.is_some() && !visited.insert(configured_root) {
            continue;
        }
        if let Some(visited) = &mut scan.visited {
            if visited.len() >= MAX_REPOSITORY_ROOTS {
                break;
            }
            if !visited.insert(configured_root.clone()) {
                continue;
            }
        }
        if shielded(configured_root, homes) {
            discard_cursor(&mut cursors, configured_root);
            continue;
        }
        #[cfg(target_os = "linux")]
        let root = configured_root;
        #[cfg(not(target_os = "linux"))]
        let root = {
            let Ok(root) = configured_root.canonicalize() else {
                discard_cursor(&mut cursors, configured_root);
                continue;
            };
            if shielded(&root, homes) || !root.is_dir() || !is_local(&root) {
                discard_cursor(&mut cursors, configured_root);
                continue;
            }
            root
        };
        let Some(approved_root) = approve_directory(root.as_path(), homes, is_local) else {
            discard_cursor(&mut cursors, configured_root);
            continue;
        };
        if !approved_root.verify() {
            discard_cursor(&mut cursors, configured_root);
            continue;
        }
        let is_repository = |approved: &ApprovedDirectory| {
            if shielded(&approved.path, homes) || !is_local(&approved.path) || !approved.verify() {
                return false;
            }
            match std::fs::symlink_metadata(approved.access_path().join(".git")) {
                Ok(meta) => meta.is_dir() || meta.is_file(),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    bare_repository_approved(approved, deadline, homes, is_local).is_some()
                }
                Err(_) => false,
            }
        };
        let root_is_repository = is_repository(&approved_root);
        let position = repositories.len();
        let child_capacity = scan
            .max_candidates
            .saturating_sub(position.saturating_add(usize::from(root_is_repository)));
        let mut tracked = false;
        if let (Some(cursors), Some(identity)) =
            (&mut cursors, pinned_cursor_identity(&approved_root))
        {
            let replaced = cursors
                .directories
                .get(configured_root)
                .is_some_and(|cursor| cursor.identity != identity);
            if replaced {
                cursors.directories.remove(configured_root);
            }
            // An invalidated cursor rejoins the admission queue behind waiting roots.
            tracked = !replaced && (scheduled || cursors.directories.contains_key(configured_root));
            if tracked
                && !cursors.directories.contains_key(configured_root)
                && let Ok(entries) = std::fs::read_dir(approved_root.access_path())
            {
                cursors.directories.insert(
                    configured_root.clone(),
                    RepositoryCursor { identity, entries },
                );
            }
        }
        let mut temporary = if tracked {
            None
        } else {
            std::fs::read_dir(approved_root.access_path()).ok()
        };
        let entries = if tracked {
            cursors
                .as_mut()
                .and_then(|cursors| cursors.directories.get_mut(configured_root))
                .map(|cursor| &mut cursor.entries)
        } else {
            temporary.as_mut()
        };
        let mut discard = false;
        if let Some(entries) = entries {
            for _ in 0..MAX_REPOSITORY_ENTRIES_PER_ROOT {
                if Instant::now() >= deadline || repositories.len() - position >= child_capacity {
                    break;
                }
                if !approved_root.verify() {
                    discard = true;
                    break;
                }
                let Some(entry) = entries.next() else {
                    discard = true;
                    break;
                };
                let Ok(entry) = entry else { continue };
                if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    continue;
                }
                let name = entry.file_name();
                let child = approved_root.access_path().join(&name);
                let Some(child) = approve_directory(&child, homes, is_local) else {
                    continue;
                };
                if is_repository(&child) {
                    repositories.push(ConfiguredCandidate {
                        #[cfg(target_os = "linux")]
                        root: configured_root.clone(),
                        #[cfg(target_os = "linux")]
                        root_identity: approved_root.identity,
                        #[cfg(target_os = "linux")]
                        child_name: Some(name),
                        #[cfg(target_os = "linux")]
                        expired_attempts: 0,
                        directory: child,
                    });
                }
            }
        }
        if discard {
            discard_cursor(&mut cursors, configured_root);
        }
        if root_is_repository {
            repositories.insert(
                position,
                ConfiguredCandidate {
                    #[cfg(target_os = "linux")]
                    root: configured_root.clone(),
                    #[cfg(target_os = "linux")]
                    root_identity: approved_root.identity,
                    #[cfg(target_os = "linux")]
                    child_name: None,
                    #[cfg(target_os = "linux")]
                    expired_attempts: 0,
                    directory: approved_root,
                },
            );
        }
    }
    repositories
}

fn read_git_metadata(path: &Path) -> std::io::Result<Option<String>> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut text = String::new();
    file.take(MAX_GIT_METADATA_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_GIT_METADATA_BYTES {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(Some(text))
}

fn repository_of_approved(
    start: &ApprovedDirectory,
    homes: &[PathBuf],
    local_only: Option<&dyn Fn(&Path) -> bool>,
) -> Option<ApprovedDirectory> {
    #[cfg(target_os = "linux")]
    {
        // The locality callback can race a move, so recheck before reading metadata.
        let safe = |directory: &ApprovedDirectory| {
            directory.verify()
                && local_only.is_none_or(|is_local| is_local(&directory.path))
                && directory.verify()
        };
        let mut ancestor: Option<ApprovedDirectory> = None;
        loop {
            let directory = ancestor.as_ref().unwrap_or(start);
            if !directory.verify() {
                return None;
            }
            let dot_git = directory.access_path().join(".git");
            match std::fs::symlink_metadata(&dot_git) {
                Ok(metadata) => {
                    if metadata.is_dir() || (metadata.is_symlink() && dot_git.is_dir()) {
                        let common = approve_directory(&dot_git, homes, &|_| true)?;
                        return safe(&common).then_some(common);
                    }
                    let text = read_git_metadata(&dot_git).ok()??;
                    let git_dir = Path::new(text.strip_prefix("gitdir:")?.trim());
                    let git_dir =
                        approve_directory(&directory.access_path().join(git_dir), homes, &|_| {
                            true
                        })?;
                    if !safe(&git_dir) {
                        return None;
                    }
                    return match read_git_metadata(&git_dir.access_path().join("commondir")).ok()? {
                        Some(common) => {
                            let common = approve_directory(
                                &git_dir.access_path().join(common.trim()),
                                homes,
                                &|_| true,
                            )?;
                            safe(&common).then_some(common)
                        }
                        None => Some(git_dir),
                    };
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) => {}
                Err(_) => return None,
            }
            let parent = approve_directory(&directory.access_path().join(".."), homes, &|_| true)?;
            if parent.identity == directory.identity {
                return None;
            }
            ancestor = Some(parent);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let path = repository_of(&start.path, homes, local_only)?;
        approve_directory(&path, homes, &|_| true)
    }
}

#[cfg(all(test, target_os = "linux"))]
fn repository_of(
    path: &Path,
    homes: &[PathBuf],
    local_only: Option<&dyn Fn(&Path) -> bool>,
) -> Option<PathBuf> {
    let start = if path.is_dir() { path } else { path.parent()? };
    let start = approve_directory(start, homes, &|_| true)?;
    repository_of_approved(&start, homes, local_only).map(|common| common.path)
}

/// Find the common Git directory using ordinary paths on non-Linux platforms.
#[cfg(not(target_os = "linux"))]
fn repository_of(
    path: &Path,
    homes: &[PathBuf],
    local_only: Option<&dyn Fn(&Path) -> bool>,
) -> Option<PathBuf> {
    let safe =
        |path: &Path| !shielded(path, homes) && local_only.is_none_or(|is_local| is_local(path));
    let mut dot_git = None;
    for dir in path.ancestors() {
        let candidate = dir.join(".git");
        match std::fs::symlink_metadata(&candidate) {
            Ok(_) => {
                dot_git = Some(candidate);
                break;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(_) => return None,
        }
    }
    let dot_git = dot_git?;
    let parent = approve_directory(dot_git.parent()?, homes, &|_| true)?;
    if !parent.verify() {
        return None;
    }
    let dot_git = parent.access_path().join(".git");
    if dot_git.is_dir() {
        let common = dot_git.canonicalize().ok()?;
        return safe(&common).then_some(common);
    }
    let text = read_git_metadata(&dot_git).ok()??;
    let git_dir = Path::new(text.strip_prefix("gitdir:")?.trim());
    let git_dir = parent.access_path().join(git_dir).canonicalize().ok()?;
    if !safe(&git_dir) {
        return None;
    }
    let approved = approve_directory(&git_dir, homes, &|_| true)?;
    if !approved.verify() {
        return None;
    }
    let common = match read_git_metadata(&approved.access_path().join("commondir")).ok()? {
        Some(common) => approved.access_path().join(common.trim()),
        None => git_dir,
    }
    .canonicalize()
    .ok()?;
    safe(&common).then_some(common)
}

/// `items` turned by `turn` places: each pass starts at a different one, so
/// a pass that runs out of time does not leave the same ones out every time.
fn rotated<T>(mut items: Vec<T>, turn: u64) -> Vec<T> {
    if !items.is_empty() {
        let by = (turn % items.len() as u64) as usize;
        items.rotate_left(by);
    }
    items
}

/// A coprime step reaches every candidate even when a pass stops early.
fn external_candidate_turn(turn: u64, count: usize) -> u64 {
    let step = (1..=MAX_EXTERNAL_RECORDS)
        .rev()
        .find(|step| {
            let (mut a, mut b) = (count, *step);
            while b != 0 {
                (a, b) = (b, a % b);
            }
            a == 1
        })
        .unwrap_or(1);
    turn.wrapping_mul(step as u64)
}

/// The turn for [`rotated`] at `now` (Unix seconds): the hour, as discovery
/// runs at most hourly.
fn turn_at(now: u64) -> u64 {
    now / FRESH_FOR.as_secs()
}

/// The home folder from its variable, as spelled and as resolved; none when
/// it is unset or empty.
fn homes_from(home: Option<std::ffi::OsString>) -> Vec<PathBuf> {
    let Some(home) = home.filter(|home| !home.is_empty()).map(PathBuf::from) else {
        return Vec::new();
    };
    let resolved = home.canonicalize().ok();
    let mut homes = vec![home];
    homes.extend(resolved.filter(|resolved| *resolved != homes[0]));
    homes
}

/// What Git says about one repository: its worktrees, and the targets in
/// them, as (target, workspace).
struct Survey {
    trees: Vec<Worktree>,
    targets: Vec<(PathBuf, PathBuf)>,
    links: Vec<PathBuf>,
    sources: Vec<PathBuf>,
}

/// Run `task` on each item, several at once (each mostly waits on Git and
/// the filesystem), and return the results in the items' order.
fn in_parallel<T: Sync, R: Send>(items: &[T], task: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let workers = std::thread::available_parallelism()
        .map_or(4, std::num::NonZeroUsize::get)
        .clamp(1, 8);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done = std::sync::Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers.min(items.len()) {
            scope.spawn(|| {
                loop {
                    let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(item) = items.get(index) else {
                        break;
                    };
                    let result = task(item);
                    if let Ok(mut done) = done.lock() {
                        done.push((index, result));
                    }
                }
            });
        }
    });
    let mut done = done
        .into_inner()
        .unwrap_or_else(|poison| poison.into_inner());
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

/// Survey each repository, given as a start inside it and the seed
/// workspaces in it: list its worktrees, then, across every readable
/// worktree at once, the tagged targets Git ignores. Each seed's place in
/// its worktree is also looked at in every sibling, once per place, which
/// finds a target there that Git does not ignore. Starts no Git after
/// `deadline`.
fn survey_all(
    repositories: &[ApprovedRepository],
    deadline: Instant,
    homes: &[PathBuf],
    turn: u64,
    include_links: bool,
    local_only: Option<&dyn Fn(&Path) -> bool>,
    mut completed: Option<&mut HashSet<RepositoryKey>>,
) -> Vec<Survey> {
    let can_read = |tree: &&Worktree| {
        readable(tree, homes) && local_only.is_none_or(|is_local| is_local(&tree.path))
    };
    // Asked in a turned order, so a pass that runs out of time leaves out
    // different repositories each time; answers go back in the given order.
    let order = rotated((0..repositories.len()).collect(), turn);
    let mut inventories: Vec<Option<(Vec<Worktree>, bool)>> = std::iter::repeat_with(|| None)
        .take(repositories.len())
        .collect();
    let asked = in_parallel(&order, |index| {
        let repository = &repositories[*index];
        if !repository.start.verify() || !repository.common.verify() {
            return None;
        }
        inventory(&repository.start.path, deadline, homes)
    });
    for (index, trees) in order.into_iter().zip(asked) {
        inventories[index] = trees;
    }
    let is_local = |path: &Path| crate::cache_fs::probe(path).is_local == Some(true);
    let worktrees: Vec<(usize, ApprovedDirectory)> = inventories
        .iter()
        .enumerate()
        .flat_map(|(index, trees)| {
            trees
                .iter()
                .flat_map(|(trees, _)| trees.iter())
                .filter(can_read)
                .filter_map(|tree| approve_directory(&tree.path, homes, &is_local))
                .map(move |tree| (index, tree))
        })
        .collect();
    let worktrees = rotated(worktrees, turn);
    let listed = in_parallel(&worktrees, |(index, worktree)| {
        if !worktree.verify() || !repositories[*index].common.verify() {
            return TargetListing::default();
        }
        targets_in_worktree(&worktree.path, deadline, include_links)
    });
    #[cfg(target_os = "linux")]
    let approved_worktrees: HashSet<_> = worktrees
        .iter()
        .filter(|(index, worktree)| worktree.verify() && repositories[*index].common.verify())
        .map(|(index, worktree)| (*index, worktree.path.clone()))
        .collect();
    let listing_scope = |index| if cfg!(target_os = "linux") { index } else { 0 };
    let mut listed: HashMap<_, _> = worktrees
        .iter()
        .map(|(index, worktree)| (listing_scope(*index), worktree.path.clone()))
        .zip(listed)
        .collect();
    // In the order given, so builds' workspaces are recorded first.
    repositories
        .iter()
        .zip(inventories)
        .enumerate()
        .filter_map(|(index, (repository, trees))| {
            let (trees, inventory_complete) = trees?;
            if let Some(completed) = &mut completed {
                let complete = inventory_complete
                    && !trees.is_empty()
                    && trees.iter().filter(can_read).all(|tree| {
                        #[cfg(target_os = "linux")]
                        if !approved_worktrees.contains(&(index, tree.path.clone())) {
                            return false;
                        }
                        listed
                            .get(&(listing_scope(index), tree.path.clone()))
                            .is_some_and(|listing| listing.complete)
                    });
                if complete {
                    completed.insert(repository.common.repository_key());
                }
            }
            #[cfg(target_os = "linux")]
            let trees: Vec<_> = trees
                .into_iter()
                .filter(|tree| approved_worktrees.contains(&(index, tree.path.clone())))
                .collect();
            let available: Vec<_> = trees.iter().filter(can_read).collect();
            let roots = roots_of(&trees);
            let suffixes: BTreeSet<_> = repository
                .seeds
                .iter()
                .filter_map(|seed| seed_suffix(seed, &roots))
                .collect();
            let mut targets: Vec<_> = suffixes
                .iter()
                .flat_map(|suffix| workspaces_at(suffix, &available))
                .map(|workspace| (workspace.join("target"), workspace))
                .collect();
            let mut links = Vec::new();
            let mut sources = Vec::new();
            for tree in &trees {
                let listing = listed
                    .remove(&(listing_scope(index), tree.path.clone()))
                    .unwrap_or_default();
                targets.extend(listing.targets);
                links.extend(listing.links);
                sources.extend(listing.sources);
            }
            Some(Survey {
                trees,
                targets,
                links,
                sources,
            })
        })
        .collect()
}

struct ApprovedRepository {
    start: ApprovedDirectory,
    common: ApprovedDirectory,
    seeds: Vec<PathBuf>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct RepositoryKey {
    #[cfg(target_os = "linux")]
    identity: kache_fs::InodeId,
    #[cfg(not(target_os = "linux"))]
    path: PathBuf,
}

impl ApprovedDirectory {
    fn repository_key(&self) -> RepositoryKey {
        RepositoryKey {
            #[cfg(target_os = "linux")]
            identity: self.identity,
            #[cfg(not(target_os = "linux"))]
            path: self.path.clone(),
        }
    }
}

enum RepositoryStart {
    Path(PathBuf),
    Approved(ApprovedDirectory),
}

impl From<PathBuf> for RepositoryStart {
    fn from(path: PathBuf) -> Self {
        Self::Path(path)
    }
}

impl From<ApprovedDirectory> for RepositoryStart {
    fn from(directory: ApprovedDirectory) -> Self {
        Self::Approved(directory)
    }
}

fn common_for_start(
    start: &ApprovedDirectory,
    deadline: Instant,
    homes: &[PathBuf],
    local_only: Option<&dyn Fn(&Path) -> bool>,
) -> Option<ApprovedDirectory> {
    match local_only {
        Some(is_local)
            if std::fs::symlink_metadata(start.access_path().join(".git"))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            bare_repository_approved(start, deadline, homes, is_local)
        }
        _ => repository_of_approved(start, homes, local_only),
    }
}

/// Group `starts` by the repository each is in, keeping the first start of
/// each and every seed, leaving out repositories in `seen` and starts that
/// are shielded. Stops taking new repositories at `limit` or `deadline`.
fn by_repository<S: Into<RepositoryStart>>(
    starts: impl IntoIterator<Item = (S, Option<PathBuf>)>,
    seen: &mut HashSet<RepositoryKey>,
    limit: usize,
    deadline: Instant,
    homes: &[PathBuf],
    local_only: Option<&dyn Fn(&Path) -> bool>,
) -> Vec<ApprovedRepository> {
    if limit == 0 {
        return Vec::new();
    }
    let mut order = Vec::new();
    let mut grouped: HashMap<RepositoryKey, ApprovedRepository> = HashMap::new();
    let is_local = |path: &Path| crate::cache_fs::probe(path).is_local == Some(true);
    for (start, seed) in starts {
        if Instant::now() >= deadline {
            break;
        }
        let start = match start.into() {
            RepositoryStart::Path(path) => {
                if shielded(&path, homes) {
                    continue;
                }
                let Some(start) = approve_directory(&path, homes, &is_local) else {
                    continue;
                };
                start
            }
            RepositoryStart::Approved(start) => start,
        };
        if shielded(&start.path, homes) || !start.verify() {
            continue;
        }
        let common = common_for_start(&start, deadline, homes, local_only);
        let Some(common) = common else {
            continue;
        };
        let key = common.repository_key();
        if seen.contains(&key) {
            continue;
        }
        if !grouped.contains_key(&key) {
            if order.len() >= limit {
                break;
            }
            order.push(key.clone());
            grouped.insert(
                key.clone(),
                ApprovedRepository {
                    start,
                    common,
                    seeds: Vec::new(),
                },
            );
        }
        if let Some(entry) = grouped.get_mut(&key) {
            entry.seeds.extend(seed);
        }
    }
    order
        .into_iter()
        .filter_map(|key| {
            seen.insert(key.clone());
            grouped.remove(&key)
        })
        .collect()
}

#[cfg(target_os = "linux")]
#[derive(Default)]
struct ConfiguredDiscovery {
    cursors: RepositoryCursors,
    pending: VecDeque<ConfiguredCandidate>,
    scan_turn: u64,
}

#[cfg(target_os = "linux")]
static CONFIGURED_DISCOVERY: std::sync::LazyLock<std::sync::Mutex<ConfiguredDiscovery>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(ConfiguredDiscovery::default()));

#[cfg(target_os = "linux")]
struct ConfiguredPass<'a> {
    roots: &'a [PathBuf],
    deadline: Instant,
    homes: &'a [PathBuf],
    survey_turn: u64,
    is_local: &'a dyn Fn(&Path) -> bool,
    now: &'a dyn Fn() -> Instant,
    completed: &'a HashSet<RepositoryKey>,
}

#[cfg(target_os = "linux")]
fn configured_candidate_current(
    candidate: &mut ConfiguredCandidate,
    pass: &ConfiguredPass<'_>,
) -> bool {
    if !pass.roots.contains(&candidate.root)
        || shielded(&candidate.root, pass.homes)
        || !candidate.directory.verify()
    {
        return false;
    }
    let Some(root) = approve_directory(&candidate.root, pass.homes, pass.is_local) else {
        return false;
    };
    if root.identity != candidate.root_identity || !root.verify() {
        return false;
    }
    let path = if let Some(name) = &candidate.child_name {
        let path = root.access_path().join(name);
        if !std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
            return false;
        }
        path
    } else {
        root.access_path()
    };
    if !kache_fs::file_identity(&path)
        .is_ok_and(|identity| identity == candidate.directory.identity)
    {
        return false;
    }
    let Ok(path) = std::fs::read_link(candidate.directory.access_path()) else {
        return false;
    };
    if shielded(&path, pass.homes) || !(pass.is_local)(&path) {
        return false;
    }
    candidate.directory.path = path;
    true
}

#[cfg(target_os = "linux")]
fn configured_surveys(pass: &ConfiguredPass<'_>, limit: usize) -> Vec<Survey> {
    let Ok(mut state) = CONFIGURED_DISCOVERY.lock() else {
        return Vec::new();
    };
    configured_surveys_using(pass, limit, &mut state, |repositories| {
        survey_all(
            repositories,
            pass.deadline,
            pass.homes,
            pass.survey_turn,
            true,
            Some(pass.is_local),
            None,
        )
    })
}

#[cfg(target_os = "linux")]
fn defer_configured_candidate(
    pending: &mut VecDeque<ConfiguredCandidate>,
    mut candidate: ConfiguredCandidate,
) {
    candidate.expired_attempts += 1;
    if candidate.expired_attempts < MAX_CONFIGURED_EXPIRED_ATTEMPTS {
        pending.push_back(candidate);
    }
}

#[cfg(target_os = "linux")]
fn configured_surveys_using(
    pass: &ConfiguredPass<'_>,
    limit: usize,
    state: &mut ConfiguredDiscovery,
    survey: impl Fn(&[ApprovedRepository]) -> Vec<Survey>,
) -> Vec<Survey> {
    state.pending.retain(|candidate| {
        pass.roots.contains(&candidate.root) && !shielded(&candidate.root, pass.homes)
    });
    let mut surveys = Vec::new();
    let mut seen = HashSet::new();
    let mut remaining = limit;
    let mut scanned_roots = HashSet::new();
    while remaining > 0 && (pass.now)() < pass.deadline {
        let Some(mut candidate) = state.pending.pop_front() else {
            if scanned_roots.len() >= MAX_REPOSITORY_ROOTS {
                break;
            }
            let before = scanned_roots.len();
            let scan_turn = state.scan_turn;
            state.scan_turn = state.scan_turn.wrapping_add(1);
            let candidates = configured_candidates_using(
                pass.roots,
                pass.deadline,
                pass.homes,
                scan_turn,
                pass.is_local,
                Some(&mut state.cursors),
                CandidateScan {
                    max_candidates: MAX_PENDING_CONFIGURED_REPOSITORIES,
                    visited: Some(&mut scanned_roots),
                },
            );
            if candidates.is_empty() && scanned_roots.len() == before {
                break;
            }
            state.pending.extend(candidates);
            continue;
        };
        if !configured_candidate_current(&mut candidate, pass) {
            if (pass.now)() >= pass.deadline {
                defer_configured_candidate(&mut state.pending, candidate);
            }
            continue;
        }
        let common = common_for_start(
            &candidate.directory,
            pass.deadline,
            pass.homes,
            Some(pass.is_local),
        );
        let Some(common) = common else {
            if (pass.now)() >= pass.deadline {
                defer_configured_candidate(&mut state.pending, candidate);
            }
            continue;
        };
        let key = common.repository_key();
        if pass.completed.contains(&key) || seen.contains(&key) {
            continue;
        }
        if (pass.now)() >= pass.deadline {
            defer_configured_candidate(&mut state.pending, candidate);
            break;
        }
        let ConfiguredCandidate {
            root,
            root_identity,
            child_name,
            expired_attempts,
            directory,
        } = candidate;
        let repositories = [ApprovedRepository {
            start: directory,
            common,
            seeds: Vec::new(),
        }];
        let found = survey(&repositories);
        remaining -= 1;
        if (pass.now)() >= pass.deadline {
            let [repository] = repositories;
            defer_configured_candidate(
                &mut state.pending,
                ConfiguredCandidate {
                    root,
                    root_identity,
                    child_name,
                    expired_attempts,
                    directory: repository.start,
                },
            );
        } else {
            seen.insert(key);
        }
        surveys.extend(found);
    }
    surveys
}

/// Discover targets in the Git worktrees of every repository a tracked
/// target belongs to, then of the other repositories in the folders those
/// worktrees sit in: the same workspace in each sibling worktree, and every
/// tagged `target/` Git ignores in each worktree, within `time`. A custom
/// target path outside its worktree is known only when a wrapper recorded it.
fn discover(store: &Store, roots: ExternalRoots<'_>, time: Duration, now: u64) -> Result<usize> {
    let homes = homes_from(std::env::var_os(if cfg!(windows) {
        "USERPROFILE"
    } else {
        "HOME"
    }));
    discover_within(store, roots, Instant::now() + time, &homes, turn_at(now))
}

fn discover_within(
    store: &Store,
    roots: ExternalRoots<'_>,
    deadline: Instant,
    homes: &[PathBuf],
    turn: u64,
) -> Result<usize> {
    discover_within_using(
        store,
        roots,
        deadline,
        homes,
        turn,
        |path| crate::cache_fs::probe(path).is_local == Some(true),
        observe_external_before_deadline,
    )
}

fn observe_external_before_deadline(
    store: &Store,
    workspace: &Path,
    root: &Path,
    sources: &[PathBuf],
    snapshot: &kache_store::filesystem::TargetSymlinkSnapshot,
    deadline: Instant,
) -> Result<bool> {
    if Instant::now() >= deadline {
        return Ok(false);
    }
    store.observe_external_target(workspace, root, sources, snapshot)
}

fn discover_within_using(
    store: &Store,
    roots: ExternalRoots<'_>,
    deadline: Instant,
    homes: &[PathBuf],
    turn: u64,
    is_local: impl Fn(&Path) -> bool,
    observe_external: impl Fn(
        &Store,
        &Path,
        &Path,
        &[PathBuf],
        &kache_store::filesystem::TargetSymlinkSnapshot,
        Instant,
    ) -> Result<bool>,
) -> Result<usize> {
    let configured = !roots.repositories.is_empty() && !roots.targets.is_empty();
    #[cfg(target_os = "linux")]
    if !configured && let Ok(mut state) = CONFIGURED_DISCOVERY.lock() {
        *state = ConfiguredDiscovery::default();
    }
    let start = Instant::now();
    let time = deadline.saturating_duration_since(start);
    let ordinary_deadline = if configured {
        start + time / 2
    } else {
        deadline
    };
    let configured_deadline = if configured {
        start + time / 2 + time / 4
    } else {
        deadline
    };
    let ordinary_limit = if configured {
        DISCOVERY_STEPS / 2
    } else {
        DISCOVERY_STEPS
    };
    let tracked = store.tracked_target_roots(0)?;
    let mut known: HashSet<_> = tracked.iter().map(|root| root.identity).collect();
    // Every tracked target leads to its repository, a target found through
    // Git too, so a repository stays reachable after its builds' rows go.
    // Turned, so a limit leaves out different ones each pass. A seed is
    // checked against the shield before it is resolved: resolving reads it.
    let seeds = rotated(tracked.iter().collect(), turn)
        .into_iter()
        .filter(|root| !shielded(&root.workspace_root, homes))
        .filter_map(|root| root.workspace_root.canonicalize().ok())
        .map(|seed| (seed.clone(), Some(seed)));
    let mut seen = HashSet::new();
    let known_repositories = by_repository(
        seeds,
        &mut seen,
        ordinary_limit,
        ordinary_deadline,
        homes,
        None,
    );
    let mut completed = HashSet::new();
    let mut surveys = survey_all(
        &known_repositories,
        ordinary_deadline,
        homes,
        turn,
        !roots.targets.is_empty(),
        None,
        configured.then_some(&mut completed),
    );
    // One hop out: the repositories beside the worktrees of the known ones.
    // The listing is lazy, so a spent limit stops it at once.
    let neighbourhood: BTreeSet<_> = surveys
        .iter()
        .flat_map(|survey| &survey.trees)
        .filter_map(|tree| tree.path.parent().map(Path::to_path_buf))
        .filter(|dir| !shielded(dir, homes))
        .collect();
    let beside = rotated(neighbourhood.into_iter().collect(), turn)
        .into_iter()
        .flat_map(|dir| repositories_in(dir, ordinary_deadline, homes))
        .map(|repository| (repository, None));
    let limit = ordinary_limit.saturating_sub(seen.len());
    let neighbours = by_repository(beside, &mut seen, limit, ordinary_deadline, homes, None);
    surveys.extend(survey_all(
        &neighbours,
        ordinary_deadline,
        homes,
        turn,
        !roots.targets.is_empty(),
        None,
        configured.then_some(&mut completed),
    ));

    let mut covered = HashSet::new();
    let mut found = 0;
    // What the surveys found is recorded whatever the time: a few inserts.
    for (target, workspace) in surveys.iter().flat_map(|survey| &survey.targets) {
        if !covered.insert(workspace.clone()) {
            continue;
        }
        if let Some(id) = crate::machine::directory_identity(target)
            && !known.insert(id)
        {
            continue;
        }
        found += usize::from(store.remember_discovered_target_root(target, workspace)?);
    }

    if configured {
        let limit = DISCOVERY_STEPS.saturating_sub(seen.len());
        #[cfg(target_os = "linux")]
        {
            let pass = ConfiguredPass {
                roots: roots.repositories,
                deadline: configured_deadline,
                homes,
                survey_turn: turn,
                is_local: &is_local,
                now: &Instant::now,
                completed: &completed,
            };
            surveys.extend(configured_surveys(&pass, limit));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let repository_turn =
                REPOSITORY_TURN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let starts = configured_repositories(
                roots.repositories,
                configured_deadline,
                homes,
                repository_turn,
                &is_local,
            )
            .into_iter()
            .map(|repository| (repository, None));
            let repositories = by_repository(
                starts,
                &mut seen,
                limit,
                configured_deadline,
                homes,
                Some(&is_local),
            );
            surveys.extend(survey_all(
                &repositories,
                configured_deadline,
                homes,
                turn,
                true,
                Some(&is_local),
                None,
            ));
        }
    }

    if !roots.targets.is_empty() {
        let sources =
            tracked
                .iter()
                .map(|root| &root.workspace_root)
                .chain(surveys.iter().flat_map(|survey| {
                    survey
                        .trees
                        .iter()
                        .filter(|tree| readable(tree, homes))
                        .map(|tree| &tree.path)
                        .chain(survey.targets.iter().map(|(_, workspace)| workspace))
                        .chain(&survey.links)
                        .chain(&survey.sources)
                }));
        let links = surveys.iter().flat_map(|survey| &survey.links);
        inventory_external(
            store,
            roots.targets,
            deadline,
            homes,
            sources,
            links,
            is_local,
            observe_external,
            Instant::now,
        );
    }
    Ok(found)
}

fn inventory_external<'a>(
    store: &Store,
    external_roots: &[PathBuf],
    deadline: Instant,
    homes: &[PathBuf],
    source_paths: impl IntoIterator<Item = &'a PathBuf>,
    links: impl IntoIterator<Item = &'a PathBuf>,
    is_local: impl Fn(&Path) -> bool,
    observe_external: impl Fn(
        &Store,
        &Path,
        &Path,
        &[PathBuf],
        &kache_store::filesystem::TargetSymlinkSnapshot,
        Instant,
    ) -> Result<bool>,
    now: impl Fn() -> Instant,
) {
    let links: Vec<_> = links
        .into_iter()
        .filter(|workspace| !shielded(workspace, homes))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if links.is_empty() || now() >= deadline {
        return;
    }
    let turn = match store.next_external_inventory_turn() {
        Ok(turn) => turn,
        Err(error) => {
            tracing::warn!("cannot read external target inventory pass cursor: {error:#}");
            return;
        }
    };
    // Leave half the remaining time for candidates, subject to slow filesystem calls.
    let start = now();
    let source_deadline = start + deadline.saturating_duration_since(start) / 2;
    let source_paths = source_paths
        .into_iter()
        .take_while(|_| now() < source_deadline)
        .filter(|path| !shielded(path, homes))
        .collect::<BTreeSet<_>>();
    let source_turn = external_candidate_turn(turn, source_paths.len());
    let mut sources = Vec::new();
    for path in rotated(source_paths.into_iter().collect(), source_turn)
        .into_iter()
        .take(MAX_EXTERNAL_SOURCES)
    {
        if now() >= source_deadline {
            break;
        }
        let Ok(resolved) = path.canonicalize() else {
            continue;
        };
        if now() >= source_deadline {
            break;
        }
        if shielded(&resolved, homes) || !resolved.is_dir() {
            continue;
        }
        if now() >= source_deadline {
            break;
        }
        if is_local(&resolved) {
            // Preserve the spelling for snapshot revalidation.
            sources.push(path.clone());
        }
    }
    if now() >= deadline {
        return;
    }
    let turn = match store.reserve_external_inventory_turn(deadline) {
        Ok(Some(turn)) => turn,
        Ok(None) => return,
        Err(error) => {
            tracing::warn!("cannot reserve external target inventory pass: {error:#}");
            return;
        }
    };
    let turn = external_candidate_turn(turn, links.len());
    let mut candidates = 0;
    'external: for workspace in rotated(links, turn) {
        if now() >= deadline || candidates == MAX_EXTERNAL_RECORDS {
            break;
        }
        let Ok(resolved) = workspace.canonicalize() else {
            continue;
        };
        if shielded(&resolved, homes)
            || !is_local(&resolved)
            || !is_local(&workspace.join("target"))
        {
            continue;
        }
        candidates += 1;
        for root in external_roots {
            if now() >= deadline {
                break;
            }
            if !is_local(root) {
                continue;
            }
            if now() >= deadline {
                break;
            }
            let Some(snapshot) =
                kache_store::filesystem::snapshot_workspace_target(workspace, root, &sources)
            else {
                continue;
            };
            if !is_local(&snapshot.backing_path) {
                continue;
            }
            if let Err(error) =
                observe_external(store, workspace, root, &sources, &snapshot, deadline)
            {
                tracing::warn!(
                    "cannot inventory external target {} under {}: {error:#}",
                    workspace.display(),
                    root.display()
                );
                break 'external;
            }
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn targets_only(targets: &[PathBuf]) -> ExternalRoots<'_> {
        ExternalRoots {
            targets,
            repositories: &[],
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn private_inventory_cache(path: &Path) {
        use std::os::unix::fs::PermissionsExt;

        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn git(repo: &Path, args: &[&str]) {
        let output = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn cargo_target(workspace: &Path) -> PathBuf {
        std::fs::create_dir_all(workspace).unwrap();
        std::fs::write(workspace.join("Cargo.toml"), "[workspace]\n").unwrap();
        let target = workspace.join("target");
        std::fs::create_dir_all(target.join("debug")).unwrap();
        std::fs::write(
            target.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        target
    }

    #[test]
    fn only_target_directories_count_among_ignored_ones() {
        let root = Path::new("/w");
        let listing = b"target/\0extensions/kgw/target/\0node_modules/\0.env\0crates/removed/target/\0dist/targets/\0build/my-target/\0";
        assert_eq!(
            ignored_target_dirs(root, listing),
            vec![
                root.join("target"),
                root.join("extensions/kgw/target"),
                root.join("crates/removed/target"),
            ]
        );
    }

    #[test]
    fn discovery_never_reads_home_or_protected_folders() {
        let home = PathBuf::from("/Users/dev");
        let homes = std::slice::from_ref(&home);
        assert!(shielded(Path::new("/"), homes));
        assert!(shielded(&home, homes));
        assert!(shielded(&home.join("Documents"), homes));
        assert!(shielded(&home.join("Desktop/projects"), homes));
        assert!(!shielded(&home.join("code"), homes));
        assert!(!shielded(Path::new("/private/tmp"), homes));
        assert!(!shielded(&home.join("code"), &[]));
        // A home reached through a symlink is matched as spelled and as
        // resolved.
        let both = [home.clone(), PathBuf::from("/Volumes/Homes/dev")];
        assert!(shielded(Path::new("/Volumes/Homes/dev/Documents/x"), &both));
        assert!(shielded(Path::new("/Volumes/Homes/dev"), &both));
        assert!(!shielded(
            Path::new("/Volumes/Homes/dev/Documents/x"),
            homes
        ));
    }

    #[cfg(unix)]
    #[test]
    fn configured_roots_never_enumerate_shielded_paths_or_aliases() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let home = base.join("home");
        let documents = home.join("Documents");
        let parent = base.join("parent");
        for path in [&home, &documents, &parent] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::create_dir(home.join(".git")).unwrap();
        std::fs::create_dir(documents.join(".git")).unwrap();
        let home_alias = base.join("home-alias");
        let documents_alias = base.join("documents-alias");
        let root_alias = base.join("root-alias");
        symlink(&home, &home_alias).unwrap();
        symlink(&documents, &documents_alias).unwrap();
        symlink("/", &root_alias).unwrap();
        symlink(&documents, parent.join("protected-child")).unwrap();
        let linked_worktree = base.join("linked-worktree");
        std::fs::create_dir(&linked_worktree).unwrap();
        std::fs::write(
            linked_worktree.join(".git"),
            format!("gitdir: {}\n", documents.display()),
        )
        .unwrap();
        let homes = [home.clone()];
        let roots = [
            PathBuf::from("/"),
            home,
            documents,
            home_alias,
            documents_alias,
            root_alias,
        ];
        let deadline = Instant::now() + DISCOVERY_TIME;
        assert!(
            configured_repositories(&roots, deadline, &homes, 0, &|_| {
                panic!("shielded roots must not be probed")
            })
            .is_empty()
        );
        assert!(
            configured_repositories(
                std::slice::from_ref(&parent),
                deadline,
                &homes,
                0,
                &|path| {
                    assert_eq!(path, parent);
                    true
                }
            )
            .is_empty()
        );
        assert!(
            by_repository(
                [(linked_worktree, None)],
                &mut HashSet::new(),
                1,
                deadline,
                &homes,
                Some(&|_| panic!("protected Git directory must not be probed")),
            )
            .is_empty()
        );
    }

    #[test]
    fn configured_root_and_entry_limits_rotate_roots() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let roots: Vec<_> = (0..MAX_REPOSITORY_ROOTS + 5)
            .map(|index| {
                let root = base.join(format!("root-{index}"));
                std::fs::create_dir_all(root.join(".git")).unwrap();
                root
            })
            .collect();
        let mut visited = HashSet::new();
        for turn in 0..roots.len() {
            let found = configured_repositories(
                &roots,
                Instant::now() + DISCOVERY_TIME,
                &[],
                turn as u64,
                &|_| true,
            );
            assert_eq!(found.len(), MAX_REPOSITORY_ROOTS);
            visited.extend(found.into_iter().map(|directory| directory.path));
        }
        assert_eq!(visited, roots.into_iter().collect());

        let crowded = base.join("crowded");
        for index in 0..MAX_REPOSITORY_ENTRIES_PER_ROOT * 2 {
            std::fs::create_dir_all(crowded.join(format!("repo-{index}")).join(".git")).unwrap();
        }
        let found = configured_repositories(
            std::slice::from_ref(&crowded),
            Instant::now() + DISCOVERY_TIME,
            &[],
            0,
            &|_| true,
        );
        assert_eq!(found.len(), MAX_REPOSITORY_ENTRIES_PER_ROOT);
        assert!(
            configured_repositories(&[crowded], Instant::now(), &[], 0, &|_| {
                panic!("expired pass must not probe roots")
            })
            .is_empty()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_parent_eventually_visits_later_entries() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().canonicalize().unwrap();
        let children: HashSet<_> = (0..MAX_REPOSITORY_ENTRIES_PER_ROOT * 2 + 6)
            .map(|index| {
                let child = parent.join(format!("repo-{index}"));
                std::fs::create_dir(&child).unwrap();
                std::fs::write(child.join(".git"), "").unwrap();
                child
            })
            .collect();
        let mut cursors = RepositoryCursors::default();
        let mut visited = HashSet::new();
        for pass in 0..4 {
            let found = configured_repositories_using(
                std::slice::from_ref(&parent),
                Instant::now() + DISCOVERY_TIME,
                &[],
                0,
                &|_| true,
                Some(&mut cursors),
            );
            assert!(found.len() <= MAX_REPOSITORY_ENTRIES_PER_ROOT);
            visited.extend(found.into_iter().map(|directory| directory.path));
            if pass == 0 {
                assert_eq!(visited.len(), MAX_REPOSITORY_ENTRIES_PER_ROOT);
                assert!(
                    configured_repositories_using(
                        std::slice::from_ref(&parent),
                        Instant::now(),
                        &[],
                        0,
                        &|_| panic!("expired pass must not probe roots"),
                        Some(&mut cursors),
                    )
                    .is_empty()
                );
            }
        }
        assert_eq!(visited, children);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_parent_replacement_restarts_its_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let parent = base.join("parent");
        std::fs::create_dir(&parent).unwrap();
        for index in 0..MAX_REPOSITORY_ENTRIES_PER_ROOT * 2 {
            let child = parent.join(format!("old-{index}"));
            std::fs::create_dir(&child).unwrap();
            std::fs::write(child.join(".git"), "").unwrap();
        }
        let mut cursors = RepositoryCursors::default();
        let scan = |cursors: &mut RepositoryCursors| {
            configured_repositories_using(
                std::slice::from_ref(&parent),
                Instant::now() + DISCOVERY_TIME,
                &[],
                0,
                &|_| true,
                Some(cursors),
            )
            .into_iter()
            .map(|directory| directory.path)
            .collect::<HashSet<_>>()
        };
        assert_eq!(scan(&mut cursors).len(), MAX_REPOSITORY_ENTRIES_PER_ROOT);
        std::fs::rename(&parent, base.join("moved")).unwrap();
        std::fs::create_dir(&parent).unwrap();
        let replacement: HashSet<_> = (0..3)
            .map(|index| {
                let child = parent.join(format!("new-{index}"));
                std::fs::create_dir(&child).unwrap();
                std::fs::write(child.join(".git"), "").unwrap();
                child
            })
            .collect();
        assert_eq!(scan(&mut cursors), replacement);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_parent_cursors_are_bounded_and_fair_across_roots() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let mut roots = Vec::new();
        let mut expected = HashSet::new();
        let long_scan = MAX_REPOSITORY_ROOTS * MAX_REPOSITORY_ENTRIES_PER_ROOT + 1;
        for index in 0..MAX_REPOSITORY_ROOTS + 1 {
            let root = base.join(format!("parent-{index}"));
            std::fs::create_dir(&root).unwrap();
            let directories = if index == 0 {
                long_scan
            } else {
                MAX_REPOSITORY_ENTRIES_PER_ROOT + 1
            };
            for child in 0..directories {
                std::fs::create_dir(root.join(format!("repo-{child}"))).unwrap();
            }
            if index != 0 {
                for child in 0..long_scan {
                    std::fs::write(root.join(format!("file-{child}")), "").unwrap();
                }
            }
            let skip = if index == 0 {
                long_scan - 1
            } else {
                MAX_REPOSITORY_ENTRIES_PER_ROOT
            };
            let candidate = std::fs::read_dir(&root)
                .unwrap()
                .skip(skip)
                .map(|entry| entry.unwrap())
                .find(|entry| entry.file_type().unwrap().is_dir())
                .unwrap()
                .path();
            std::fs::write(candidate.join(".git"), "").unwrap();
            roots.push(root);
            expected.insert(candidate);
        }
        let mut cursors = RepositoryCursors::default();
        let mut visited = HashSet::new();
        for turn in 0..roots.len() * 5 {
            let found = configured_repositories_using(
                &roots,
                Instant::now() + DISCOVERY_TIME,
                &[],
                turn as u64,
                &|_| true,
                Some(&mut cursors),
            );
            assert!(cursors.directories.len() <= MAX_REPOSITORY_ROOTS);
            visited.extend(found.into_iter().map(|directory| directory.path));
            if visited == expected {
                break;
            }
        }
        assert_eq!(visited, expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_candidates_wait_for_budget_and_retry_expired_surveys() {
        use std::cell::{Cell, RefCell};

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().canonicalize().unwrap();
        for index in 0..MAX_REPOSITORY_ENTRIES_PER_ROOT * 2 + 6 {
            std::fs::create_dir_all(parent.join(format!("repo-{index}/.git"))).unwrap();
        }
        let roots = [parent];
        let start = Instant::now();
        let deadline = start + DISCOVERY_TIME;
        let now = Cell::new(start);
        let clock = || now.get();
        let pass = ConfiguredPass {
            roots: &roots,
            deadline,
            homes: &[],
            survey_turn: 0,
            is_local: &|_| true,
            now: &clock,
            completed: &HashSet::new(),
        };
        let mut state = ConfiguredDiscovery::default();
        let candidates = configured_candidates_using(
            &roots,
            deadline,
            &[],
            0,
            &|_| true,
            Some(&mut state.cursors),
            CandidateScan {
                max_candidates: MAX_PENDING_CONFIGURED_REPOSITORIES,
                visited: None,
            },
        );
        state.pending.extend(candidates);
        let expected: Vec<_> = state
            .pending
            .iter()
            .map(|candidate| candidate.directory.path.clone())
            .collect();
        assert_eq!(expected.len(), MAX_PENDING_CONFIGURED_REPOSITORIES);
        assert!(
            configured_surveys_using(&pass, 0, &mut state, |_| {
                panic!("a spent step budget must not survey")
            })
            .is_empty()
        );
        now.set(deadline);
        assert!(
            configured_surveys_using(&pass, 1, &mut state, |_| {
                panic!("an expired pass must not survey")
            })
            .is_empty()
        );
        assert_eq!(state.pending.len(), expected.len());

        let checks = Cell::new(0);
        let group_clock = || {
            let count = checks.get();
            checks.set(count + 1);
            if count == 0 { start } else { deadline }
        };
        let group_pass = ConfiguredPass {
            roots: &roots,
            deadline,
            homes: &[],
            survey_turn: 0,
            is_local: &|_| true,
            now: &group_clock,
            completed: &HashSet::new(),
        };
        configured_surveys_using(&group_pass, 1, &mut state, |_| {
            panic!("grouping that exhausts the deadline must not survey")
        });
        let ready: Vec<_> = state
            .pending
            .iter()
            .map(|candidate| candidate.directory.path.clone())
            .collect();
        assert_eq!(ready.len(), expected.len());
        assert_eq!(ready.last(), expected.first());

        let attempts = RefCell::new(Vec::new());
        now.set(start);
        configured_surveys_using(&pass, 1, &mut state, |repositories| {
            attempts
                .borrow_mut()
                .push(repositories[0].start.path.clone());
            now.set(deadline);
            Vec::new()
        });
        assert_eq!(state.pending.len(), expected.len());
        now.set(start);
        for _ in 0..ready.len() {
            configured_surveys_using(&pass, 1, &mut state, |repositories| {
                attempts
                    .borrow_mut()
                    .push(repositories[0].start.path.clone());
                Vec::new()
            });
        }
        assert!(state.pending.is_empty());
        let mut ordered = vec![ready[0].clone()];
        ordered.extend(ready.iter().skip(1).cloned());
        ordered.push(ready[0].clone());
        assert_eq!(*attempts.borrow(), ordered);
        configured_surveys_using(&pass, 1, &mut state, |repositories| {
            assert!(!expected.contains(&repositories[0].start.path));
            Vec::new()
        });
        assert_eq!(state.pending.len(), MAX_PENDING_CONFIGURED_REPOSITORIES - 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_retries_cannot_block_later_candidates() {
        use std::cell::{Cell, RefCell};

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().canonicalize().unwrap();
        for index in 0..MAX_PENDING_CONFIGURED_REPOSITORIES + 2 {
            std::fs::create_dir_all(parent.join(format!("repo-{index}/.git"))).unwrap();
        }
        let roots = [parent];
        let start = Instant::now();
        let deadline = start + DISCOVERY_TIME;
        let now = Cell::new(start);
        let clock = || now.get();
        let pass = ConfiguredPass {
            roots: &roots,
            deadline,
            homes: &[],
            survey_turn: 0,
            is_local: &|_| true,
            now: &clock,
            completed: &HashSet::new(),
        };
        let mut state = ConfiguredDiscovery::default();
        let candidates = configured_candidates_using(
            &roots,
            deadline,
            &[],
            0,
            &|_| true,
            Some(&mut state.cursors),
            CandidateScan {
                max_candidates: MAX_PENDING_CONFIGURED_REPOSITORIES,
                visited: None,
            },
        );
        state.pending.extend(candidates);
        let first_batch: HashSet<_> = state
            .pending
            .iter()
            .map(|candidate| candidate.directory.path.clone())
            .collect();
        assert_eq!(first_batch.len(), MAX_PENDING_CONFIGURED_REPOSITORIES);
        let slow = state.pending.front().unwrap().directory.path.clone();
        let attempts = RefCell::new(Vec::new());
        for _ in 0..MAX_PENDING_CONFIGURED_REPOSITORIES + 8 {
            now.set(start);
            configured_surveys_using(&pass, 1, &mut state, |repositories| {
                let path = repositories[0].start.path.clone();
                if path == slow {
                    now.set(deadline);
                }
                attempts.borrow_mut().push(path);
                Vec::new()
            });
            if attempts
                .borrow()
                .iter()
                .any(|path| !first_batch.contains(path))
            {
                break;
            }
        }
        assert!(
            attempts
                .borrow()
                .iter()
                .any(|path| !first_batch.contains(path))
        );
        assert_eq!(
            attempts
                .borrow()
                .iter()
                .filter(|path| path.as_path() == slow.as_path())
                .count(),
            usize::from(MAX_CONFIGURED_EXPIRED_ATTEMPTS)
        );
        let retried = Cell::new(false);
        for _ in 0..MAX_PENDING_CONFIGURED_REPOSITORIES + 8 {
            now.set(start);
            configured_surveys_using(&pass, 1, &mut state, |repositories| {
                if repositories[0].start.path == slow {
                    retried.set(true);
                }
                Vec::new()
            });
            if retried.get() {
                break;
            }
        }
        assert!(retried.get(), "expired candidate was never rediscovered");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_skips_a_completed_ordinary_survey() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let parent = base.join("parent");
        let repo = parent.join("repo");
        let sibling = base.join("sibling");
        std::fs::create_dir_all(&repo).unwrap();
        commit_and_add_worktree(&repo, &sibling);
        std::fs::rename(&sibling, base.join("moved")).unwrap();
        let deadline = Instant::now() + DISCOVERY_TIME;
        let inventory = git_output(
            &repo,
            &["worktree", "list", "--porcelain", "-z"],
            GIT_TIMEOUT,
            deadline,
            MAX_INVENTORY_BYTES,
        )
        .unwrap();
        assert!(
            parse_worktrees(&inventory)
                .iter()
                .any(|tree| tree.path == sibling && tree.prunable)
        );
        let mut seen = HashSet::new();
        let ordinary = by_repository([(repo.clone(), None)], &mut seen, 1, deadline, &[], None);
        assert_eq!(ordinary.len(), 1);
        let key = ordinary[0].common.repository_key();
        let mut completed = HashSet::new();
        assert_eq!(
            survey_all(
                &ordinary,
                deadline,
                &[],
                0,
                true,
                None,
                Some(&mut completed)
            )
            .len(),
            1
        );
        assert!(completed.contains(&key));
        let roots = [parent];
        let pass = ConfiguredPass {
            roots: &roots,
            deadline,
            homes: &[],
            survey_turn: 0,
            is_local: &|_| true,
            now: &Instant::now,
            completed: &completed,
        };
        let mut state = ConfiguredDiscovery::default();
        let called = Cell::new(false);
        configured_surveys_using(&pass, 1, &mut state, |_| {
            called.set(true);
            Vec::new()
        });
        assert!(!called.get(), "completed ordinary survey was repeated");

        let mut expired = HashSet::new();
        assert!(
            survey_all(
                &ordinary,
                Instant::now(),
                &[],
                0,
                true,
                None,
                Some(&mut expired)
            )
            .is_empty()
        );
        assert!(expired.is_empty());
        std::fs::write(repo.join(".git/index"), b"invalid index").unwrap();
        let mut incomplete = HashSet::new();
        assert_eq!(
            survey_all(
                &ordinary,
                deadline,
                &[],
                0,
                true,
                None,
                Some(&mut incomplete)
            )
            .len(),
            1
        );
        assert!(!incomplete.contains(&key));
        let retry = ConfiguredPass {
            roots: &roots,
            deadline,
            homes: &[],
            survey_turn: 0,
            is_local: &|_| true,
            now: &Instant::now,
            completed: &incomplete,
        };
        let mut state = ConfiguredDiscovery::default();
        configured_surveys_using(&retry, 1, &mut state, |_| {
            called.set(true);
            Vec::new()
        });
        assert!(called.get(), "unfinished ordinary survey was not retried");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_batches_keep_per_root_entry_limit() {
        use std::cell::RefCell;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let roots: Vec<_> = (0..2)
            .map(|index| {
                let root = base.join(format!("parent-{index}"));
                for child in 0..MAX_REPOSITORY_ENTRIES_PER_ROOT + 8 {
                    std::fs::create_dir_all(root.join(format!("repo-{child}/.git"))).unwrap();
                }
                root
            })
            .collect();
        let deadline = Instant::now() + DISCOVERY_TIME;
        let pass = ConfiguredPass {
            roots: &roots,
            deadline,
            homes: &[],
            survey_turn: 0,
            is_local: &|_| true,
            now: &Instant::now,
            completed: &HashSet::new(),
        };
        let mut state = ConfiguredDiscovery::default();
        let visited = RefCell::new(HashSet::new());
        configured_surveys_using(&pass, 100, &mut state, |repositories| {
            visited
                .borrow_mut()
                .insert(repositories[0].start.path.clone());
            Vec::new()
        });
        assert_eq!(visited.borrow().len(), MAX_REPOSITORY_ENTRIES_PER_ROOT * 2);
        for root in &roots {
            assert_eq!(
                visited
                    .borrow()
                    .iter()
                    .filter(|path| path.parent() == Some(root.as_path()))
                    .count(),
                MAX_REPOSITORY_ENTRIES_PER_ROOT
            );
        }
        configured_surveys_using(&pass, 100, &mut state, |repositories| {
            visited
                .borrow_mut()
                .insert(repositories[0].start.path.clone());
            Vec::new()
        });
        assert_eq!(
            visited.borrow().len(),
            (MAX_REPOSITORY_ENTRIES_PER_ROOT + 8) * 2
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_scan_rotation_advances_after_budget_limited_backlog() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let first = base.join("first");
        let second = base.join("second");
        for index in 0..MAX_REPOSITORY_ENTRIES_PER_ROOT * 2 {
            std::fs::create_dir_all(first.join(format!("repo-{index}/.git"))).unwrap();
        }
        let later = second.join("later");
        std::fs::create_dir_all(later.join(".git")).unwrap();
        let roots = [first, second];
        let deadline = Instant::now() + DISCOVERY_TIME;
        let mut state = ConfiguredDiscovery::default();
        let visited = Cell::new(false);
        for turn in 0..=MAX_REPOSITORY_ENTRIES_PER_ROOT {
            let pass = ConfiguredPass {
                roots: &roots,
                deadline,
                homes: &[],
                survey_turn: turn as u64,
                is_local: &|_| true,
                now: &Instant::now,
                completed: &HashSet::new(),
            };
            configured_surveys_using(&pass, 1, &mut state, |repositories| {
                if repositories[0].start.path == later {
                    visited.set(true);
                }
                Vec::new()
            });
        }
        assert!(visited.get());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_pending_candidate_is_discarded_when_parent_or_child_is_replaced() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let parent = base.join("parent");
        let repo = parent.join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let roots = [parent.clone()];
        let deadline = Instant::now() + DISCOVERY_TIME;
        let pass = ConfiguredPass {
            roots: &roots,
            deadline,
            homes: &[],
            survey_turn: 0,
            is_local: &|_| true,
            now: &Instant::now,
            completed: &HashSet::new(),
        };
        let mut state = ConfiguredDiscovery::default();
        let candidates = configured_candidates_using(
            &roots,
            deadline,
            &[],
            0,
            &|_| true,
            Some(&mut state.cursors),
            CandidateScan {
                max_candidates: MAX_REPOSITORY_ENTRIES_PER_ROOT,
                visited: None,
            },
        );
        state.pending.extend(candidates);
        let old_identity = state.pending.front().unwrap().directory.identity;
        std::fs::rename(&parent, base.join("moved")).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let new_identity = kache_fs::directory_identity(&repo).unwrap();
        assert_ne!(old_identity, new_identity);
        let surveyed = Cell::new(false);
        configured_surveys_using(&pass, 1, &mut state, |repositories| {
            assert_eq!(repositories[0].start.identity, new_identity);
            surveyed.set(true);
            Vec::new()
        });
        assert!(surveyed.get());

        let candidates = configured_candidates_using(
            &roots,
            deadline,
            &[],
            0,
            &|_| true,
            Some(&mut state.cursors),
            CandidateScan {
                max_candidates: MAX_REPOSITORY_ENTRIES_PER_ROOT,
                visited: None,
            },
        );
        state.pending.extend(candidates);
        assert_eq!(
            state.pending.front().unwrap().directory.identity,
            new_identity
        );
        std::fs::rename(&repo, base.join("moved-repo")).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let latest_identity = kache_fs::directory_identity(&repo).unwrap();
        assert_ne!(new_identity, latest_identity);
        surveyed.set(false);
        configured_surveys_using(&pass, 1, &mut state, |repositories| {
            assert_eq!(repositories[0].start.identity, latest_identity);
            surveyed.set(true);
            Vec::new()
        });
        assert!(surveyed.get());
    }

    #[test]
    fn configured_parent_without_pinned_cursors_restarts_each_pass() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let parent = base.join("parent");
        let original = base.join("original");
        let replacement = base.join("replacement");
        std::fs::create_dir(&parent).unwrap();
        std::fs::create_dir(&replacement).unwrap();
        for index in 0..MAX_REPOSITORY_ENTRIES_PER_ROOT * 2 {
            let child = parent.join(format!("old-{index}"));
            std::fs::create_dir(&child).unwrap();
            std::fs::write(child.join(".git"), "").unwrap();
        }
        for index in 0..3 {
            let child = replacement.join(format!("new-{index}"));
            std::fs::create_dir(&child).unwrap();
            std::fs::write(child.join(".git"), "").unwrap();
        }
        let scan = || {
            configured_repositories_using(
                std::slice::from_ref(&parent),
                Instant::now() + DISCOVERY_TIME,
                &[],
                0,
                &|_| true,
                None,
            )
            .into_iter()
            .map(|directory| directory.path)
            .collect::<HashSet<_>>()
        };
        let first = scan();
        assert_eq!(first.len(), MAX_REPOSITORY_ENTRIES_PER_ROOT);
        std::fs::rename(&parent, &original).unwrap();
        std::fs::rename(&replacement, &parent).unwrap();
        let second = scan();
        assert_eq!(second.len(), 3);
        assert!(second.iter().all(|path| !first.contains(path)));
        std::fs::rename(&parent, &replacement).unwrap();
        std::fs::rename(&original, &parent).unwrap();
        assert_eq!(scan(), first);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn replaced_incumbent_cursors_do_not_starve_waiting_parent() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let moved = base.join("moved");
        std::fs::create_dir(&moved).unwrap();
        let create_incumbent = |root: &Path| {
            std::fs::create_dir(root).unwrap();
            for index in 0..MAX_REPOSITORY_ENTRIES_PER_ROOT * 2 {
                std::fs::write(root.join(format!("file-{index}")), "").unwrap();
            }
        };
        let mut roots: Vec<_> = (0..MAX_REPOSITORY_ROOTS)
            .map(|index| {
                let root = base.join(format!("incumbent-{index}"));
                create_incumbent(&root);
                root
            })
            .collect();
        let waiting = base.join("waiting");
        std::fs::create_dir(&waiting).unwrap();
        let expected: HashSet<_> = (0..MAX_REPOSITORY_ENTRIES_PER_ROOT * 2 + 6)
            .map(|index| {
                let child = waiting.join(format!("repo-{index}"));
                std::fs::create_dir(&child).unwrap();
                std::fs::write(child.join(".git"), "").unwrap();
                child
            })
            .collect();
        roots.push(waiting);
        let mut cursors = RepositoryCursors::default();
        let scan = |turn, cursors: &mut RepositoryCursors| {
            configured_repositories_using(
                &roots,
                Instant::now() + DISCOVERY_TIME,
                &[],
                turn,
                &|_| true,
                Some(cursors),
            )
        };
        assert!(scan(0, &mut cursors).is_empty());
        assert_eq!(cursors.directories.len(), MAX_REPOSITORY_ROOTS);
        let mut visited = HashSet::new();
        for turn in 1..=4 {
            for (index, root) in roots[..MAX_REPOSITORY_ROOTS].iter().enumerate() {
                std::fs::rename(root, moved.join(format!("{turn}-{index}"))).unwrap();
                create_incumbent(root);
            }
            visited.extend(scan(turn, &mut cursors).into_iter().map(|item| item.path));
            assert!(cursors.directories.len() <= MAX_REPOSITORY_ROOTS);
        }
        assert_eq!(visited, expected);
    }

    #[test]
    fn porcelain_parser_keeps_state_with_each_worktree() {
        let trees = parse_worktrees(
            b"worktree /repo\0HEAD abc\0\0worktree /other\0locked offline\0\0worktree /old\0prunable missing\0\0worktree /bare\0bare\0\0",
        );
        assert_eq!(trees.len(), 4);
        assert_eq!(trees[0].path, Path::new("/repo"));
        assert!(!trees[0].locked);
        assert!(trees[1].locked);
        assert!(trees[2].prunable);
        assert!(trees[3].bare);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn porcelain_parser_drops_zero_head_without_an_unborn_branch() {
        let trees = parse_worktrees(
            b"worktree /unreadable\0HEAD 0000000000000000000000000000000000000000\0detached\0\0worktree /unborn\0HEAD 0000000000000000000000000000000000000000\0branch refs/heads/main\0\0worktree /known\0HEAD 1000000000000000000000000000000000000000\0detached\0\0",
        );
        assert_eq!(
            trees
                .iter()
                .map(|tree| tree.path.as_path())
                .collect::<Vec<_>>(),
            [Path::new("/unborn"), Path::new("/known")]
        );
    }

    #[test]
    fn a_workspace_at_a_worktree_root_maps_without_a_trailing_separator() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        for path in [&first, &second] {
            std::fs::create_dir_all(path).unwrap();
            std::fs::write(path.join("Cargo.toml"), "").unwrap();
        }
        let tree = |path: &Path| Worktree {
            path: path.to_path_buf(),
            bare: false,
            locked: false,
            prunable: false,
        };
        let mapped = sibling_workspaces(&first, &[tree(&first), tree(&second)]);
        assert_eq!(mapped, vec![first.clone(), second.clone()]);
        assert!(
            mapped
                .iter()
                .all(|path| !path.to_string_lossy().ends_with(std::path::MAIN_SEPARATOR))
        );
    }

    #[test]
    fn maps_a_nested_workspace_only_into_available_worktrees() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        let locked = dir.path().join("locked");
        let no_manifest = dir.path().join("no-manifest");
        for path in [&first, &second, &locked] {
            std::fs::create_dir_all(path.join("rust")).unwrap();
            std::fs::write(path.join("rust/Cargo.toml"), "").unwrap();
        }
        std::fs::create_dir_all(no_manifest.join("rust")).unwrap();
        let trees = vec![
            Worktree {
                path: first.clone(),
                bare: false,
                locked: false,
                prunable: false,
            },
            Worktree {
                path: second.clone(),
                bare: false,
                locked: false,
                prunable: false,
            },
            Worktree {
                path: locked,
                bare: false,
                locked: true,
                prunable: false,
            },
            Worktree {
                path: no_manifest,
                bare: false,
                locked: false,
                prunable: false,
            },
        ];
        assert_eq!(
            sibling_workspaces(&first.join("rust"), &trees),
            vec![first.join("rust"), second.join("rust")]
        );
    }

    fn commit_and_add_worktree(repo: &Path, worktree: &Path) {
        git(repo, &["init", "-q"]);
        std::fs::write(repo.join(".gitignore"), "target/\n").unwrap();
        git(repo, &["add", ".gitignore"]);
        git(
            repo,
            &[
                "-c",
                "user.name=Kache Test",
                "-c",
                "user.email=kache@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "base",
            ],
        );
        git(
            repo,
            &[
                "worktree",
                "add",
                "-q",
                "--detach",
                worktree.to_str().unwrap(),
            ],
        );
    }

    #[cfg(unix)]
    fn assert_repository_rejects_fifo(common: bool, bare: bool) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let git_dir = dir.path().join("git-dir");
        let common_dir = dir.path().join("common-dir");
        for path in [&repo, &git_dir, &common_dir] {
            std::fs::create_dir(path).unwrap();
        }
        let (fifo, contents) = if bare {
            std::fs::write(repo.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            let contents = format!("{}\n", common_dir.display());
            std::fs::write(repo.join("commondir"), &contents).unwrap();
            (repo.join("fifo-replacement"), contents)
        } else if common {
            std::fs::write(
                repo.join(".git"),
                format!("gitdir: {}\n", git_dir.display()),
            )
            .unwrap();
            (
                git_dir.join("commondir"),
                format!("{}\n", common_dir.display()),
            )
        } else {
            (
                repo.join(".git"),
                format!("gitdir: {}\n", git_dir.display()),
            )
        };
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let _reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        let mut writer = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        writer.write_all(contents.as_bytes()).unwrap();
        drop(writer);
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "worktree_discovery::tests::repository_fifo_child",
                "--ignored",
                "--nocapture",
            ])
            .env("KACHE_TEST_FIFO_REPOSITORY", &repo)
            .env("KACHE_TEST_FIFO_BARE", if bare { "1" } else { "0" })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let timed_out = loop {
            if child.try_wait().unwrap().is_some() {
                break false;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                break true;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            !timed_out && output.status.success() && stdout.contains("1 passed"),
            "FIFO at {} timed out: {timed_out}; stdout: {stdout}; stderr: {}",
            fifo.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn bare_repository_rejects_symlinked_commondir() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("bare");
        std::fs::create_dir(&repo).unwrap();
        let repo = repo.canonicalize().unwrap();
        git(&repo, &["init", "--bare", "-q"]);
        let deadline = Instant::now() + DISCOVERY_TIME;
        assert_eq!(
            bare_repository(&repo, deadline, &[], &|_| true),
            Some(repo.clone())
        );
        let metadata = dir.path().join("commondir");
        std::fs::write(&metadata, ".\n").unwrap();
        symlink(&metadata, repo.join("commondir")).unwrap();
        assert_eq!(bare_repository(&repo, deadline, &[], &|_| true), None);
    }

    #[cfg(unix)]
    #[test]
    fn repository_rejects_dot_git_fifo_without_blocking() {
        assert_repository_rejects_fifo(false, false);
    }

    #[cfg(unix)]
    #[test]
    fn repository_rejects_commondir_fifo_without_blocking() {
        assert_repository_rejects_fifo(true, false);
    }

    #[cfg(unix)]
    #[test]
    fn bare_repository_rejects_commondir_fifo_without_blocking() {
        assert_repository_rejects_fifo(true, true);
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "subprocess fixture for FIFO metadata"]
    fn repository_fifo_child() {
        let repo = PathBuf::from(std::env::var_os("KACHE_TEST_FIFO_REPOSITORY").unwrap());
        if std::env::var_os("KACHE_TEST_FIFO_BARE").as_deref() == Some(std::ffi::OsStr::new("1")) {
            let common_file = repo.join("commondir");
            let replacement = repo.join("fifo-replacement");
            let is_local = |path: &Path| {
                if path == common_file {
                    std::fs::rename(&replacement, &common_file).unwrap();
                }
                true
            };
            assert_eq!(
                bare_repository(&repo, Instant::now() + DISCOVERY_TIME, &[], &is_local),
                None
            );
            assert!(!replacement.exists());
        } else {
            assert_eq!(repository_of(&repo, &[], None), None);
        }
    }

    #[cfg(unix)]
    fn git_metadata_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let repo = base.join("repo");
        let git_dir = base.join("git-dir");
        let common = base.join("common");
        for path in [&repo, &git_dir, &common] {
            std::fs::create_dir(path).unwrap();
        }
        std::fs::write(
            repo.join(".git"),
            format!("gitdir: {}\n", git_dir.display()),
        )
        .unwrap();
        (dir, repo, git_dir, common)
    }

    #[cfg(unix)]
    #[test]
    fn repository_accepts_bounded_git_metadata_and_rejects_oversized_files() {
        let (_dir, repo, git_dir, common) = git_metadata_fixture();
        let padded = |text: String| {
            let mut text = text;
            text.push_str(&" ".repeat((1 << 16) - text.len()));
            text
        };
        let mut dot_git = padded(format!("gitdir: {}", git_dir.display()));
        std::fs::write(repo.join(".git"), &dot_git).unwrap();
        assert_eq!(repository_of(&repo, &[], None), Some(git_dir.clone()));
        dot_git.push(' ');
        std::fs::write(repo.join(".git"), &dot_git).unwrap();
        assert_eq!(repository_of(&repo, &[], None), None);

        std::fs::write(repo.join(".git"), format!("gitdir: {}", git_dir.display())).unwrap();
        let mut commondir = padded(common.display().to_string());
        std::fs::write(git_dir.join("commondir"), &commondir).unwrap();
        assert_eq!(repository_of(&repo, &[], None), Some(common));
        commondir.push(' ');
        std::fs::write(git_dir.join("commondir"), &commondir).unwrap();
        assert_eq!(repository_of(&repo, &[], None), None);
    }

    #[cfg(unix)]
    #[test]
    fn repository_rejects_invalid_or_symlinked_dot_git_files() {
        use std::os::unix::fs::symlink;

        let (dir, repo, git_dir, _) = git_metadata_fixture();
        let dot_git = repo.join(".git");
        std::fs::write(&dot_git, b"gitdir: \xff").unwrap();
        assert_eq!(repository_of(&repo, &[], None), None);
        let target = dir.path().join("git-file");
        std::fs::write(&target, format!("gitdir: {}", git_dir.display())).unwrap();
        std::fs::remove_file(&dot_git).unwrap();
        symlink(target, &dot_git).unwrap();
        assert_eq!(repository_of(&repo, &[], None), None);
    }

    #[cfg(unix)]
    #[test]
    fn repository_rejects_invalid_or_special_commondir_instead_of_falling_back() {
        use std::os::unix::fs::symlink;
        use std::os::unix::net::UnixListener;

        let (dir, repo, git_dir, common) = git_metadata_fixture();
        let commondir = git_dir.join("commondir");
        assert_eq!(repository_of(&repo, &[], None), Some(git_dir));
        std::fs::write(&commondir, b"\xff").unwrap();
        assert_eq!(repository_of(&repo, &[], None), None);
        std::fs::remove_file(&commondir).unwrap();
        let target = dir.path().join("common-file");
        std::fs::write(&target, common.display().to_string()).unwrap();
        symlink(&target, &commondir).unwrap();
        assert_eq!(repository_of(&repo, &[], None), None);
        std::fs::remove_file(&commondir).unwrap();
        symlink(dir.path().join("missing"), &commondir).unwrap();
        assert_eq!(repository_of(&repo, &[], None), None);
        std::fs::remove_file(&commondir).unwrap();
        std::fs::create_dir(&commondir).unwrap();
        assert_eq!(repository_of(&repo, &[], None), None);
        std::fs::remove_dir(&commondir).unwrap();
        let _socket = UnixListener::bind(&commondir).unwrap();
        assert_eq!(repository_of(&repo, &[], None), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_repository_refuses_hidden_home_common_dir_and_accepts_safe_common_dir() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let home = base.join("home");
        let hidden_common = home.join(".config/private-git");
        let configured = base.join("configured");
        let repo = configured.join("repo");
        let git_dir = configured.join("git-dir");
        let common = configured.join("common");
        for path in [&hidden_common, &repo, &git_dir, &common] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::write(
            repo.join(".git"),
            format!("gitdir: {}\n", git_dir.display()),
        )
        .unwrap();
        let homes = [home];
        let deadline = Instant::now() + DISCOVERY_TIME;
        let candidates = configured_repositories(
            std::slice::from_ref(&configured),
            deadline,
            &homes,
            0,
            &|_| true,
        );
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].path, repo);
        let starts = || [(repo.clone(), None)];
        std::fs::write(
            git_dir.join("commondir"),
            hidden_common.display().to_string(),
        )
        .unwrap();
        assert!(
            by_repository(
                starts(),
                &mut HashSet::new(),
                1,
                deadline,
                &homes,
                Some(&|_| true)
            )
            .is_empty()
        );
        std::fs::write(git_dir.join("commondir"), common.display().to_string()).unwrap();
        let mut seen = HashSet::new();
        let grouped = by_repository(starts(), &mut seen, 1, deadline, &homes, Some(&|_| true));
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].common.path, common);
        assert_eq!(seen, HashSet::from([grouped[0].common.repository_key()]));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn grant_approval_refuses_protected_aliases_and_nonlocal_paths() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let hidden = home.join(".config/private");
        let documents = home.join("Documents/private");
        let safe = home.join("code/repo");
        for path in [&hidden, &documents, &safe] {
            std::fs::create_dir_all(path).unwrap();
        }
        let alias = dir.path().join("hidden-alias");
        let safe_alias = dir.path().join("safe-alias");
        symlink(&hidden, &alias).unwrap();
        symlink(&safe, &safe_alias).unwrap();
        let homes = [home.clone()];
        for path in [&home, &hidden, &documents, &alias] {
            assert!(
                approve_directory(path, &homes, &|_| panic!("protected path was probed")).is_none()
            );
        }
        assert!(approve_directory(&safe, &homes, &|_| false).is_none());
        assert!(approve_directory(&safe, &homes, &|_| true).is_some());
        assert!(approve_directory(&safe_alias, &homes, &|_| true).is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approval_refuses_hidden_bind_aliases_and_accepts_safe_bind_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let output = Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "--fork"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "worktree_discovery::tests::approval_bind_mount_child",
                "--ignored",
                "--nocapture",
            ])
            .env("KACHE_TEST_BIND_ROOT", dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "private mount namespace fixture"]
    fn approval_bind_mount_child() {
        use std::ffi::{CString, OsString};
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let root = PathBuf::from(std::env::var_os("KACHE_TEST_BIND_ROOT").unwrap());
        let home = root.join("home");
        let hidden = home.join(".config/private");
        let safe = root.join(OsString::from_vec(b"safe \t\n\\-\xff".to_vec()));
        let hidden_alias = root.join("hidden-alias");
        let safe_alias = root.join("safe alias");
        let containing = root.join("containing");
        let nested_alias = containing.join("nested");
        let dynamic = root.join("dynamic");
        let dynamic_nested = dynamic.join("nested");
        let extra_safe_alias = root.join("extra-safe-alias");
        for path in [
            &hidden,
            &safe,
            &hidden_alias,
            &safe_alias,
            &nested_alias,
            &dynamic_nested,
            &extra_safe_alias,
        ] {
            std::fs::create_dir_all(path).unwrap();
        }
        let bind = |source: &Path, target: &Path| {
            let source = CString::new(source.as_os_str().as_bytes()).unwrap();
            let target = CString::new(target.as_os_str().as_bytes()).unwrap();
            // SAFETY: paths are live C strings, and this child has a private mount namespace.
            let result = unsafe {
                libc::mount(
                    source.as_ptr(),
                    target.as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                )
            };
            assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
        };
        bind(&hidden, &hidden_alias);
        bind(&safe, &safe_alias);
        bind(&hidden, &nested_alias);
        let homes = [home];
        assert!(approve_directory(&hidden_alias, &homes, &|_| true).is_none());
        let fd = std::fs::File::open(&safe_alias).unwrap();
        assert_eq!(mount_is_safe(&fd, &homes), Some(true));
        assert!(approve_directory(&safe_alias, &homes, &|_| true).is_some());
        assert!(approve_directory(&containing, &homes, &|_| true).is_none());
        let approved = approve_directory(&dynamic, &homes, &|_| true).unwrap();
        bind(&safe, &extra_safe_alias);
        assert!(approved.verify());
        bind(&hidden, &dynamic_nested);
        assert!(!approved.verify());
        assert!(!approved.verify());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approved_directory_keeps_its_object_after_path_replacement() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let approved_path = dir.path().join("approved");
        let moved = dir.path().join("moved");
        let home = dir.path().join("home");
        let protected = home.join(".config/private");
        std::fs::create_dir(&approved_path).unwrap();
        std::fs::create_dir_all(&protected).unwrap();
        std::fs::write(approved_path.join("marker"), "approved").unwrap();
        std::fs::write(protected.join("marker"), "protected").unwrap();
        let approved =
            approve_directory(&approved_path, std::slice::from_ref(&home), &|_| true).unwrap();
        // SAFETY: approved owns a live descriptor and fcntl only inspects it.
        let (flags, fd_flags) = unsafe {
            (
                libc::fcntl(approved.file.as_raw_fd(), libc::F_GETFL),
                libc::fcntl(approved.file.as_raw_fd(), libc::F_GETFD),
            )
        };
        assert_ne!(flags, -1);
        assert_ne!(fd_flags, -1);
        assert_eq!(flags & libc::O_PATH, libc::O_PATH);
        assert_eq!(flags & libc::O_DIRECTORY, libc::O_DIRECTORY);
        assert_eq!(fd_flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
        std::fs::rename(&approved_path, &moved).unwrap();
        symlink(&protected, &approved_path).unwrap();
        assert!(approved.verify());
        assert_ne!(
            kache_fs::handle_identity(&approved.file).unwrap(),
            kache_fs::directory_identity(&protected).unwrap()
        );
        assert_eq!(
            std::fs::read_to_string(format!(
                "/proc/self/fd/{}/marker",
                approved.file.as_raw_fd()
            ))
            .unwrap(),
            "approved"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approval_never_accepts_replacement_after_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("repo");
        let moved = dir.path().join("moved");
        std::fs::create_dir(&path).unwrap();
        let original = kache_fs::directory_identity(&path).unwrap();
        let replace = || {
            std::fs::rename(&path, &moved).unwrap();
            std::fs::create_dir(&path).unwrap();
        };
        if let Some(approved) = approve_directory_after_resolution(&path, &[], &|_| true, &replace)
        {
            assert_eq!(
                approved.identity, original,
                "accepted replacement directory"
            );
        }
        assert!(moved.is_dir());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn child_approval_stays_bound_when_parent_is_replaced_after_resolution() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        let moved = dir.path().join("moved");
        std::fs::create_dir_all(parent.join("repo")).unwrap();
        let identity = kache_fs::directory_identity(&parent.join("repo")).unwrap();
        let approved_parent = approve_directory(&parent, &[], &|_| true).unwrap();
        let replace = || {
            std::fs::rename(&parent, &moved).unwrap();
            std::fs::create_dir_all(parent.join("repo")).unwrap();
        };
        let child = approve_directory_after_resolution(
            &approved_parent.access_path().join("repo"),
            &[],
            &|_| true,
            &replace,
        )
        .unwrap();
        assert_eq!(child.identity, identity, "accepted a replacement child");
    }

    #[cfg(target_os = "linux")]
    fn watch_opens(paths: &[PathBuf]) -> std::fs::File {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;

        // SAFETY: a successful inotify_init1 returns a new owned descriptor.
        let raw = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(raw >= 0);
        // SAFETY: raw is a newly created descriptor and is owned only by this File.
        let events = unsafe { std::fs::File::from_raw_fd(raw) };
        for path in paths {
            let path = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: the descriptor is live and path is a NUL-terminated pathname.
            assert!(
                unsafe {
                    libc::inotify_add_watch(events.as_raw_fd(), path.as_ptr(), libc::IN_OPEN)
                } >= 0
            );
        }
        events
    }

    #[cfg(target_os = "linux")]
    fn assert_unopened_and_watch_is_live(mut events: std::fs::File, paths: &[PathBuf]) {
        let mut buffer = [0; 4096];
        assert_eq!(
            events.read(&mut buffer).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        for path in paths {
            drop(std::fs::File::open(path).unwrap());
            assert!(events.read(&mut buffer).unwrap() > 0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn enumerated_repository_stays_bound_when_parent_is_replaced() {
        use std::os::unix::fs::symlink;

        for configured in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let parent = dir.path().join("parent");
            let moved = dir.path().join("moved");
            let home = dir.path().join("home");
            let protected = home.join(".config/private");
            std::fs::create_dir(&parent).unwrap();
            for index in 0..=MAX_REPOSITORY_ENTRIES_PER_ROOT {
                std::fs::create_dir(parent.join(format!("repo-{index}"))).unwrap();
            }
            let repo = std::fs::read_dir(&parent)
                .unwrap()
                .nth(MAX_REPOSITORY_ENTRIES_PER_ROOT)
                .unwrap()
                .unwrap()
                .path();
            let replacement = protected.join(repo.file_name().unwrap());
            std::fs::create_dir(repo.join(".git")).unwrap();
            std::fs::create_dir_all(replacement.join(".git")).unwrap();
            for name in ["HEAD", "config"] {
                std::fs::write(repo.join(".git").join(name), "original").unwrap();
                std::fs::write(replacement.join(".git").join(name), "protected").unwrap();
            }
            let identity = kache_fs::directory_identity(&repo).unwrap();
            let common_identity = kache_fs::directory_identity(&repo.join(".git")).unwrap();
            let watched = [
                replacement.join(".git/HEAD"),
                replacement.join(".git/config"),
            ];
            let events = watch_opens(&watched);
            let deadline = Instant::now() + DISCOVERY_TIME;
            let homes = [home];
            let children: Vec<_> = if configured {
                let mut cursors = RepositoryCursors::default();
                let scan = |cursors: &mut RepositoryCursors| {
                    configured_repositories_using(
                        std::slice::from_ref(&parent),
                        deadline,
                        &homes,
                        0,
                        &|_| true,
                        Some(cursors),
                    )
                };
                assert!(scan(&mut cursors).is_empty());
                scan(&mut cursors)
            } else {
                repositories_in(parent.clone(), deadline, &homes).collect()
            };
            assert_eq!(children.len(), 1);
            std::fs::rename(&parent, &moved).unwrap();
            symlink(&protected, &parent).unwrap();
            let grouped = by_repository(
                children.into_iter().map(|child| (child, None)),
                &mut HashSet::new(),
                1,
                deadline,
                &homes,
                None,
            );
            assert_eq!(grouped.len(), 1, "original child was lost during grouping");
            assert_eq!(grouped[0].start.identity, identity);
            assert_eq!(grouped[0].common.identity, common_identity);
            assert_unopened_and_watch_is_live(events, &watched);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_bare_repository_stays_bound_after_parent_replacement() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        let moved = dir.path().join("moved");
        let home = dir.path().join("home");
        let protected = home.join(".config/private");
        let repo = parent.join("repo");
        let replacement = protected.join("repo");
        for path in [&repo, &replacement] {
            std::fs::create_dir_all(path).unwrap();
            git(path, &["init", "--bare", "-q"]);
        }
        let identity = kache_fs::directory_identity(&repo).unwrap();
        let watched = [replacement.join("HEAD"), replacement.join("config")];
        let events = watch_opens(&watched);
        let deadline = Instant::now() + DISCOVERY_TIME;
        let homes = [home];
        let children =
            configured_repositories(std::slice::from_ref(&parent), deadline, &homes, 0, &|_| {
                true
            });
        assert_eq!(children.len(), 1);
        std::fs::rename(&parent, &moved).unwrap();
        symlink(&protected, &parent).unwrap();
        let grouped = by_repository(
            children.into_iter().map(|child| (child, None)),
            &mut HashSet::new(),
            1,
            deadline,
            &homes,
            Some(&|_| true),
        );
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].start.identity, identity);
        assert_eq!(grouped[0].common.identity, identity);
        assert_unopened_and_watch_is_live(events, &watched);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn grouping_distinguishes_repositories_that_reuse_a_path() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        let moved = dir.path().join("moved");
        let repo = parent.join("repo");
        let git = repo.join(".git");
        std::fs::create_dir_all(&git).unwrap();
        let first = approve_directory(&repo, &[], &|_| true).unwrap();
        let swapped = Cell::new(false);
        let local = |path: &Path| {
            if path == git && !swapped.replace(true) {
                std::fs::rename(&parent, &moved).unwrap();
                std::fs::create_dir_all(&git).unwrap();
            }
            true
        };
        let starts = std::iter::once((first, None)).chain(std::iter::once_with(|| {
            (approve_directory(&repo, &[], &|_| true).unwrap(), None)
        }));
        let mut seen = HashSet::new();
        let grouped = by_repository(
            starts,
            &mut seen,
            2,
            Instant::now() + DISCOVERY_TIME,
            &[],
            Some(&local),
        );
        assert!(swapped.get());
        assert_eq!(grouped.len(), 2);
        assert_eq!(seen.len(), 2);
        assert_eq!(grouped[0].common.path, grouped[1].common.path);
        assert_ne!(grouped[0].common.identity, grouped[1].common.identity);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn relative_git_metadata_stays_bound_after_parent_replacement() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        let moved = dir.path().join("moved");
        let home = dir.path().join("home");
        let protected = home.join(".config/private");
        let repo = parent.join("repo");
        let replacement = protected.join("repo");
        for base in [&parent, &protected] {
            std::fs::create_dir_all(base.join("repo")).unwrap();
            std::fs::create_dir_all(base.join("shared/worktrees/tree")).unwrap();
            std::fs::write(base.join("repo/.git"), "gitdir: ../shared/worktrees/tree\n").unwrap();
            std::fs::write(base.join("shared/worktrees/tree/commondir"), "../..\n").unwrap();
            for name in ["HEAD", "config"] {
                std::fs::write(base.join("shared").join(name), "metadata").unwrap();
            }
        }
        let identity = kache_fs::directory_identity(&repo).unwrap();
        let common_identity = kache_fs::directory_identity(&parent.join("shared")).unwrap();
        let watched = [
            replacement.join(".git"),
            protected.join("shared/worktrees/tree/commondir"),
            protected.join("shared/HEAD"),
            protected.join("shared/config"),
        ];
        let events = watch_opens(&watched);
        let deadline = Instant::now() + DISCOVERY_TIME;
        let homes = [home];
        let children: Vec<_> = repositories_in(parent.clone(), deadline, &homes).collect();
        assert_eq!(children.len(), 1);
        std::fs::rename(&parent, &moved).unwrap();
        symlink(&protected, &parent).unwrap();
        let grouped = by_repository(
            children.into_iter().map(|child| (child, None)),
            &mut HashSet::new(),
            1,
            deadline,
            &homes,
            None,
        );
        assert_eq!(grouped.len(), 1);
        assert_eq!(grouped[0].start.identity, identity);
        assert_eq!(grouped[0].common.identity, common_identity);
        assert_unopened_and_watch_is_live(events, &watched);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn absolute_metadata_rejects_a_protected_replacement_before_reading_it() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        let moved = dir.path().join("moved");
        let home = dir.path().join("home");
        let protected = home.join(".config/private");
        let repo = parent.join("repo");
        let common = parent.join("shared");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&common).unwrap();
        std::fs::create_dir_all(protected.join("shared")).unwrap();
        std::fs::write(repo.join(".git"), format!("gitdir: {}\n", common.display())).unwrap();
        let watched = [
            protected.join("shared/commondir"),
            protected.join("shared/HEAD"),
            protected.join("shared/config"),
        ];
        for path in &watched {
            std::fs::write(path, "protected").unwrap();
        }
        let events = watch_opens(&watched);
        let deadline = Instant::now() + DISCOVERY_TIME;
        let homes = [home];
        let children: Vec<_> = repositories_in(parent.clone(), deadline, &homes).collect();
        assert_eq!(children.len(), 1);
        std::fs::rename(&parent, &moved).unwrap();
        symlink(&protected, &parent).unwrap();
        assert!(
            by_repository(
                children.into_iter().map(|child| (child, None)),
                &mut HashSet::new(),
                1,
                deadline,
                &homes,
                None,
            )
            .is_empty()
        );
        assert_unopened_and_watch_is_live(events, &watched);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn metadata_is_not_opened_after_its_directory_moves_into_a_protected_folder() {
        use std::cell::Cell;

        let (dir, repo, git_dir, common) = git_metadata_fixture();
        let home = dir.path().join("home");
        let hidden = home.join(".config");
        let moved = hidden.join("git-dir");
        std::fs::create_dir_all(&hidden).unwrap();
        std::fs::write(git_dir.join("commondir"), common.display().to_string()).unwrap();
        let watched = [git_dir.join("commondir")];
        let events = watch_opens(&watched);
        let renamed = Cell::new(false);
        let local = |path: &Path| {
            if path == git_dir {
                std::fs::rename(&git_dir, &moved).unwrap();
                renamed.set(true);
            }
            true
        };
        assert!(repository_of(&repo, &[home], Some(&local)).is_none());
        assert!(renamed.get());
        assert_unopened_and_watch_is_live(events, &[moved.join("commondir")]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approved_directory_rejects_a_move_into_a_protected_folder() {
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        let home = dir.path().join("home");
        let hidden = home.join(".config");
        std::fs::create_dir_all(parent.join("repo")).unwrap();
        std::fs::create_dir_all(&hidden).unwrap();
        let approved = approve_directory(&parent.join("repo"), &[home], &|_| true).unwrap();
        std::fs::rename(&parent, hidden.join("moved")).unwrap();
        assert!(!approved.verify());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approval_rejects_replacement_between_identity_check_and_open() {
        use std::cell::Cell;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("repo");
        let moved = dir.path().join("moved");
        std::fs::create_dir(&path).unwrap();
        let swapped = Cell::new(false);
        let replace = |_: &Path| {
            std::fs::rename(&path, &moved).unwrap();
            std::fs::create_dir(&path).unwrap();
            swapped.set(true);
            true
        };
        assert!(approve_directory(&path, &[], &replace).is_none());
        assert!(swapped.get());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approval_accepts_the_same_directory_after_a_parent_rename() {
        use std::cell::Cell;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        let moved = dir.path().join("moved");
        std::fs::create_dir_all(parent.join("repo")).unwrap();
        let renamed = Cell::new(false);
        let rename_parent = |_: &Path| {
            std::fs::rename(&parent, &moved).unwrap();
            symlink(&moved, &parent).unwrap();
            renamed.set(true);
            true
        };
        let approved = approve_directory(&parent.join("repo"), &[], &rename_parent).unwrap();
        assert!(renamed.get());
        assert!(approved.verify());
        assert_eq!(
            kache_fs::handle_identity(&approved.file).unwrap(),
            kache_fs::directory_identity(&moved.join("repo")).unwrap()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approval_rejects_the_same_directory_moved_into_a_protected_folder() {
        use std::cell::Cell;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        let home = dir.path().join("home");
        let hidden = home.join(".config");
        let moved = hidden.join("moved");
        std::fs::create_dir_all(parent.join("repo")).unwrap();
        std::fs::create_dir_all(&hidden).unwrap();
        let renamed = Cell::new(false);
        let rename_into_hidden = |_: &Path| {
            std::fs::rename(&parent, &moved).unwrap();
            symlink(&moved, &parent).unwrap();
            renamed.set(true);
            true
        };
        assert!(approve_directory(&parent.join("repo"), &[home], &rename_into_hidden).is_none());
        assert!(renamed.get());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn approval_rejects_a_parent_replaced_with_a_protected_alias() {
        use std::cell::Cell;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("parent");
        let moved = dir.path().join("moved");
        let home = dir.path().join("home");
        let protected = home.join(".config/private");
        std::fs::create_dir_all(parent.join("repo")).unwrap();
        std::fs::create_dir_all(protected.join("repo")).unwrap();
        let swapped = Cell::new(false);
        let replace_parent = |_: &Path| {
            std::fs::rename(&parent, &moved).unwrap();
            symlink(&protected, &parent).unwrap();
            swapped.set(true);
            true
        };
        assert!(approve_directory(&parent.join("repo"), &[home], &replace_parent).is_none());
        assert!(swapped.get());
    }

    #[cfg(unix)]
    #[test]
    fn repository_checks_git_and_common_directories_before_resolving_them() {
        use std::cell::RefCell;

        let (_dir, repo, git_dir, common) = git_metadata_fixture();
        std::fs::write(git_dir.join("commondir"), common.display().to_string()).unwrap();
        let visited = RefCell::new(Vec::new());
        let local = |path: &Path| {
            visited.borrow_mut().push(path.to_path_buf());
            path != common
        };
        assert_eq!(repository_of(&repo, &[], Some(&local)), None);
        assert_eq!(*visited.borrow(), [git_dir.clone(), common.clone()]);
        visited.borrow_mut().clear();
        assert_eq!(
            repository_of(&repo, std::slice::from_ref(&git_dir), Some(&local)),
            None
        );
        assert!(visited.borrow().is_empty());
        assert_eq!(
            repository_of(&repo, std::slice::from_ref(&common), Some(&local)),
            None
        );
        assert_eq!(visited.borrow().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn repository_does_not_skip_metadata_errors() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let blocked = repo.join("blocked");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir(&blocked).unwrap();
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let error = std::fs::symlink_metadata(blocked.join(".git")).unwrap_err();
        let repository = repository_of(&blocked, &[], None);
        std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o700)).unwrap();
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            assert_eq!(repository, None);
        }
        let file = repo.join("file");
        std::fs::write(&file, "").unwrap();
        assert_eq!(
            repository_of(&file, &[], None),
            Some(repo.join(".git").canonicalize().unwrap())
        );
    }

    #[cfg(unix)]
    #[test]
    fn repository_accepts_a_separate_git_directory_without_commondir() {
        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let git_dir = dir.path().join("git-dir");
        let output = Command::new("git")
            .args(["init", "-q", "--separate-git-dir"])
            .arg(&git_dir)
            .arg(&repo)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!git_dir.join("commondir").exists());
        assert_eq!(
            repository_of(&repo, &[], None),
            Some(git_dir.canonicalize().unwrap())
        );
    }

    #[test]
    fn a_repository_and_its_worktrees_share_one_key() {
        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let worktree = dir.path().join("worktree");
        std::fs::create_dir_all(repo.join("deep/inside")).unwrap();
        commit_and_add_worktree(&repo, &worktree);
        let key = repository_of(&repo, &[], None).unwrap();
        assert_eq!(key, repo.join(".git").canonicalize().unwrap());
        assert_eq!(
            repository_of(&repo.join("deep/inside"), &[], None),
            Some(key.clone())
        );
        assert_eq!(repository_of(&worktree, &[], None), Some(key));
        assert_eq!(repository_of(Path::new("/"), &[], None), None);
    }

    #[test]
    fn discovery_runs_hourly_on_a_quiet_machine_and_at_first_after_start() {
        let hour = FRESH_FOR.as_secs();
        let now = 10 * hour;
        assert!(
            due(true, true, 0, 0, now),
            "never ran: an install or upgrade"
        );
        assert!(due(true, true, now - hour, 0, now));
        assert!(
            !due(true, true, now - hour + 1, 0, now),
            "ran within the hour"
        );
        assert!(
            !due(true, true, 0, now - 60, now),
            "this process ran it, unrecorded"
        );
        assert!(!due(true, false, 0, 0, now), "a build is running");
        assert!(!due(false, true, 0, 0, now), "the shutdown pass");
        assert!(stale(now + 60, now), "a clock set back does not stop it");
        assert!(!stale(now, now), "it just ran");
    }

    #[test]
    fn the_daemon_step_runs_when_due_and_records_it() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::test_support::test_config(dir.path().join("cache"));
        std::fs::create_dir_all(&config.cache_dir).unwrap();
        let record = config.cache_dir.join(LAST_RUN_FILE);
        let idle = crate::maintenance::RequestClock::idle();
        let busy = crate::maintenance::RequestClock::new();

        assert!(!run(&config, Trigger::Shutdown), "never at shutdown");
        assert!(
            !run(&config, Trigger::Periodic(&busy)),
            "not during a build"
        );
        assert!(!record.exists());
        LAST_RUN.store(0, std::sync::atomic::Ordering::Relaxed);
        assert!(run(&config, Trigger::Periodic(&idle)));
        let when: u64 = std::fs::read_to_string(&record)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(!stale(when, unix_now_secs()));
        assert!(
            !run(&config, Trigger::Periodic(&idle)),
            "ran within the hour"
        );
    }

    #[test]
    fn turns_follow_the_hour_and_home_is_read_both_ways() {
        let hour = FRESH_FOR.as_secs();
        assert_eq!(turn_at(0), 0);
        assert_eq!(turn_at(hour - 1), 0);
        assert_eq!(turn_at(5 * hour + 7), 5);
        assert!(homes_from(None).is_empty());
        assert!(homes_from(Some("".into())).is_empty());
        let dir = tempfile::tempdir().unwrap();
        let homes = homes_from(Some(dir.path().as_os_str().to_owned()));
        assert_eq!(homes[0], dir.path());
        let resolved = dir.path().canonicalize().unwrap();
        assert!(homes.contains(&resolved));
        assert_eq!(homes.len(), if resolved == dir.path() { 1 } else { 2 });
    }

    #[test]
    fn git_output_refuses_a_failure_and_output_at_its_cap() {
        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let later = Instant::now() + GIT_TIMEOUT;
        // Not a repository: Git fails, whatever it printed.
        assert_eq!(
            git_output(dir.path(), &["ls-files"], GIT_TIMEOUT, later, 1 << 20),
            None
        );
        let version = git_output(dir.path(), &["--version"], GIT_TIMEOUT, later, 1 << 20).unwrap();
        assert!(version.starts_with(b"git version"));
        let cap = version.len() as u64;
        assert_eq!(
            git_output(dir.path(), &["--version"], GIT_TIMEOUT, later, cap),
            None
        );
        assert_eq!(
            git_output(
                dir.path(),
                &["--version"],
                GIT_TIMEOUT,
                Instant::now(),
                1 << 20
            ),
            None
        );
    }

    #[test]
    fn each_pass_starts_at_a_different_place() {
        assert_eq!(rotated(vec![0, 1, 2], 0), vec![0, 1, 2]);
        assert_eq!(rotated(vec![0, 1, 2], 1), vec![1, 2, 0]);
        assert_eq!(rotated(vec![0, 1, 2], 5), vec![2, 0, 1]);
        assert!(rotated(Vec::<u8>::new(), 7).is_empty());
    }

    #[test]
    fn external_candidate_turn_reaches_every_position() {
        for count in [2, 8, 16, 17, 24] {
            let starts: HashSet<_> = (0..count)
                .map(|turn| external_candidate_turn(turn as u64, count) % count as u64)
                .collect();
            assert_eq!(starts.len(), count);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn external_candidates_reach_all_repositories_as_outer_order_changes() {
        use std::cell::RefCell;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let storage = base.join("storage");
        let backing = storage.join("backing");
        std::fs::create_dir_all(&backing).unwrap();
        let surveys: Vec<_> = (0..9)
            .map(|index| {
                let repo = base.join(format!("repo-{index}"));
                let workspace = repo.join("app");
                std::fs::create_dir_all(&workspace).unwrap();
                std::fs::write(workspace.join("Cargo.toml"), "[workspace]\n").unwrap();
                symlink(&backing, workspace.join("target")).unwrap();
                Survey {
                    trees: vec![Worktree {
                        path: repo,
                        bare: false,
                        locked: false,
                        prunable: false,
                    }],
                    targets: Vec::new(),
                    links: vec![workspace],
                    sources: Vec::new(),
                }
            })
            .collect();
        let mut original_passes = Vec::new();
        for duplicate in [false, true] {
            let config = crate::test_support::test_config(base.join(format!("cache-{duplicate}")));
            private_inventory_cache(&config.cache_dir);
            let store = Store::open(&config).unwrap();
            let visited = RefCell::new(HashSet::new());
            let mut passes = Vec::new();
            for turn in 0..2 {
                let ordered = rotated(surveys.iter().collect(), turn);
                let mut links: Vec<_> = ordered.iter().flat_map(|survey| &survey.links).collect();
                if duplicate {
                    links.extend([links[0]; 2]);
                }
                let pass = RefCell::new(Vec::new());
                inventory_external(
                    &store,
                    std::slice::from_ref(&storage),
                    Instant::now() + DISCOVERY_TIME,
                    &[],
                    links.iter().copied(),
                    links.iter().copied(),
                    |_| true,
                    |_, workspace, _, _, _, _| {
                        pass.borrow_mut().push(workspace.to_path_buf());
                        visited.borrow_mut().insert(workspace.to_path_buf());
                        Ok(true)
                    },
                    Instant::now,
                );
                let pass = pass.into_inner();
                assert_eq!(pass.len(), 8);
                passes.push(pass);
            }
            assert_eq!(visited.borrow().len(), 9);
            if duplicate {
                assert_eq!(passes, original_passes);
            } else {
                original_passes = passes;
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn external_pass_reserves_only_after_candidates_and_source_preparation() {
        use std::cell::Cell;
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let storage = base.join("storage");
        let backing = storage.join("backing");
        let workspace = base.join("workspace");
        std::fs::create_dir_all(&backing).unwrap();
        std::fs::create_dir(&workspace).unwrap();
        symlink(&backing, workspace.join("target")).unwrap();
        let config = crate::test_support::test_config(base.join("cache"));
        private_inventory_cache(&config.cache_dir);
        let store = Store::open(&config).unwrap();
        let start = Instant::now();
        let deadline = start + Duration::from_secs(10);
        let clock = Cell::new(start);
        let empty: Vec<PathBuf> = Vec::new();
        inventory_external(
            &store,
            std::slice::from_ref(&storage),
            deadline,
            &[],
            &empty,
            &empty,
            |_| panic!("no candidates"),
            |_, _, _, _, _, _| panic!("no candidates"),
            || clock.get(),
        );
        assert!(
            !config
                .cache_dir
                .join("external-target-inventory.db")
                .exists()
        );
        inventory_external(
            &store,
            std::slice::from_ref(&storage),
            deadline,
            &[],
            std::slice::from_ref(&workspace),
            std::slice::from_ref(&workspace),
            |_| {
                clock.set(deadline);
                true
            },
            |_, _, _, _, _, _| panic!("deadline expired in source preparation"),
            || clock.get(),
        );
        assert!(
            !config
                .cache_dir
                .join("external-target-inventory.db")
                .exists()
        );
        assert_eq!(store.next_external_inventory_turn().unwrap(), 0);

        clock.set(start);
        inventory_external(
            &store,
            std::slice::from_ref(&storage),
            deadline,
            &[],
            &empty,
            std::slice::from_ref(&workspace),
            |path| {
                if path == workspace.join("target") {
                    assert_eq!(store.next_external_inventory_turn().unwrap(), 1);
                }
                true
            },
            observe_external_before_deadline,
            || clock.get(),
        );
        assert_eq!(store.external_target_observations().unwrap().len(), 1);
        assert_eq!(store.next_external_inventory_turn().unwrap(), 1);
        inventory_external(
            &store,
            std::slice::from_ref(&storage),
            deadline,
            &[],
            &empty,
            &empty,
            |_| panic!("no candidates"),
            |_, _, _, _, _, _| panic!("no candidates"),
            || clock.get(),
        );
        clock.set(deadline);
        inventory_external(
            &store,
            std::slice::from_ref(&storage),
            deadline,
            &[],
            &empty,
            std::slice::from_ref(&workspace),
            |_| panic!("expired"),
            |_, _, _, _, _, _| panic!("expired"),
            || clock.get(),
        );
        assert_eq!(store.next_external_inventory_turn().unwrap(), 1);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn external_source_preparation_is_deduplicated_bounded_and_rotated() {
        use std::cell::{Cell, RefCell};
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let storage = base.join("storage");
        let backing = storage.join("backing");
        let workspace = base.join("workspace");
        let source_parent = base.join("sources");
        std::fs::create_dir_all(&backing).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        symlink(&backing, workspace.join("target")).unwrap();
        let sources: Vec<_> = (0..40)
            .map(|index| {
                let source = source_parent.join(format!("source-{index:02}"));
                std::fs::create_dir_all(&source).unwrap();
                source
            })
            .collect();
        let nonlocal = sources[3].clone();
        let missing = source_parent.join("missing");
        let mut paths = vec![sources[0].clone(); 40];
        paths.extend(sources.iter().cloned());
        paths.push(missing.clone());
        let config = crate::test_support::test_config(base.join("cache"));
        private_inventory_cache(&config.cache_dir);
        let store = Store::open(&config).unwrap();
        for timed in [true, false] {
            let mut first_probes = Vec::new();
            let mut all_probes = HashSet::new();
            for turn in 0..41 {
                let start = Instant::now();
                let clock = Cell::new(start);
                let probes = RefCell::new(Vec::new());
                let observed = RefCell::new(Vec::new());
                inventory_external(
                    &store,
                    std::slice::from_ref(&storage),
                    start + Duration::from_secs(12),
                    &[],
                    &paths,
                    std::slice::from_ref(&workspace),
                    |path| {
                        if path.starts_with(&source_parent) {
                            probes.borrow_mut().push(path.to_path_buf());
                            if timed {
                                clock.set(clock.get() + Duration::from_secs(1));
                            }
                        }
                        path != nonlocal
                    },
                    |_, candidate, _, prepared, _, _| {
                        observed.borrow_mut().push(candidate.to_path_buf());
                        assert!(prepared.len() <= 16);
                        assert!(!prepared.contains(&nonlocal));
                        assert!(!prepared.contains(&missing));
                        Ok(true)
                    },
                    || clock.get(),
                );
                let probes = probes.into_inner();
                assert_eq!(observed.into_inner(), vec![workspace.clone()]);
                assert!(!probes.is_empty());
                assert!(
                    probes.len() <= 16,
                    "too many source probes: {}",
                    probes.len()
                );
                assert_eq!(probes.iter().collect::<HashSet<_>>().len(), probes.len());
                all_probes.extend(probes.iter().cloned());
                if turn == 0 {
                    first_probes = probes;
                } else if turn == 1 {
                    assert_ne!(first_probes[0], probes[0]);
                }
            }
            assert_eq!(all_probes, sources.iter().cloned().collect());
        }
    }

    #[cfg(unix)]
    #[test]
    fn listing_a_worktree_never_runs_its_filesystem_monitor() {
        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        commit_and_add_worktree(&repo, &dir.path().join("worktree"));
        let target = cargo_target(&repo.join("app"));
        std::fs::write(repo.join(".git/info/exclude"), "target\n").unwrap();
        std::fs::create_dir(repo.join("link")).unwrap();
        std::os::unix::fs::symlink(&target, repo.join("link/target")).unwrap();
        let ran = dir.path().join("monitor-ran");
        let hook = dir.path().join("monitor");
        std::fs::write(&hook, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
        std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
        git(&repo, &["config", "core.fsmonitor", hook.to_str().unwrap()]);
        // Git would run it for a listing like discovery's.
        let _ = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args([
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "--directory",
            ])
            .output();
        if !ran.exists() {
            return;
        }
        std::fs::remove_file(&ran).unwrap();

        let found = targets_in_worktree(
            &repo.canonicalize().unwrap(),
            Instant::now() + LISTING_TIMEOUT,
            true,
        );
        assert_eq!(found.targets.len(), 1, "{:?}", found.targets);
        assert_eq!(found.targets[0].0, target.canonicalize().unwrap());
        assert_eq!(found.links, vec![repo.canonicalize().unwrap().join("link")]);
        assert!(!ran.exists(), "discovery ran the repository's monitor");
    }

    #[test]
    fn discovery_leaves_home_and_protected_folders_alone() {
        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        // Git gets the home as spelled; the shield gets it both ways, as
        // `discover` passes it (`/var` is `/private/var` on macOS, and Windows
        // resolves to a `\\?\` path Git cannot create a worktree under).
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let homes = [home.clone(), home.canonicalize().unwrap()];
        // A dotfiles repository at home, with a worktree in Documents.
        commit_and_add_worktree(&home, &home.join("Documents/notes"));
        let built = cargo_target(&home.join("tools/rust"));
        cargo_target(&home.join("tools/other"));
        cargo_target(&home.join("Documents/notes/app"));
        let config = crate::test_support::test_config(dir.path().join("cache"));
        let store = Store::open(&config).unwrap();
        store
            .remember_target_root(&built, &home.join("tools/rust"))
            .unwrap();

        let pass =
            |deadline| discover_within(&store, targets_only(&[]), deadline, &homes, 0).unwrap();
        assert_eq!(pass(Instant::now() + DISCOVERY_TIME), 0);
        assert_eq!(store.tracked_target_roots(0).unwrap().len(), 1);
    }

    #[test]
    fn a_spent_pass_starts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        let mut seen = HashSet::new();
        let starts = || vec![(repo.clone(), None)];
        assert!(
            by_repository(
                starts(),
                &mut seen,
                0,
                Instant::now() + LISTING_TIMEOUT,
                &[],
                None
            )
            .is_empty()
        );
        assert!(by_repository(starts(), &mut seen, 5, Instant::now(), &[], None).is_empty());
        assert!(seen.is_empty());
        assert_eq!(
            by_repository(
                starts(),
                &mut seen,
                5,
                Instant::now() + LISTING_TIMEOUT,
                &[],
                None
            )
            .len(),
            1
        );
    }

    #[test]
    fn discovery_crawls_every_worktree_of_a_known_repository() {
        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let sibling = dir.path().join("sibling");
        std::fs::create_dir_all(&repo).unwrap();
        commit_and_add_worktree(&repo, &sibling);
        let built = cargo_target(&repo.join("rust"));
        // Workspaces no build through kache used, at other paths than the
        // one it built: in the same worktree and in a sibling.
        let tool = cargo_target(&repo.join("tools/gen"));
        let extension = cargo_target(&sibling.join("extensions/kgw"));
        // A repository beside a known worktree is crawled too, one hop out.
        let neighbour = dir.path().join("neighbour");
        std::fs::create_dir_all(&neighbour).unwrap();
        commit_and_add_worktree(&neighbour, &dir.path().join("elsewhere/neighbour-wt"));
        let beside = cargo_target(&neighbour.join("app"));
        // One further away is not.
        let unrelated = dir.path().join("elsewhere/deeper/unrelated");
        std::fs::create_dir_all(&unrelated).unwrap();
        commit_and_add_worktree(
            &unrelated,
            &dir.path().join("elsewhere/deeper/unrelated-wt"),
        );
        cargo_target(&unrelated.join("rust"));

        let config = crate::test_support::test_config(dir.path().join("cache"));
        let store = Store::open(&config).unwrap();
        store
            .remember_target_root(&built, &repo.join("rust"))
            .unwrap();
        let pass = || {
            discover_within(
                &store,
                targets_only(&[]),
                Instant::now() + DISCOVERY_TIME,
                &[],
                0,
            )
        };
        assert_eq!(pass().unwrap(), 3);
        assert_eq!(pass().unwrap(), 0, "already known");
        let mut discovered: Vec<_> = store
            .tracked_target_roots(0)
            .unwrap()
            .into_iter()
            .filter(|root| root.discovered)
            .map(|root| root.path)
            .collect();
        discovered.sort();
        let mut expected = vec![
            tool.canonicalize().unwrap(),
            extension.canonicalize().unwrap(),
            beside.canonicalize().unwrap(),
        ];
        expected.sort();
        assert_eq!(discovered, expected);
    }

    #[cfg(unix)]
    #[test]
    fn unusable_configured_roots_do_not_stop_ordinary_discovery() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let repo = base.join("ordinary/repo");
        let sibling = base.join("ordinary/sibling");
        std::fs::create_dir_all(&repo).unwrap();
        commit_and_add_worktree(&repo, &sibling);
        let built = cargo_target(&repo.join("built"));
        let ordinary = cargo_target(&sibling.join("other"));
        let nonlocal = base.join("nonlocal");
        std::fs::create_dir_all(nonlocal.join("child/.git")).unwrap();
        let file = base.join("not-a-directory");
        std::fs::write(&file, "not a directory").unwrap();
        let dangling = base.join("dangling");
        symlink(base.join("missing"), &dangling).unwrap();
        let repository_roots = [base.join("missing"), file, dangling, nonlocal.clone()];
        let target_roots = [base.join("storage")];
        let config = crate::test_support::test_config(base.join("cache"));
        std::fs::create_dir_all(&config.cache_dir).unwrap();
        std::fs::set_permissions(&config.cache_dir, std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let store = Store::open(&config).unwrap();
        store
            .remember_target_root(&built, &repo.join("built"))
            .unwrap();
        let roots = ExternalRoots {
            targets: &target_roots,
            repositories: &repository_roots,
        };
        assert_eq!(
            discover_within_using(
                &store,
                roots,
                Instant::now() + DISCOVERY_TIME,
                &[],
                0,
                |path| {
                    assert!(path == nonlocal || !path.starts_with(&nonlocal));
                    path != nonlocal
                },
                |_, _, _, _, _, _| panic!("no external links"),
            )
            .unwrap(),
            1
        );
        assert!(
            store
                .tracked_target_roots(0)
                .unwrap()
                .iter()
                .any(|row| row.path == ordinary && row.discovered)
        );
        assert!(store.external_target_observations().unwrap().is_empty());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn configured_roots_find_unseeded_external_links_as_inventory_only() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "worktree_discovery::tests::configured_roots_unseeded_child",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json: serde_json::Value =
            serde_json::from_str(&stdout[stdout.find('{').unwrap()..=stdout.rfind('}').unwrap()])
                .unwrap();
        assert_eq!(json["targets"], serde_json::json!([]));
        let external = json["external_targets"].as_array().unwrap();
        assert_eq!(external.len(), 2);
        assert!(external.iter().all(|row| row["status"] == "inventory_only"));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[ignore = "isolated discovery and targets command fixture"]
    fn configured_roots_unseeded_child() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let repo = base.join("source/repo");
        let sibling = base.join("source/sibling");
        let storage = base.join("storage");
        let backing = storage.join("shared");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&backing).unwrap();
        commit_and_add_worktree(&repo, &sibling);
        for worktree in [&repo, &sibling] {
            std::fs::write(worktree.join(".gitignore"), "target\n").unwrap();
        }
        for workspace in [repo.join("app"), sibling.join("tool")] {
            std::fs::create_dir(&workspace).unwrap();
            std::fs::write(workspace.join("Cargo.toml"), "[workspace]\n").unwrap();
            symlink(&backing, workspace.join("target")).unwrap();
        }
        for (worktree, workspace) in [(&repo, repo.join("app")), (&sibling, sibling.join("tool"))] {
            assert!(
                targets_in_worktree(worktree, Instant::now() + DISCOVERY_TIME, true)
                    .links
                    .contains(&workspace)
            );
        }
        let tagged = cargo_target(&sibling.join("unused"));
        let nested = base.join("source/nested/deep");
        std::fs::create_dir_all(&nested).unwrap();
        git(&nested, &["init", "-q"]);
        std::fs::write(nested.join(".gitignore"), "target\n").unwrap();
        symlink(&backing, nested.join("target")).unwrap();
        assert!(!backing.join("CACHEDIR.TAG").exists());
        assert_eq!(crate::cache_fs::probe(&base).is_local, Some(true));

        let idle = crate::maintenance::RequestClock::idle();
        for (name, repository_roots, target_roots, expected) in [
            ("off", vec![], vec![storage.clone()], false),
            ("no-storage", vec![repo.clone()], vec![], false),
            (
                "repository",
                vec![repo.clone()],
                vec![storage.clone()],
                true,
            ),
            (
                "parent",
                vec![base.join("source")],
                vec![storage.clone()],
                true,
            ),
        ] {
            let mut config = crate::test_support::test_config(base.join(format!("cache-{name}")));
            config.external_repository_roots = repository_roots;
            config.external_target_roots = target_roots;
            private_inventory_cache(&config.cache_dir);
            let store = Store::open(&config).unwrap();
            assert!(store.tracked_target_roots(0).unwrap().is_empty());
            LAST_RUN.store(0, std::sync::atomic::Ordering::Relaxed);
            assert!(run(&config, Trigger::Periodic(&idle)));
            assert!(store.tracked_target_roots(0).unwrap().is_empty());
            let observations = store.external_target_observations().unwrap();
            let workspaces: HashSet<_> = observations
                .iter()
                .map(|row| row.workspace_path.clone())
                .collect();
            assert_eq!(
                workspaces,
                if expected {
                    HashSet::from([repo.join("app"), sibling.join("tool")])
                } else {
                    HashSet::new()
                },
                "{name}"
            );
            assert!(tagged.exists());
            if name == "parent" {
                crate::cli::targets(&config, true).unwrap();
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn configured_bare_roots_find_unseeded_external_links_as_inventory_only() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "worktree_discovery::tests::configured_bare_roots_unseeded_child",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json: serde_json::Value =
            serde_json::from_str(&stdout[stdout.find('{').unwrap()..=stdout.rfind('}').unwrap()])
                .unwrap();
        assert_eq!(json["targets"], serde_json::json!([]));
        let external = json["external_targets"].as_array().unwrap();
        assert_eq!(external.len(), 2);
        assert!(external.iter().all(|row| row["status"] == "inventory_only"));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[ignore = "isolated discovery and targets command fixture"]
    fn configured_bare_roots_unseeded_child() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let source = base.join("source");
        let parent = base.join("repositories");
        let bare = parent.join("project.git");
        let first = base.join("worktrees/first");
        let second = base.join("worktrees/second");
        let storage = base.join("storage");
        let backing = storage.join("shared");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::create_dir_all(&parent).unwrap();
        std::fs::create_dir_all(first.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&backing).unwrap();
        commit_and_add_worktree(&source, &base.join("original-worktree"));
        git(
            &base,
            &[
                "clone",
                "-q",
                "--bare",
                source.to_str().unwrap(),
                bare.to_str().unwrap(),
            ],
        );
        for worktree in [&first, &second] {
            git(
                &bare,
                &[
                    "worktree",
                    "add",
                    "-q",
                    "--detach",
                    worktree.to_str().unwrap(),
                ],
            );
            std::fs::write(worktree.join(".gitignore"), "target\n").unwrap();
            let workspace = worktree.join("app");
            std::fs::create_dir(&workspace).unwrap();
            std::fs::write(workspace.join("Cargo.toml"), "[workspace]\n").unwrap();
            symlink(&backing, workspace.join("target")).unwrap();
        }
        let tagged = cargo_target(&second.join("unused"));
        assert!(!bare.join(".git").exists());
        assert!(!backing.join("CACHEDIR.TAG").exists());
        assert_eq!(crate::cache_fs::probe(&base).is_local, Some(true));

        let split = parent.join("split");
        std::fs::create_dir(&split).unwrap();
        std::fs::copy(bare.join("HEAD"), split.join("HEAD")).unwrap();
        std::fs::write(split.join("commondir"), "../project.git\n").unwrap();
        let fake = parent.join("fake");
        std::fs::create_dir_all(fake.join("objects")).unwrap();
        std::fs::create_dir(fake.join("refs")).unwrap();
        std::fs::write(fake.join("HEAD"), "not a Git reference\n").unwrap();
        let deadline = Instant::now() + DISCOVERY_TIME;
        assert_eq!(repository_of(&first, &[], None), Some(bare.clone()));
        assert_eq!(
            bare_repository(&bare, deadline, &[], &|_| true),
            Some(bare.clone())
        );
        std::fs::write(bare.join("commondir"), ".\n").unwrap();
        assert_eq!(
            bare_repository(&bare, deadline, &[], &|_| true),
            Some(bare.clone())
        );
        std::fs::remove_file(bare.join("commondir")).unwrap();
        assert_eq!(
            bare_repository(&split, deadline, &[], &|_| true),
            Some(bare.clone())
        );
        assert!(bare_repository(&fake, deadline, &[], &|_| true).is_none());
        assert!(bare_repository(&split, deadline, &[], &|path| path != bare).is_none());
        assert!(bare_repository(&bare, Instant::now(), &[], &|_| panic!("expired pass")).is_none());
        let home = base.join("home");
        let protected = home.join("Documents/private");
        std::fs::create_dir_all(&protected).unwrap();
        std::fs::write(
            split.join("commondir"),
            format!("{}\n", protected.display()),
        )
        .unwrap();
        assert!(
            bare_repository(&split, deadline, &[home], &|path| {
                assert!(!path.starts_with(&protected));
                true
            })
            .is_none()
        );
        std::fs::write(split.join("commondir"), vec![b'x'; 1 << 20]).unwrap();
        assert!(bare_repository(&split, deadline, &[], &|_| true).is_none());
        std::fs::write(split.join("commondir"), "../project.git\n").unwrap();
        let candidates: HashSet<_> =
            configured_repositories(std::slice::from_ref(&parent), deadline, &[], 0, &|_| true)
                .into_iter()
                .map(|directory| directory.path)
                .collect();
        assert_eq!(candidates, HashSet::from([bare.clone(), split.clone()]));
        for starts in [
            vec![
                (bare.clone(), None),
                (first.clone(), None),
                (split.clone(), None),
            ],
            vec![
                (first.clone(), None),
                (bare.clone(), None),
                (split.clone(), None),
            ],
        ] {
            let mut seen = HashSet::new();
            let grouped = by_repository(starts, &mut seen, 3, deadline, &[], Some(&|_| true));
            assert_eq!(grouped.len(), 1);
            assert_eq!(grouped[0].common.path, bare);
            assert_eq!(seen, HashSet::from([grouped[0].common.repository_key()]));
        }

        let idle = crate::maintenance::RequestClock::idle();
        for (name, root) in [("bare", &bare), ("parent", &parent)] {
            let mut config = crate::test_support::test_config(base.join(format!("cache-{name}")));
            config.external_repository_roots = vec![root.clone()];
            config.external_target_roots = vec![storage.clone()];
            private_inventory_cache(&config.cache_dir);
            let store = Store::open(&config).unwrap();
            LAST_RUN.store(0, std::sync::atomic::Ordering::Relaxed);
            assert!(run(&config, Trigger::Periodic(&idle)));
            assert!(store.tracked_target_roots(0).unwrap().is_empty());
            let workspaces: HashSet<_> = store
                .external_target_observations()
                .unwrap()
                .into_iter()
                .map(|row| row.workspace_path)
                .collect();
            assert_eq!(
                workspaces,
                HashSet::from([first.join("app"), second.join("app")]),
                "{name}"
            );
            assert!(tagged.exists());
            if name == "parent" {
                crate::cli::targets(&config, true).unwrap();
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn discovery_inventories_ignored_external_symlinks_without_tracking_targets() {
        use std::os::unix::fs::symlink;

        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        if crate::cache_fs::probe(dir.path()).is_local != Some(true) {
            return;
        }
        let storage = dir.path().join("storage");
        let repo = storage.join("source/repo");
        let sibling = storage.join("source/sibling");
        std::fs::create_dir_all(&repo).unwrap();
        commit_and_add_worktree(&repo, &sibling);
        std::fs::write(repo.join(".gitignore"), "target\n").unwrap();
        std::fs::write(sibling.join(".gitignore"), "target\n!rust/target\n").unwrap();
        let built = cargo_target(&repo.join("rust"));
        let shared = storage.join("build/shared");
        std::fs::create_dir_all(&shared).unwrap();
        assert!(!shared.join("CACHEDIR.TAG").exists());
        symlink(&shared, repo.join("target")).unwrap();
        let tagged = cargo_target(&storage.join("build/tagged-workspace"));
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let untagged_source = sibling.join("untagged");
        std::fs::create_dir_all(untagged_source.join("target")).unwrap();
        std::fs::write(untagged_source.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::create_dir(sibling.join("regular")).unwrap();
        std::fs::write(sibling.join("regular/target"), "not a link").unwrap();
        for (workspace, backing) in [
            (sibling.join("app"), shared.clone()),
            (sibling.join("alternate"), shared.clone()),
            (sibling.join("tagged"), tagged.clone()),
            (sibling.join("outside"), outside.clone()),
            (sibling.join("missing"), dir.path().join("missing")),
            (sibling.join("source-link"), repo.clone()),
            (sibling.join("untagged-source-link"), untagged_source),
            (sibling.join("root-link"), storage.clone()),
            (sibling.join("rust"), tagged),
        ] {
            std::fs::create_dir_all(&workspace).unwrap();
            std::fs::write(workspace.join("Cargo.toml"), "[workspace]\n").unwrap();
            symlink(backing, workspace.join("target")).unwrap();
        }
        let listing = git_output(
            &sibling,
            &[
                "ls-files",
                "-z",
                "--others",
                "--ignored",
                "--exclude-standard",
                "--directory",
            ],
            LISTING_TIMEOUT,
            Instant::now() + LISTING_TIMEOUT,
            MAX_LISTING_BYTES,
        )
        .unwrap();
        assert!(
            listing
                .split(|byte| *byte == 0)
                .any(|entry| entry == b"app/target")
        );
        assert!(
            !listing
                .split(|byte| *byte == 0)
                .any(|entry| entry == b"rust/target")
        );

        let mut config = crate::test_support::test_config(dir.path().join("cache"));
        config.external_target_roots = vec![dir.path().join("absent-root"), storage.clone()];
        private_inventory_cache(&config.cache_dir);
        let store = Store::open(&config).unwrap();
        store
            .remember_target_root(&built, &repo.join("rust"))
            .unwrap();
        let tracked = store.tracked_target_roots(0).unwrap();
        assert_eq!(tracked.len(), 1);

        assert_eq!(
            discover(&store, targets_only(&[]), DISCOVERY_TIME, 0).unwrap(),
            0
        );
        assert!(
            !config
                .cache_dir
                .join("external-target-inventory.db")
                .exists()
        );
        assert_eq!(store.tracked_target_roots(0).unwrap(), tracked);
        assert!(store.external_target_observations().unwrap().is_empty());
        assert_eq!(
            discover_within(
                &store,
                targets_only(&config.external_target_roots),
                Instant::now(),
                &[],
                0
            )
            .unwrap(),
            0
        );
        assert!(store.external_target_observations().unwrap().is_empty());

        let isolated_config = crate::test_support::test_config(dir.path().join("cache-locality"));
        private_inventory_cache(&isolated_config.cache_dir);
        let isolated = Store::open(&isolated_config).unwrap();
        isolated
            .remember_target_root(&built, &repo.join("rust"))
            .unwrap();
        let local = |path: &Path| crate::cache_fs::probe(path).is_local == Some(true);
        discover_within_using(
            &isolated,
            targets_only(&config.external_target_roots),
            Instant::now() + DISCOVERY_TIME,
            &[],
            0,
            |path| path != storage && local(path),
            observe_external_before_deadline,
        )
        .unwrap();
        assert!(isolated.external_target_observations().unwrap().is_empty());
        discover_within_using(
            &isolated,
            targets_only(&config.external_target_roots),
            Instant::now() + DISCOVERY_TIME,
            &[],
            0,
            |path| path != shared && path != sibling.join("tagged") && local(path),
            observe_external_before_deadline,
        )
        .unwrap();
        assert!(isolated.external_target_observations().unwrap().is_empty());

        let found = discover(
            &store,
            targets_only(&config.external_target_roots),
            DISCOVERY_TIME,
            0,
        )
        .unwrap();
        let observations = store.external_target_observations().unwrap();
        let workspaces: Vec<_> = observations
            .iter()
            .map(|row| row.workspace_path.clone())
            .collect();
        let mut expected = vec![
            repo.clone(),
            sibling.join("alternate"),
            sibling.join("app"),
            sibling.join("tagged"),
        ];
        expected.sort();
        assert_eq!(workspaces, expected);
        let app = observations
            .iter()
            .find(|row| row.workspace_path == sibling.join("app"))
            .unwrap();
        let alternate = observations
            .iter()
            .find(|row| row.workspace_path == sibling.join("alternate"))
            .unwrap();
        assert_eq!(
            app.snapshot.backing_identity,
            alternate.snapshot.backing_identity
        );
        assert_eq!(app.snapshot.backing_path, shared.canonicalize().unwrap());
        assert_ne!(
            app.snapshot.symlink_identity,
            alternate.snapshot.symlink_identity
        );
        assert!(
            observations
                .iter()
                .all(|row| row.allowed_storage_root == storage)
        );
        assert_eq!(found, 0);
        assert_eq!(store.tracked_target_roots(0).unwrap(), tracked);

        let old_app = app.clone();
        let app_link = sibling.join("app/target");
        std::fs::remove_file(&app_link).unwrap();
        symlink(&outside, &app_link).unwrap();
        assert_eq!(
            discover(
                &store,
                targets_only(&config.external_target_roots),
                DISCOVERY_TIME,
                FRESH_FOR.as_secs()
            )
            .unwrap(),
            0
        );
        let observations = store.external_target_observations().unwrap();
        let app = observations
            .iter()
            .find(|row| row.workspace_path == sibling.join("app"))
            .unwrap();
        assert_eq!(app, &old_app);
        assert_eq!(store.tracked_target_roots(0).unwrap(), tracked);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn external_inventory_error_keeps_ordinary_discovery() {
        use std::cell::RefCell;
        use std::os::unix::fs::symlink;
        use std::sync::{Arc, Mutex};

        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let repo = base.join("source/repo");
        let sibling = base.join("source/sibling");
        let storage = base.join("storage");
        let backing = storage.join("backing");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&backing).unwrap();
        commit_and_add_worktree(&repo, &sibling);
        std::fs::write(sibling.join(".gitignore"), "target\n").unwrap();
        let built = cargo_target(&repo.join("built"));
        let normal = cargo_target(&sibling.join("normal"));
        let workspace = sibling.join("external");
        let later = sibling.join("later");
        for source in [&workspace, &later] {
            std::fs::create_dir(source).unwrap();
            std::fs::write(source.join("Cargo.toml"), "[workspace]\n").unwrap();
            symlink(&backing, source.join("target")).unwrap();
        }

        let mut first_observations = HashSet::new();
        for turn in [0, 1] {
            let config = crate::test_support::test_config(base.join(format!("cache-{turn}")));
            private_inventory_cache(&config.cache_dir);
            let store = Store::open(&config).unwrap();
            store
                .remember_target_root(&built, &repo.join("built"))
                .unwrap();
            if turn == 1 {
                assert_eq!(
                    store
                        .reserve_external_inventory_turn(Instant::now() + DISCOVERY_TIME)
                        .unwrap(),
                    Some(0)
                );
            }
            let before_snapshot = RefCell::new(Vec::new());
            let calls = RefCell::new(Vec::new());
            let output = Arc::new(Mutex::new(Vec::new()));
            let writer = Arc::clone(&output);
            let subscriber = tracing_subscriber::fmt()
                .without_time()
                .with_ansi(false)
                .with_writer(move || Capture(Arc::clone(&writer)))
                .finish();
            let result = tracing::subscriber::with_default(subscriber, || {
                discover_within_using(
                    &store,
                    targets_only(std::slice::from_ref(&storage)),
                    Instant::now() + DISCOVERY_TIME,
                    &[],
                    turn,
                    |path| {
                        if path == workspace.join("target") || path == later.join("target") {
                            let registered = store
                                .tracked_target_roots(0)
                                .unwrap()
                                .iter()
                                .any(|row| row.path == normal && row.discovered);
                            before_snapshot
                                .borrow_mut()
                                .push((path.to_path_buf(), registered));
                        }
                        true
                    },
                    |_, observed_workspace, observed_root, _, _, _| {
                        assert_eq!(observed_root, storage);
                        calls.borrow_mut().push(observed_workspace.to_path_buf());
                        Err(anyhow::anyhow!("injected inventory failure"))
                    },
                )
            });
            let calls = calls.into_inner();
            assert_eq!(calls.len(), 1, "the external slice must stop on failure");
            let observed_workspace = &calls[0];
            assert!(observed_workspace == &workspace || observed_workspace == &later);
            first_observations.insert(observed_workspace.clone());
            assert_eq!(
                before_snapshot.into_inner(),
                vec![(observed_workspace.join("target"), true)],
                "ordinary target must be registered before external inventory: {result:?}"
            );
            assert_eq!(result.unwrap(), 1);
            let rows = store.tracked_target_roots(0).unwrap();
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().any(|row| row.path == normal && row.discovered));
            assert!(store.external_target_observations().unwrap().is_empty());
            let log = String::from_utf8(output.lock().unwrap().clone()).unwrap();
            for expected in [
                "WARN",
                "injected inventory failure",
                observed_workspace.to_str().unwrap(),
                storage.to_str().unwrap(),
            ] {
                assert!(log.contains(expected), "{expected} missing from {log}");
            }

            assert_eq!(
                discover_within_using(
                    &store,
                    targets_only(std::slice::from_ref(&storage)),
                    Instant::now() + DISCOVERY_TIME,
                    &[],
                    0,
                    |_| true,
                    observe_external_before_deadline,
                )
                .unwrap(),
                0
            );
            let observations = store.external_target_observations().unwrap();
            assert_eq!(observations.len(), 2);
            assert!(
                observations
                    .iter()
                    .any(|row| row.workspace_path == workspace)
            );
            assert!(observations.iter().any(|row| row.workspace_path == later));
            assert_eq!(
                discover_within_using(
                    &store,
                    targets_only(&[]),
                    Instant::now() + DISCOVERY_TIME,
                    &[],
                    0,
                    |_| panic!("locality must not be checked without external roots"),
                    |_, _, _, _, _, _| panic!("external observation must not run without roots"),
                )
                .unwrap(),
                0
            );
        }
        assert_eq!(first_observations, HashSet::from([workspace, later]));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn busy_inventory_keeps_ordinary_discovery_and_does_not_consume_a_turn() {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "worktree_discovery::tests::busy_inventory_child",
                "--ignored",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    #[ignore = "subprocess fixture for inventory contention"]
    fn busy_inventory_child() {
        use std::cell::Cell;
        use std::os::unix::fs::symlink;
        use std::sync::{Arc, Mutex};

        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let repo = base.join("source/repo");
        let sibling = base.join("source/sibling");
        let storage = base.join("storage");
        let backing = storage.join("backing");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&backing).unwrap();
        commit_and_add_worktree(&repo, &sibling);
        std::fs::write(sibling.join(".gitignore"), "target\n").unwrap();
        let built = cargo_target(&repo.join("built"));
        let normal = cargo_target(&sibling.join("normal"));
        let workspace = sibling.join("external");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::write(workspace.join("Cargo.toml"), "[workspace]\n").unwrap();
        symlink(&backing, workspace.join("target")).unwrap();
        let config = crate::test_support::test_config(base.join("cache"));
        private_inventory_cache(&config.cache_dir);
        let store = Store::open(&config).unwrap();
        store
            .remember_target_root(&built, &repo.join("built"))
            .unwrap();
        assert_eq!(
            store
                .reserve_external_inventory_turn(Instant::now() + DISCOVERY_TIME)
                .unwrap(),
            Some(0)
        );
        let lock =
            std::fs::File::open(config.cache_dir.join("external-target-inventory.lock")).unwrap();
        lock.lock().unwrap();
        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || Capture(Arc::clone(&writer)))
            .finish();
        let observed = Cell::new(false);
        let result = tracing::subscriber::with_default(subscriber, || {
            discover_within_using(
                &store,
                targets_only(std::slice::from_ref(&storage)),
                Instant::now() + DISCOVERY_TIME,
                &[],
                0,
                |_| true,
                |_, _, _, _, _, _| {
                    observed.set(true);
                    Ok(true)
                },
            )
        });
        lock.unlock().unwrap();
        assert_eq!(result.unwrap(), 1);
        assert!(!observed.get());
        assert!(
            store
                .tracked_target_roots(0)
                .unwrap()
                .iter()
                .any(|row| row.path == normal && row.discovered)
        );
        assert_eq!(store.next_external_inventory_turn().unwrap(), 1);
        let log = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(
            log.contains("cannot read external target inventory pass cursor"),
            "{log}"
        );
        assert!(log.contains("busy"), "{log}");

        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || Capture(Arc::clone(&writer)))
            .finish();
        let locked = Cell::new(false);
        let result = tracing::subscriber::with_default(subscriber, || {
            discover_within_using(
                &store,
                targets_only(std::slice::from_ref(&storage)),
                Instant::now() + DISCOVERY_TIME,
                &[],
                0,
                |_| {
                    if !locked.replace(true) {
                        lock.lock().unwrap();
                    }
                    true
                },
                |_, _, _, _, _, _| {
                    observed.set(true);
                    Ok(true)
                },
            )
        });
        if locked.get() {
            lock.unlock().unwrap();
        }
        assert!(locked.get());
        assert_eq!(result.unwrap(), 0);
        assert!(!observed.get());
        assert_eq!(store.next_external_inventory_turn().unwrap(), 1);
        let log = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(
            log.contains("cannot reserve external target inventory pass"),
            "{log}"
        );
        assert!(log.contains("busy"), "{log}");
        assert_eq!(
            store
                .reserve_external_inventory_turn(Instant::now() + DISCOVERY_TIME)
                .unwrap(),
            Some(1)
        );
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn paused_inventory_cursor_transaction_does_not_block_cargo_leases() {
        use std::sync::mpsc;

        let dir = tempfile::tempdir().unwrap();
        let config = crate::test_support::test_config(dir.path().join("cache"));
        private_inventory_cache(&config.cache_dir);
        let store = Store::open(&config).unwrap();
        assert_eq!(
            store
                .reserve_external_inventory_turn(Instant::now() + DISCOVERY_TIME)
                .unwrap(),
            Some(0)
        );
        let writer = Store::open(&config).unwrap();
        let _first =
            crate::target_use::shared(&config.cache_dir, "cargo build", &mut Vec::new()).unwrap();
        let path = config.cache_dir.join("external-target-inventory.db");
        let reader = rusqlite::Connection::open(&path).unwrap();
        let probe = rusqlite::Connection::open(&path).unwrap();
        probe.busy_timeout(Duration::ZERO).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let current: i64 = reader
            .query_row(
                "SELECT next_turn FROM external_target_inventory_cursor WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(current, 1);
        probe.execute_batch("BEGIN IMMEDIATE; ROLLBACK").unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let (lease_tx, lease_rx) = mpsc::channel();
        let cache = config.cache_dir.clone();
        let (transaction_active, acquired, still_paused, result) = std::thread::scope(|scope| {
            let reserve = scope.spawn(move || {
                started_tx.send(()).unwrap();
                let result =
                    writer.reserve_external_inventory_turn(Instant::now() + DISCOVERY_TIME);
                done_tx.send(()).unwrap();
                result
            });
            started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let limit = Instant::now() + Duration::from_secs(2);
            let active = loop {
                match probe.execute_batch("BEGIN IMMEDIATE") {
                    Ok(()) => probe.execute_batch("ROLLBACK").unwrap(),
                    Err(error)
                        if matches!(
                            error.sqlite_error_code(),
                            Some(
                                rusqlite::ErrorCode::DatabaseBusy
                                    | rusqlite::ErrorCode::DatabaseLocked
                            )
                        ) =>
                    {
                        break true;
                    }
                    Err(error) => panic!("cursor lock probe failed: {error}"),
                }
                if Instant::now() >= limit || done_rx.try_recv().is_ok() {
                    break false;
                }
                std::thread::yield_now();
            };
            let second = scope.spawn(move || {
                let mut notice = Vec::new();
                let lease = crate::target_use::shared(&cache, "cargo test", &mut notice).unwrap();
                lease_tx.send((lease, notice)).unwrap();
            });
            let acquired = lease_rx.recv_timeout(Duration::from_millis(150));
            let still_paused = matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty));
            reader.execute_batch("COMMIT").unwrap();
            second.join().unwrap();
            (active, acquired, still_paused, reserve.join().unwrap())
        });
        assert!(
            transaction_active,
            "cursor transaction never acquired its SQLite write lock"
        );
        let (_second, notice) =
            acquired.expect("second Cargo lease waited for the cursor transaction");
        assert!(notice.is_empty());
        assert!(
            still_paused,
            "cursor transaction completed before the second lease"
        );
        assert_eq!(result.unwrap(), Some(1));
        assert_eq!(store.next_external_inventory_turn().unwrap(), 2);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn daily_external_passes_reach_all_candidates_after_store_reopens() {
        use std::os::unix::fs::symlink;

        if Command::new("git").arg("--version").output().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let repo = base.join("source/repo");
        let sibling = base.join("source/sibling");
        let storage = base.join("storage");
        let backing = storage.join("backing");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&backing).unwrap();
        commit_and_add_worktree(&repo, &sibling);
        std::fs::write(sibling.join(".gitignore"), "target\n").unwrap();
        let built = cargo_target(&repo.join("built"));
        let workspaces: HashSet<_> = (0..12)
            .map(|index| {
                let workspace = sibling.join(format!("app-{index:02}"));
                std::fs::create_dir(&workspace).unwrap();
                std::fs::write(workspace.join("Cargo.toml"), "[workspace]\n").unwrap();
                symlink(&backing, workspace.join("target")).unwrap();
                workspace
            })
            .collect();
        let config = crate::test_support::test_config(base.join("cache"));
        private_inventory_cache(&config.cache_dir);
        let store = Store::open(&config).unwrap();
        store
            .remember_target_root(&built, &repo.join("built"))
            .unwrap();
        drop(store);
        for day in 0..2 {
            let store = Store::open(&config).unwrap();
            assert_eq!(
                discover(
                    &store,
                    targets_only(std::slice::from_ref(&storage)),
                    DISCOVERY_TIME,
                    day * 24 * 3600
                )
                .unwrap(),
                0
            );
            assert_eq!(
                store.external_target_observations().unwrap().len(),
                if day == 0 { 8 } else { 12 }
            );
        }
        let store = Store::open(&config).unwrap();
        let visited: HashSet<_> = store
            .external_target_observations()
            .unwrap()
            .into_iter()
            .map(|row| row.workspace_path)
            .collect();
        assert_eq!(visited, workspaces);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn external_inventory_caps_records_and_rotates_candidates() {
        use std::os::unix::fs::{OpenOptionsExt, symlink};

        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        if crate::cache_fs::probe(dir.path()).is_local != Some(true) {
            return;
        }
        let repo = dir.path().join("source/repo");
        let sibling = dir.path().join("source/sibling");
        let storage = dir.path().join("storage");
        let backing = storage.join("backing");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::create_dir_all(&backing).unwrap();
        commit_and_add_worktree(&repo, &sibling);
        std::fs::write(sibling.join(".gitignore"), "target\n").unwrap();
        let built = cargo_target(&repo.join("built"));
        for index in 0..(2 * MAX_EXTERNAL_RECORDS + 1) {
            let workspace = sibling.join(format!("app-{index:02}"));
            std::fs::create_dir(&workspace).unwrap();
            std::fs::write(workspace.join("Cargo.toml"), "[workspace]\n").unwrap();
            symlink(&backing, workspace.join("target")).unwrap();
        }
        let mut config = crate::test_support::test_config(dir.path().join("cache"));
        config.external_target_roots = vec![storage];
        private_inventory_cache(&config.cache_dir);
        let store = Store::open(&config).unwrap();
        store
            .remember_target_root(&built, &repo.join("built"))
            .unwrap();
        let tracked = store.tracked_target_roots(0).unwrap();
        assert_eq!(tracked.len(), 1);
        let workspace = sibling.join("app-00");
        let sources: Vec<_> = [repo.clone(), sibling.clone()]
            .into_iter()
            .chain(
                (0..2 * MAX_EXTERNAL_RECORDS + 1)
                    .map(|index| sibling.join(format!("app-{index:02}"))),
            )
            .collect();
        let root = &config.external_target_roots[0];
        let snapshot =
            kache_store::filesystem::snapshot_workspace_target(&workspace, root, &sources).unwrap();
        assert!(
            !observe_external_before_deadline(
                &store,
                &workspace,
                root,
                &sources,
                &snapshot,
                Instant::now(),
            )
            .unwrap()
        );
        assert!(store.external_target_observations().unwrap().is_empty());
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(config.cache_dir.join("external-target-inventory.db"))
            .unwrap();

        assert_eq!(
            discover(
                &store,
                targets_only(&config.external_target_roots),
                DISCOVERY_TIME,
                0
            )
            .unwrap(),
            0
        );
        assert_eq!(
            store.external_target_observations().unwrap().len(),
            MAX_EXTERNAL_RECORDS
        );
        assert_eq!(store.tracked_target_roots(0).unwrap(), tracked);
        assert_eq!(
            discover(
                &store,
                targets_only(&config.external_target_roots),
                DISCOVERY_TIME,
                FRESH_FOR.as_secs()
            )
            .unwrap(),
            0
        );
        assert_eq!(
            store.external_target_observations().unwrap().len(),
            2 * MAX_EXTERNAL_RECORDS
        );
        assert_eq!(store.tracked_target_roots(0).unwrap(), tracked);
        assert_eq!(
            discover(
                &store,
                targets_only(&config.external_target_roots),
                DISCOVERY_TIME,
                2 * FRESH_FOR.as_secs()
            )
            .unwrap(),
            0
        );
        assert_eq!(
            store.external_target_observations().unwrap().len(),
            2 * MAX_EXTERNAL_RECORDS + 1
        );
        assert_eq!(store.tracked_target_roots(0).unwrap(), tracked);
    }

    #[test]
    fn daemon_finds_a_sibling_target_without_claiming_a_build_used_it() {
        if Command::new("git")
            .arg("--version")
            .output()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        let sibling = dir.path().join("sibling");
        let cache = dir.path().join("cache");
        std::fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        git(
            &repo,
            &[
                "-c",
                "user.name=Kache Test",
                "-c",
                "user.email=kache@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "base",
            ],
        );
        git(
            &repo,
            &[
                "worktree",
                "add",
                "-q",
                "--detach",
                sibling.to_str().unwrap(),
            ],
        );
        let original = cargo_target(&repo.join("rust"));
        let found = cargo_target(&sibling.join("rust"));
        let config = crate::test_support::test_config(cache);
        let store = Store::open(&config).unwrap();
        store
            .remember_target_root(&original, &repo.join("rust"))
            .unwrap();

        assert_eq!(
            discover(&store, targets_only(&[]), DISCOVERY_TIME, 0).unwrap(),
            1
        );
        assert_eq!(
            discover(&store, targets_only(&[]), DISCOVERY_TIME, 0).unwrap(),
            0
        );
        let roots = store.tracked_target_roots(0).unwrap();
        assert_eq!(roots.len(), 2);
        let sibling_row = roots
            .iter()
            .find(|root| root.path == found.canonicalize().unwrap())
            .unwrap();
        assert!(sibling_row.discovered);
        assert_eq!(
            sibling_row.workspace_root,
            sibling.join("rust").canonicalize().unwrap()
        );
        assert_eq!(sibling_row.rustc, None);

        let old_identity = sibling_row.identity;
        std::fs::rename(&found, sibling.join("old-target")).unwrap();
        cargo_target(&sibling.join("rust"));
        assert_eq!(
            discover(&store, targets_only(&[]), DISCOVERY_TIME, 0).unwrap(),
            1
        );
        let replaced = store
            .tracked_target_roots(0)
            .unwrap()
            .into_iter()
            .find(|root| root.path == found.canonicalize().unwrap())
            .unwrap();
        assert!(replaced.discovered);
        assert_ne!(replaced.identity, old_identity);

        store
            .remember_target_root(&found, &sibling.join("rust"))
            .unwrap();
        let row = store
            .tracked_target_roots(0)
            .unwrap()
            .into_iter()
            .find(|root| root.path == found)
            .unwrap();
        assert_eq!(store.tracked_target_roots(0).unwrap().len(), 2);
        assert!(
            !row.discovered,
            "a real build replaces discovery provenance"
        );

        store.forget_target_root(&found).unwrap();
        std::fs::remove_dir_all(&found).unwrap();
        std::fs::create_dir_all(found.join("debug")).unwrap();
        assert_eq!(
            discover(&store, targets_only(&[]), DISCOVERY_TIME, 0).unwrap(),
            0
        );
        assert_eq!(store.tracked_target_roots(0).unwrap().len(), 1);
    }
}
