use super::{
    Outcome, Policy, RegistrationKind, Report, Sample, apply, coordinator, load_latch,
    local_preview, local_registration, storage,
};
use crate::{
    config::{Config, maintenance_owner_uid},
    external_reaper::{self, PressureCandidate},
    platform::current_uid,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixStream as SyncStream,
    },
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
    sync::{Notify, Semaphore},
};

const MAX_REQUEST: usize = 16 * 1024;
const MAX_REPLY: usize = 8 * 1024 * 1024;
const OWNER_TIMEOUT: Duration = Duration::from_secs(40);
const FIRST_CHECK: Duration = Duration::from_secs(60);

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", tag = "op")]
enum Request {
    Wake,
    Evidence,
    Sample,
    Apply {
        goal: Option<u64>,
    },
    Targets {
        observe: bool,
        #[serde(default)]
        ignore_age: bool,
    },
    Clear {
        token: String,
        #[serde(default)]
        ignore_age: bool,
    },
    Registered {
        kind: RegistrationKind,
        index: usize,
        max_bytes: u64,
        #[serde(default)]
        ignore_age: bool,
    },
    RegisteredPreview {
        kind: RegistrationKind,
        index: usize,
        #[serde(default)]
        ignore_age: bool,
    },
    Session {
        id: String,
        parent: Option<String>,
        cwd: PathBuf,
        pid: u32,
        end: bool,
    },
    Sessions,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", tag = "reply", content = "body")]
enum Reply<T> {
    Ok(T),
    Error(String),
}

fn endpoint(uid: u32) -> PathBuf {
    if uid == 0 {
        "/run/kache-reclaim.sock".into()
    } else {
        PathBuf::from(format!("/run/user/{uid}/kache-reclaim.sock"))
    }
}

fn exchange<T: DeserializeOwned>(uid: u32, request: &Request, timeout: Duration) -> Result<T> {
    let path = endpoint(uid);
    let mut stream = SyncStream::connect(&path)
        .with_context(|| format!("reclaim daemon at {}", path.display()))?;
    ensure!(
        peer_uid(&stream)? == uid,
        "reclaim daemon has the wrong uid"
    );
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let bytes = serde_json::to_vec(request)?;
    ensure!(bytes.len() <= MAX_REQUEST, "reclaim request too large");
    stream.write_all(&bytes)?;
    stream.shutdown(std::net::Shutdown::Write)?;
    let mut bytes = Vec::new();
    stream
        .take((MAX_REPLY + 1) as u64)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= MAX_REPLY, "reclaim reply too large");
    match serde_json::from_slice(&bytes)? {
        Reply::Ok(value) => Ok(value),
        Reply::Error(error) => bail!("{error}"),
    }
}

fn peer_uid(stream: &SyncStream) -> Result<u32> {
    use std::os::fd::AsRawFd;
    let mut creds = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the descriptor is live and both output buffers match SO_PEERCRED.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut creds).cast(),
            &raw mut len,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure!(
        len as usize == size_of::<libc::ucred>(),
        "incomplete reclaim peer credentials"
    );
    Ok(creds.uid)
}

pub(super) fn sample(config: &Config) -> Result<(Sample, bool)> {
    exchange(coordinator(config)?, &Request::Sample, OWNER_TIMEOUT)
}

pub(super) fn apply_request(config: &Config, goal: Option<u64>) -> Result<Report> {
    exchange(
        coordinator(config)?,
        &Request::Apply { goal },
        Duration::from_secs(840),
    )
}

pub(super) fn owner_candidates(
    uid: u32,
    observe: bool,
    ignore_age: bool,
) -> Result<Vec<PressureCandidate>> {
    exchange(
        uid,
        &Request::Targets {
            observe,
            ignore_age,
        },
        OWNER_TIMEOUT,
    )
}

pub(super) fn owner_apply(uid: u32, token: &str, ignore_age: bool) -> Result<bool> {
    exchange(
        uid,
        &Request::Clear {
            token: token.into(),
            ignore_age,
        },
        OWNER_TIMEOUT,
    )
}

pub(super) fn registered_batch(
    uid: u32,
    kind: RegistrationKind,
    index: usize,
    max_bytes: u64,
    ignore_age: bool,
) -> Result<crate::reclaim_cache::Batch> {
    exchange(
        uid,
        &Request::Registered {
            kind,
            index,
            max_bytes,
            ignore_age,
        },
        OWNER_TIMEOUT,
    )
}

pub(super) fn registered_preview(
    uid: u32,
    kind: RegistrationKind,
    index: usize,
    ignore_age: bool,
) -> Result<crate::reclaim_cache::Preview> {
    exchange(
        uid,
        &Request::RegisteredPreview {
            kind,
            index,
            ignore_age,
        },
        OWNER_TIMEOUT,
    )
}

pub(super) fn unreachable(error: &anyhow::Error) -> bool {
    error.downcast_ref::<std::io::Error>().is_some_and(|error| {
        matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
        )
    })
}

pub(super) fn activate_owner(user: &str) {
    use std::process::{Command, Stdio};
    if current_uid() != 0
        || user.is_empty()
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return;
    }
    let machine = format!("{user}@.host");
    let child = Command::new("systemctl")
        .args(["--user", "--machine", &machine, "start", "kache.service"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    if let Ok(mut child) = child {
        let until = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            if !matches!(child.try_wait(), Ok(None)) {
                break;
            }
            if std::time::Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

pub(super) fn hint(config: &Config) {
    send_hint(config, &Request::Wake);
}

pub(super) fn evidence(config: &Config) {
    send_hint(config, &Request::Evidence);
}

fn send_hint(config: &Config, request: &Request) {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = crate::maintenance::unix_now_secs();
    let last = LAST.load(Relaxed);
    if now >= last && now - last < 2 {
        return;
    }
    if LAST.compare_exchange(last, now, Relaxed, Relaxed).is_err() {
        return;
    }
    if let Ok(uid) = coordinator(config) {
        let _ = exchange::<()>(uid, request, Duration::from_secs(1));
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Session {
    id: String,
    parent: Option<String>,
    cwd: PathBuf,
    pid: u32,
    start: u64,
}

fn process_start(pid: u32, uid: u32) -> Result<u64> {
    ensure!(pid > 0, "invalid harness pid");
    let path = PathBuf::from(format!("/proc/{pid}"));
    ensure!(
        fs::metadata(&path)?.uid() == uid,
        "harness pid does not belong to the daemon user"
    );
    let stat = fs::read_to_string(path.join("stat"))?;
    Ok(stat
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .context("cannot read harness start time")?
        .parse()?)
}

pub(crate) fn session_command(
    id: Option<String>,
    parent: Option<String>,
    pid: Option<u32>,
    end: bool,
    list: bool,
) -> Result<()> {
    let uid = current_uid();
    if list {
        let sessions: Vec<Session> = exchange(uid, &Request::Sessions, OWNER_TIMEOUT)?;
        println!("{}", serde_json::to_string(&sessions)?);
        return Ok(());
    }
    exchange(
        uid,
        &Request::Session {
            id: id.context("session id is required")?,
            parent,
            cwd: std::env::current_dir()?,
            // SAFETY: getppid has no preconditions.
            pid: pid.unwrap_or_else(|| unsafe { libc::getppid() as u32 }),
            end,
        },
        OWNER_TIMEOUT,
    )
}

struct Server {
    config: Config,
    policy: &'static Policy,
    coordinator: u32,
    own: u32,
    participants: Vec<u32>,
    wake: Notify,
    pending: std::sync::atomic::AtomicBool,
    sessions: Mutex<HashMap<(u32, String), Session>>,
    completed: std::sync::atomic::AtomicU64,
    cycle: Mutex<Option<Completed>>,
    targets_scan: Mutex<()>,
}

struct Completed {
    goal: Option<u64>,
    report: std::result::Result<Arc<Report>, String>,
}

impl Server {
    fn handle(&self, peer: u32, request: Request) -> Result<Vec<u8>> {
        let is_coordinator = self.own == self.coordinator;
        let trusted_owner = peer == self.coordinator || peer == self.own;
        match request {
            Request::Wake
                if is_coordinator && (trusted_owner || self.participants.contains(&peer)) =>
            {
                self.wake.notify_one();
                response(())
            }
            Request::Evidence
                if is_coordinator && (trusted_owner || self.participants.contains(&peer)) =>
            {
                if self.pending.load(std::sync::atomic::Ordering::Relaxed) {
                    self.wake.notify_one();
                }
                response(())
            }
            Request::Sample
                if is_coordinator && (trusted_owner || self.participants.contains(&peer)) =>
            {
                let storage = storage()?;
                let sample = Sample::read(&storage)?;
                let latched = sample.latch(self.policy, load_latch(&storage)?);
                response((sample, latched))
            }
            Request::Apply { goal } if is_coordinator && peer == self.own => {
                response(self.run(goal)?.as_ref())
            }
            Request::Targets {
                observe,
                ignore_age,
            } if trusted_owner => {
                let _scan = match self.targets_scan.try_lock() {
                    Ok(guard) => guard,
                    Err(std::sync::TryLockError::WouldBlock) => {
                        bail!("target inventory scan already in progress");
                    }
                    Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
                };
                let storage = storage()?;
                crate::managed_targets::unix::verify_mount(&storage)?;
                let min_age = if ignore_age {
                    Duration::ZERO
                } else {
                    self.policy.target_age()
                };
                response(external_reaper::pressure_candidates(
                    &self.config,
                    &storage.mount,
                    min_age,
                    observe,
                )?)
            }
            Request::Clear { token, ignore_age } if peer == self.coordinator => {
                let storage = storage()?;
                crate::managed_targets::unix::verify_mount(&storage)?;
                let min_age = if ignore_age {
                    Duration::ZERO
                } else {
                    self.policy.target_age()
                };
                response(external_reaper::pressure_apply(
                    &self.config,
                    &storage.mount,
                    min_age,
                    &token,
                )?)
            }
            Request::Registered {
                kind,
                index,
                max_bytes,
                ignore_age,
            } if peer == self.coordinator => {
                let storage = storage()?;
                response(local_registration(
                    &self.config,
                    self.policy,
                    &storage,
                    kind,
                    index,
                    max_bytes,
                    ignore_age,
                )?)
            }
            Request::RegisteredPreview {
                kind,
                index,
                ignore_age,
            } if peer == self.coordinator => response(local_preview(
                &self.config,
                self.policy,
                &storage()?,
                kind,
                index,
                ignore_age,
            )?),
            Request::Session {
                id,
                parent,
                cwd,
                pid,
                end,
            } if peer == self.own => {
                let valid_id =
                    |s: &str| !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control);
                ensure!(
                    valid_id(&id) && parent.as_deref().is_none_or(valid_id),
                    "invalid session identifier"
                );
                let mut sessions = self
                    .sessions
                    .lock()
                    .map_err(|_| anyhow::anyhow!("reclaim session map failed"))?;
                sessions.retain(|_, s| {
                    process_start(s.pid, self.own).is_ok_and(|start| start == s.start)
                });
                if end {
                    sessions.remove(&(pid, id));
                } else {
                    ensure!(
                        sessions.len() < 4096 || sessions.contains_key(&(pid, id.clone())),
                        "reclaim session map full"
                    );
                    let start = process_start(pid, self.own)?;
                    let cwd = cwd.canonicalize()?;
                    ensure!(cwd.is_dir(), "session workdir must be a directory");
                    sessions.insert(
                        (pid, id.clone()),
                        Session {
                            id,
                            parent,
                            cwd,
                            pid,
                            start,
                        },
                    );
                }
                response(())
            }
            Request::Sessions if peer == self.own => {
                let mut sessions = self
                    .sessions
                    .lock()
                    .map_err(|_| anyhow::anyhow!("reclaim session map failed"))?;
                sessions.retain(|_, s| {
                    process_start(s.pid, self.own).is_ok_and(|start| start == s.start)
                });
                response(sessions.values().collect::<Vec<_>>())
            }
            _ => bail!("reclaim request is not authorized for uid {peer}"),
        }
    }

    fn admits(&self, peer: u32) -> bool {
        peer == self.own
            || peer == self.coordinator
            || (self.own == self.coordinator && self.participants.contains(&peer))
    }

    fn run(&self, goal: Option<u64>) -> Result<Arc<Report>> {
        use std::sync::atomic::Ordering::Relaxed;
        let observed = self.completed.load(Relaxed);
        let mut cycle = self
            .cycle
            .lock()
            .map_err(|_| anyhow::anyhow!("reclaim cycle failed"))?;
        if observed != self.completed.load(Relaxed)
            && let Some(completed) = cycle.as_ref().filter(|last| last.goal == goal)
        {
            return completed.report.clone().map_err(anyhow::Error::msg);
        }
        let result = apply(&self.config, self.policy, goal).map(Arc::new);
        if goal.is_none()
            && let Ok(report) = &result
        {
            self.pending.store(report.remaining_bytes > 0, Relaxed);
        }
        *cycle = Some(Completed {
            goal,
            report: result
                .as_ref()
                .map(Arc::clone)
                .map_err(|err| format!("{err:#}")),
        });
        self.completed.fetch_add(1, Relaxed);
        result
    }
}

fn response(value: impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&Reply::Ok(value))?;
    ensure!(bytes.len() <= MAX_REPLY, "reclaim reply too large");
    Ok(bytes)
}

async fn connection(mut stream: UnixStream, state: Arc<Server>, uid: u32) -> Result<()> {
    let mut bytes = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(3),
        (&mut stream)
            .take((MAX_REQUEST + 1) as u64)
            .read_to_end(&mut bytes),
    )
    .await??;
    ensure!(bytes.len() <= MAX_REQUEST, "reclaim request too large");
    let request: Request = serde_json::from_slice(&bytes)?;
    let bytes = if matches!(request, Request::Wake | Request::Evidence) {
        state.handle(uid, request)
    } else {
        tokio::task::spawn_blocking(move || state.handle(uid, request)).await?
    }
    .or_else(|err| serde_json::to_vec(&Reply::<()>::Error(format!("{err:#}"))))?;
    tokio::time::timeout(Duration::from_secs(5), stream.write_all(&bytes)).await??;
    Ok(())
}

struct SocketPath {
    path: PathBuf,
    inode: u64,
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.ino() == self.inode && m.file_type().is_socket())
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn bind(uid: u32) -> Result<(UnixListener, SocketPath)> {
    let path = endpoint(uid);
    let parent = path
        .parent()
        .context("reclaim endpoint has no parent directory")?;
    let meta = fs::symlink_metadata(parent)?;
    ensure!(
        meta.is_dir() && meta.uid() == uid && meta.mode() & 0o022 == 0,
        "unsafe reclaim socket parent {}",
        parent.display()
    );
    if let Ok(meta) = fs::symlink_metadata(&path) {
        ensure!(
            meta.file_type().is_socket() && meta.uid() == uid,
            "unsafe existing reclaim socket {}",
            path.display()
        );
        match SyncStream::connect(&path) {
            Ok(_) => bail!("reclaim socket is in use: {}", path.display()),
            Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused => {
                fs::remove_file(&path)?
            }
            Err(err) => return Err(err.into()),
        }
    }
    let listener = UnixListener::bind(&path)?;
    let guard = SocketPath {
        inode: fs::symlink_metadata(&path)?.ino(),
        path,
    };
    fs::set_permissions(
        &guard.path,
        fs::Permissions::from_mode(if uid == 0 { 0o666 } else { 0o600 }),
    )?;
    Ok((listener, guard))
}

pub(super) fn spawn(
    config: &Config,
    policy: &'static Policy,
) -> Result<tokio::task::JoinHandle<()>> {
    let own = current_uid();
    let coordinator = coordinator(config)?;
    ensure!(
        coordinator == own || coordinator == 0,
        "shared reclaim coordinator must run as root"
    );
    let participants = policy
        .participating_users
        .iter()
        .filter_map(|name| maintenance_owner_uid(name))
        .collect();
    let (listener, guard) = bind(own)?;
    let state = Arc::new(Server {
        config: config.clone(),
        policy,
        coordinator,
        own,
        participants,
        wake: Notify::new(),
        pending: Default::default(),
        sessions: Mutex::default(),
        completed: Default::default(),
        cycle: Mutex::default(),
        targets_scan: Mutex::default(),
    });
    let is_coordinator = coordinator == own;
    let requests = Arc::new(Semaphore::new(16));
    Ok(tokio::spawn(async move {
        let _guard = guard;
        let mut jobs = tokio::task::JoinSet::new();
        if is_coordinator {
            jobs.spawn(background(Arc::clone(&state)));
        }
        jobs.spawn(observe_backings(Arc::clone(&state)));
        loop {
            tokio::select! {
                _ = jobs.join_next(), if !jobs.is_empty() => {},
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let Ok(peer) = stream.peer_cred() else { continue };
                    let uid = peer.uid();
                    if !state.admits(uid) { continue; }
                    let Ok(permit) = Arc::clone(&requests).try_acquire_owned() else { continue };
                    let state = Arc::clone(&state);
                    jobs.spawn(async move {
                        let _permit = permit;
                        if let Err(err) = connection(stream, state, uid).await {
                            tracing::debug!("reclaim local request: {err:#}");
                        }
                    });
                }
            }
        }
    }))
}

async fn background(state: Arc<Server>) {
    let delay = if super::latch_path().is_ok_and(|path| path.is_file()) {
        Duration::ZERO
    } else {
        FIRST_CHECK
    };
    let mut tick = tokio::time::interval_at(
        tokio::time::Instant::now() + delay,
        Duration::from_secs(u64::from(state.policy.check_interval_seconds)),
    );
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = tick.tick() => {},
            _ = state.wake.notified() => {},
        }
        let state = Arc::clone(&state);
        match tokio::task::spawn_blocking(move || state.run(None)).await {
            Ok(Ok(report)) if matches!(report.outcome, Outcome::Healthy) => {}
            Ok(Ok(report)) => {
                tracing::info!(outcome = ?report.outcome, remaining_bytes = report.remaining_bytes, cleared_targets = report.reclaimed_targets.len(), cache_bytes = report.cache_bytes_evicted, notes = ?report.notes, "volume reclaim")
            }
            Ok(Err(err)) => tracing::warn!("volume reclaim failed: {err:#}"),
            Err(err) => tracing::warn!("volume reclaim worker failed: {err:#}"),
        }
    }
}

async fn observe_backings(state: Arc<Server>) {
    let mut tick = tokio::time::interval(Duration::from_secs(u64::from(
        state.policy.check_interval_seconds,
    )));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        let state = Arc::clone(&state);
        match tokio::task::spawn_blocking(move || {
            let storage = storage()?;
            crate::managed_targets::unix::verify_mount(&storage)?;
            external_reaper::pressure_observe(&state.config, &storage.mount)
        })
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => tracing::warn!("reclaim target observation: {error:#}"),
            Err(error) => tracing::warn!("reclaim target observation worker: {error:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn participant_can_signal_pressure_but_cannot_apply_or_clear() {
        static POLICY: std::sync::LazyLock<Policy> = std::sync::LazyLock::new(Policy::default);
        let mut state = Server {
            config: crate::test_support::test_config(PathBuf::from("/unused")),
            policy: &POLICY,
            coordinator: 0,
            own: 0,
            participants: vec![1001],
            wake: Notify::new(),
            pending: Default::default(),
            sessions: Mutex::default(),
            completed: Default::default(),
            cycle: Mutex::default(),
            targets_scan: Mutex::default(),
        };
        assert!(state.handle(1001, Request::Wake).is_ok());
        assert!(!state.admits(1002));
        let denied = state
            .handle(1001, Request::Apply { goal: Some(1) })
            .unwrap_err();
        assert!(denied.to_string().contains("not authorized"));
        state.own = 1001;
        let denied = state
            .handle(
                1001,
                Request::Clear {
                    token: "token".into(),
                    ignore_age: false,
                },
            )
            .unwrap_err();
        assert!(denied.to_string().contains("not authorized"));
        let denied = state
            .handle(
                1001,
                Request::Registered {
                    kind: RegistrationKind::Scratch,
                    index: 0,
                    max_bytes: 1,
                    ignore_age: false,
                },
            )
            .unwrap_err();
        assert!(denied.to_string().contains("not authorized"));
    }

    #[test]
    fn concurrent_target_inventory_scan_is_rejected_without_stacking() {
        static POLICY: std::sync::LazyLock<Policy> = std::sync::LazyLock::new(Policy::default);
        let state = Server {
            config: crate::test_support::test_config(PathBuf::from("/unused")),
            policy: &POLICY,
            coordinator: 0,
            own: 1001,
            participants: vec![],
            wake: Notify::new(),
            pending: Default::default(),
            sessions: Mutex::default(),
            completed: Default::default(),
            cycle: Mutex::default(),
            targets_scan: Mutex::default(),
        };
        let _held = state.targets_scan.lock().unwrap();
        let busy = state
            .handle(
                0,
                Request::Targets {
                    observe: true,
                    ignore_age: false,
                },
            )
            .unwrap_err();
        assert!(
            busy.to_string().contains("already in progress"),
            "expected busy error, got: {busy:#}"
        );
    }
}
