use crate::config::managed_storage::{ManagedMount, ManagedStorage};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::Command,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BtrfsObjectId {
    pub fsid: [u8; 16],
    pub handle_type: i32,
    pub handle: Vec<u8>,
}

impl BtrfsObjectId {
    pub(crate) fn digest(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"kache-btrfs-object-v1\0");
        hasher.update(&self.fsid);
        hasher.update(&self.handle_type.to_le_bytes());
        hasher.update(&(self.handle.len() as u64).to_le_bytes());
        hasher.update(&self.handle);
        hasher.finalize().to_hex().to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ObjectId {
    pub device: u64,
    pub inode: u64,
    pub uid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btrfs: Option<BtrfsObjectId>,
}
impl ObjectId {
    pub fn from_file(file: &fs::File) -> Result<Self> {
        let m = file.metadata()?;
        ensure!(m.is_dir(), "not an ordinary directory");
        #[cfg(target_os = "linux")]
        let btrfs = match kache_fs::btrfs_fsid(file)? {
            Some(fsid) => match kache_fs::export_file_handle(file) {
                Ok(exported) if !exported.handle.bytes.is_empty() => Some(BtrfsObjectId {
                    fsid,
                    handle_type: exported.handle.handle_type,
                    handle: exported.handle.bytes,
                }),
                Ok(_) => None,
                Err(err)
                    if err.kind() == std::io::ErrorKind::Unsupported
                        || matches!(
                            err.raw_os_error(),
                            Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EPERM)
                        ) =>
                {
                    None
                }
                Err(err) => return Err(err.into()),
            },
            None => None,
        };
        #[cfg(not(target_os = "linux"))]
        let btrfs = None;
        Ok(Self {
            device: m.dev(),
            inode: m.ino(),
            uid: m.uid(),
            btrfs,
        })
    }

    pub fn read(path: &Path) -> Result<Self> {
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("not an ordinary directory: {}", path.display()))?;
        Self::from_file(&file)
    }

    pub(crate) fn same_object(&self, other: &Self) -> bool {
        match (&self.btrfs, &other.btrfs) {
            (Some(a), Some(b)) => a == b && self.uid == other.uid,
            _ => self.device == other.device && self.inode == other.inode && self.uid == other.uid,
        }
    }

    pub(crate) fn repair_matches(&self, current: &Self) -> bool {
        match (&self.btrfs, &current.btrfs) {
            (Some(a), Some(b)) => a == b && self.uid == current.uid,
            (Some(_), None) => false,
            (None, Some(_)) => self.inode == current.inode && self.uid == current.uid,
            (None, None) => {
                self.device == current.device
                    && self.inode == current.inode
                    && self.uid == current.uid
            }
        }
    }

    pub(crate) fn local_namespace_component(&self) -> String {
        if let Some(btrfs) = &self.btrfs {
            let digest = btrfs.digest();
            format!("btrfs-{}", &digest[..32])
        } else {
            format!("{}-{}", self.device, self.inode)
        }
    }

    fn key_component(&self) -> String {
        if let Some(btrfs) = &self.btrfs {
            format!("btrfs-{}", btrfs.digest())
        } else {
            format!("{}:{}", self.device, self.inode)
        }
    }
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}

// Every existing component is inspected, including ancestors outside the approved root.
pub(crate) fn checked_path(path: &Path, owned: bool) -> Result<()> {
    ensure!(path.is_absolute(), "path is not absolute");
    ensure!(
        path.components()
            .all(|p| matches!(p, Component::RootDir | Component::Normal(_))),
        "unnormalized path"
    );
    let mut current = PathBuf::new();
    for part in path.components() {
        ensure!(
            matches!(part, Component::RootDir | Component::Normal(_)),
            "unnormalized path"
        );
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(m) => {
                ensure!(m.is_dir(), "symlink or nondirectory: {}", current.display());
                if owned {
                    ensure!(
                        m.uid() == uid() || m.uid() == 0,
                        "foreign ancestor: {}",
                        current.display()
                    );
                }
                if owned {
                    // Allow root/self-owned group-shared roots (e.g. /mnt/Projects 2775); reject world-writable non-sticky.
                    ensure!(
                        m.mode() & 0o002 == 0 || m.mode() & libc::S_ISVTX != 0,
                        "world-writable ancestor: {}",
                        current.display()
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    if owned {
        match fs::symlink_metadata(path) {
            Ok(m) => {
                ensure!(m.is_dir(), "not an ordinary directory: {}", path.display());
                ensure!(m.uid() == uid(), "foreign directory owner");
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn btrfs_fsid(path: &Path) -> Result<Option<[u8; 16]>> {
    let file = fs::File::open(path)?;
    Ok(kache_fs::btrfs_fsid(&file)?)
}

#[cfg(target_os = "linux")]
pub(crate) fn mountinfo_fsroot(path: &Path) -> Result<Option<PathBuf>> {
    let text = fs::read_to_string("/proc/self/mountinfo")?;
    let mut best: Option<(usize, PathBuf)> = None;
    for line in text.lines() {
        let Some((left, _right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<_> = left.split_whitespace().collect();
        if fields.len() < 6 {
            continue;
        }
        let mount_point = Path::new(fields[4]);
        if path.starts_with(mount_point) {
            let len = fields[4].len();
            if best.as_ref().is_none_or(|(best_len, _)| len >= *best_len) {
                best = Some((len, PathBuf::from(fields[3])));
            }
        }
    }
    Ok(best.map(|(_, fsroot)| fsroot))
}

pub(crate) fn verify_mount(policy: &ManagedStorage) -> Result<ObjectId> {
    policy.validate()?;
    checked_path(&policy.mount, false)?;
    let id = ObjectId::read(&policy.mount)?;
    match &policy.identity {
        ManagedMount::Generic { device } => ensure!(id.device == *device, "build device changed"),
        ManagedMount::Btrfs { uuid, subvolume } => {
            #[cfg(target_os = "linux")]
            {
                let fsid = btrfs_fsid(&policy.mount)?.context("configured mount is not Btrfs")?;
                ensure!(
                    hex::encode(fsid).eq_ignore_ascii_case(&uuid.replace('-', "")),
                    "filesystem UUID mismatch"
                );
                let text = fs::read_to_string("/proc/self/mountinfo")?;
                let entries: Vec<_> = text
                    .lines()
                    .filter_map(|line| {
                        let (left, right) = line.split_once(" - ")?;
                        let fields: Vec<_> = left.split_whitespace().collect();
                        (fields.len() >= 6 && fields[4] == policy.mount.to_str()?)
                            .then_some((fields, right))
                    })
                    .collect();
                ensure!(
                    entries.len() == 1,
                    "mounted root uncertain (escaped paths unsupported)"
                );
                let (fields, right) = &entries[0];

                // Btrfs assigns each subvolume its own anonymous st_dev distinct from
                // mountinfo's superblock major:minor; UUID (BTRFS_IOC_FS_INFO) + fstype + subvol root are authoritative.
                ensure!(
                    right.starts_with("btrfs ") && Path::new(fields[3]) == subvolume,
                    "Btrfs fstype/subvolume mismatch"
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (uuid, subvolume);
                anyhow::bail!("Btrfs verification requires Linux");
            }
        }
    }
    Ok(id)
}

fn git_command(path: &Path, env: &BTreeMap<OsString, OsString>) -> Command {
    let mut command = Command::new("git");
    // Clear all Git-local/config injection variables, including future additions.
    command.env_clear().envs(
        env.iter()
            .filter(|(k, _)| !k.to_string_lossy().starts_with("GIT_")),
    );
    command
        .args(["-c", "core.fsmonitor=false", "-C"])
        .arg(path)
        .env("GIT_OPTIONAL_LOCKS", "0");
    command
}
pub(crate) fn git(
    path: &Path,
    env: &BTreeMap<OsString, OsString>,
    args: &[&str],
) -> Result<Option<String>> {
    let output = git_command(path, env).args(args).output()?;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(Some(
        String::from_utf8(output.stdout)?
            .trim_end_matches('\n')
            .to_owned(),
    ))
}
fn component(value: &str) -> Result<&str> {
    ensure!(
        !value.is_empty()
            && value != "."
            && value != ".."
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
        "unsafe namespace component: {value:?}"
    );
    Ok(value)
}
fn remote_namespace(remote: &str) -> Result<(String, String, String)> {
    let (host, path) = if let Some((_, rest)) = remote.split_once("://") {
        let (host, path) = rest
            .split_once('/')
            .context("remote missing repository path")?;
        (host.rsplit('@').next().unwrap_or(host), path)
    } else {
        let (host, path) = remote
            .split_once(':')
            .context("local remote is not a host identity")?;
        (host.rsplit('@').next().unwrap_or(host), path)
    };
    let path = path.strip_suffix(".git").unwrap_or(path);
    let parts: Vec<_> = path.split('/').collect();
    ensure!(
        parts.len() == 2,
        "remote must identify exactly owner/repository"
    );
    Ok((
        component(host)?.to_ascii_lowercase(),
        component(parts[0])?.into(),
        component(parts[1])?.into(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Consumer {
    pub workspace: ObjectId,
    pub worktree: ObjectId,
    pub common: ObjectId,
    pub path: PathBuf,
    pub workspace_suffix: PathBuf,
    pub provenance: String,
    pub namespace: PathBuf,
    pub backing_identity: Option<ObjectId>,
    #[serde(default)]
    pub adoption_id: Option<i64>,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub last_seen_unix: Option<u64>,
    #[serde(default)]
    pub orphaned_since_unix: Option<u64>,
}
impl Consumer {
    pub fn key(&self) -> String {
        if self.common.btrfs.is_none()
            && self.worktree.btrfs.is_none()
            && self.workspace.btrfs.is_none()
        {
            return format!(
                "{}:{}:{}:{}:{}:{}:{}",
                self.common.device,
                self.common.inode,
                self.worktree.device,
                self.worktree.inode,
                self.workspace.device,
                self.workspace.inode,
                self.workspace.uid
            );
        }
        format!(
            "btrfs:{}:{}:{}:{}",
            self.common.key_component(),
            self.worktree.key_component(),
            self.workspace.key_component(),
            self.workspace.uid
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Operation {
    Provision,
    Absorb,
    Linked,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Decision {
    OptOut(String),
    Ready(Box<Plan>),
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Plan {
    pub operation: Operation,
    pub consumer: Consumer,
    pub source: PathBuf,
    pub backing: PathBuf,
    pub mount: ObjectId,
    pub source_identity: Option<ObjectId>,
    #[serde(default)]
    pub existing_link: Option<PathBuf>,
}

/// Caller supplies a captured environment and Cargo executable, not a shell command.
/// No build, metadata dependency resolution, scripts, hooks or network are invoked.
pub(crate) fn plan(
    policy: &ManagedStorage,
    cwd: &Path,
    cargo: &Path,
    cargo_home: &Path,
    env: &BTreeMap<OsString, OsString>,
    operation: Operation,
    consumers: &[Consumer],
) -> Result<Decision> {
    plan_with_intents(
        policy,
        cwd,
        cargo,
        cargo_home,
        env,
        operation,
        consumers,
        &[],
        &|_| Ok(false),
    )
}

pub(crate) fn plan_with_intents(
    policy: &ManagedStorage,
    cwd: &Path,
    cargo: &Path,
    cargo_home: &Path,
    env: &BTreeMap<OsString, OsString>,
    operation: Operation,
    consumers: &[Consumer],
    intents: &[Plan],
    adopted_backing: &dyn Fn(&Path) -> Result<bool>,
) -> Result<Decision> {
    policy.validate()?;
    if !policy.enabled {
        return Ok(Decision::OptOut("managed storage disabled".into()));
    }
    for key in [
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET_DIR",
        "CARGO_BUILD_BUILD_DIR",
    ] {
        if env.contains_key(std::ffi::OsStr::new(key)) {
            return Ok(Decision::OptOut(format!(
                "explicit Cargo environment: {key}"
            )));
        }
    }
    for dir in
        std::iter::once(cargo_home.to_owned()).chain(cwd.ancestors().map(|p| p.join(".cargo")))
    {
        let legacy = dir.join("config");
        let config = if legacy.exists() {
            legacy
        } else {
            dir.join("config.toml")
        };
        let text = match fs::read_to_string(config) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let table: toml::Table = text.parse()?;
        if table.contains_key("include")
            || table
                .get("build")
                .and_then(|v| v.as_table())
                .is_some_and(|b| b.contains_key("target-dir") || b.contains_key("build-dir"))
            || table
                .get("env")
                .and_then(|v| v.as_table())
                .is_some_and(|v| {
                    [
                        "CARGO_TARGET_DIR",
                        "CARGO_BUILD_TARGET_DIR",
                        "CARGO_BUILD_BUILD_DIR",
                    ]
                    .iter()
                    .any(|key| v.contains_key(*key))
                })
        {
            return Ok(Decision::OptOut(
                "explicit or included Cargo placement configuration".into(),
            ));
        }
    }
    checked_path(cwd, true)?;
    let output = Command::new(cargo)
        .env_clear()
        .envs(env)
        .env("CARGO_HOME", cargo_home)
        .current_dir(cwd)
        .args(["locate-project", "--workspace", "--message-format", "plain"])
        .output()?;
    ensure!(
        output.status.success(),
        "Cargo workspace resolution failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest = PathBuf::from(String::from_utf8(output.stdout)?.trim_end_matches('\n'));
    let workspace = manifest
        .parent()
        .context("workspace manifest has no parent")?
        .to_owned();
    checked_path(&workspace, true)?;
    ensure!(
        policy
            .repository_roots
            .iter()
            .any(|p| workspace.starts_with(p)),
        "workspace outside approved source roots"
    );
    let top = git(&workspace, env, &["rev-parse", "--show-toplevel"])?;
    let (top, workspace_id, worktree_id, common_id, provenance, owner, repo, branch) =
        if let Some(top) = top {
            let top = PathBuf::from(top);
            let common = PathBuf::from(
                git(
                    &workspace,
                    env,
                    &["rev-parse", "--path-format=absolute", "--git-common-dir"],
                )?
                .context("Git common directory unavailable")?,
            );
            checked_path(&top, true)?;
            checked_path(&common, true)?;
            let workspace_id = ObjectId::read(&workspace)?;
            let worktree_id = if top == workspace {
                workspace_id.clone()
            } else {
                ObjectId::read(&top)?
            };
            let common_id = ObjectId::read(&common)?;
            let remote = git(&workspace, env, &["config", "--get", "remote.origin.url"])?;
            let (provenance, owner, repo) = match remote {
                Some(remote) => {
                    let (host, owner, repo) = remote_namespace(&remote)?;
                    (format!("{host}/{owner}/{repo}"), owner, repo)
                }
                None => {
                    let name = common_id.local_namespace_component();
                    (format!("local:{name}"), "local".into(), name)
                }
            };
            let branch = match git(
                &workspace,
                env,
                &["symbolic-ref", "--quiet", "--short", "HEAD"],
            )? {
                Some(branch) => branch,
                None => format!(
                    "detached-{}",
                    git(&workspace, env, &["rev-parse", "--verify", "HEAD"])?
                        .context("Git HEAD unavailable")?
                ),
            };
            (
                top,
                workspace_id,
                worktree_id,
                common_id,
                provenance,
                owner,
                repo,
                branch,
            )
        } else {
            let workspace_id = ObjectId::read(&workspace)?;
            let name = workspace_id.local_namespace_component();
            (
                workspace.clone(),
                workspace_id.clone(),
                workspace_id.clone(),
                workspace_id,
                format!("path:{name}"),
                "local".into(),
                name,
                "path".into(),
            )
        };
    let mut namespace = PathBuf::from(owner).join(repo);
    let workspace_suffix = workspace.strip_prefix(&top)?.to_owned();
    if !workspace_suffix.as_os_str().is_empty() {
        // Git branch components accepted here cannot contain '+'.
        namespace.push("+workspaces");
        namespace.push(
            blake3::hash(workspace_suffix.as_os_str().as_encoded_bytes())
                .to_hex()
                .as_str(),
        );
    }
    let branch_start = namespace.components().count();
    for part in branch.split('/') {
        namespace.push(component(part)?);
    }
    let mut consumer = Consumer {
        workspace: workspace_id,
        worktree: worktree_id,
        common: common_id,
        path: workspace.clone(),
        workspace_suffix,
        provenance,
        namespace,
        backing_identity: None,
        adoption_id: None,
        ephemeral: false,
        last_seen_unix: None,
        orphaned_since_unix: None,
    };
    let self_key = consumer.key();
    let namespace_prefix: PathBuf = consumer
        .namespace
        .components()
        .take(branch_start + 1)
        .collect();
    let active_related: Vec<&Consumer> = consumers
        .iter()
        .filter(|other| {
            let a = &consumer.namespace;
            let b = &other.namespace;
            a == b || a.starts_with(b) || b.starts_with(a) || b.starts_with(&namespace_prefix)
        })
        .filter(|other| !super::reconcile::is_positively_removed(policy, other, env))
        .collect();
    for other in &active_related {
        let a = &consumer.namespace;
        let b = &other.namespace;
        if a == b {
            ensure!(
                consumer.provenance == other.provenance
                    && other.common.same_object(&consumer.common)
                    && consumer.workspace_suffix == other.workspace_suffix,
                "incompatible workspace/repository/remote sharing"
            );
        } else {
            ensure!(
                !a.starts_with(b) && !b.starts_with(a),
                "overlapping branch namespace"
            );
        }
    }
    let mount = verify_mount(policy)?;
    let source = workspace.join("target");
    let (source_identity, existing_link) = match fs::symlink_metadata(&source) {
        Ok(meta) if meta.file_type().is_symlink() => {
            ensure!(
                operation != Operation::Absorb,
                "target is already a symlink"
            );
            let raw_target = fs::read_link(&source)?;
            let resolved = if raw_target.is_absolute() {
                raw_target
            } else {
                workspace.join(raw_target)
            };
            let normalized: PathBuf = resolved.components().collect();
            checked_path(&normalized, true)?;
            ensure!(
                normalized.starts_with(policy.target_root()) && normalized != policy.target_root(),
                "existing target symlink points outside managed target root"
            );
            (None, Some(normalized))
        }
        Ok(meta) if meta.is_dir() => {
            checked_path(&source, true)?;
            ensure!(
                operation == Operation::Absorb,
                "target is a directory; run kache targets absorb",
            );
            (Some(ObjectId::read(&source)?), None)
        }
        Ok(_) => anyhow::bail!("target path is neither a directory nor a symlink"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure!(
                operation == Operation::Provision,
                "expected an existing target for {operation:?}",
            );
            (None, None)
        }
        Err(e) => return Err(e.into()),
    };
    if operation == Operation::Linked {
        let link = existing_link
            .as_ref()
            .context("expected a target symlink")?;
        consumer.namespace = link.strip_prefix(policy.target_root())?.to_owned();
    }
    let backing = policy.target_root().join(&consumer.namespace);
    checked_path(&backing, true)?;
    ensure!(
        !source.starts_with(&backing) && !backing.starts_with(&source),
        "source and backing overlap"
    );
    match fs::symlink_metadata(policy.target_root()) {
        Ok(m) => {
            ensure!(
                m.is_dir(),
                "not an ordinary directory: {}",
                policy.target_root().display()
            );
            ensure!(m.dev() == mount.device, "nested mount at target root");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    consumer.backing_identity = backing
        .exists()
        .then(|| ObjectId::read(&backing))
        .transpose()?;
    let matching: Vec<_> = active_related
        .iter()
        .copied()
        .filter(|c| c.namespace == consumer.namespace)
        .collect();
    let matching_intent = intents.iter().any(|intent| {
        intent.consumer.key() == self_key && intent.consumer.namespace == consumer.namespace
    });
    // Adopting a pre-existing workspace target symlink that already points to this verified
    // user-owned backing allows seamless cutover from legacy provisioning without overwriting.
    let self_linked =
        operation != Operation::Absorb && existing_link.as_deref() == Some(backing.as_path());
    ensure!(
        matching.iter().all(
            |c| match (&c.backing_identity, &consumer.backing_identity) {
                (None, _) => true,
                (Some(recorded), Some(current)) => recorded.same_object(current),
                (Some(_), None) => false,
            }
        ),
        "backing identity changed"
    );
    let registered = !matching.is_empty() || matching_intent || self_linked;
    // A branch this workspace left keeps no consumer, only the consent recorded when it was provisioned.
    let adopted = consumer.backing_identity.is_some() && !registered && adopted_backing(&backing)?;
    ensure!(
        consumer.backing_identity.is_none() || registered || adopted,
        "unregistered backing namespace"
    );
    // An unregistered branch prefix could hold an older branch's build payload.
    let mut parent = policy.target_root();
    for (idx, part) in consumer.namespace.components().enumerate() {
        parent.push(part);
        match fs::symlink_metadata(&parent) {
            Ok(m) => {
                ensure!(
                    m.is_dir(),
                    "not an ordinary directory: {}",
                    parent.display()
                );
                ensure!(m.dev() == mount.device, "nested mount in backing namespace");
                if idx >= branch_start {
                    let rel = parent.strip_prefix(policy.target_root()).unwrap();
                    let known_consumer =
                        active_related.iter().any(|c| c.namespace.starts_with(rel));
                    // A branch prefix dir created by kache for now-removed slash branches
                    // is a namespace container, not an older branch's build payload.
                    let known_prefix_container = rel != consumer.namespace
                        && !consumers.iter().any(|c| c.namespace == rel)
                        && consumers
                            .iter()
                            .any(|c| c.namespace.starts_with(rel) && c.namespace != rel);
                    let known_intent = intents
                        .iter()
                        .any(|i| i.consumer.namespace.starts_with(rel));
                    // Consent for the leaf cannot overlap consent for a prefix, so only a
                    // consumer recorded at the prefix itself marks it as an older payload.
                    let unclaimed_prefix =
                        rel != consumer.namespace && !consumers.iter().any(|c| c.namespace == rel);
                    let adopted_path = adopted && (rel == consumer.namespace || unclaimed_prefix);
                    // Branches a workspace left keep no consumer; their consent still marks
                    // the prefix as a container.
                    let adopted_container = || -> Result<bool> {
                        if !unclaimed_prefix || adopted_backing(&parent)? {
                            return Ok(false);
                        }
                        for entry in fs::read_dir(&parent)? {
                            let entry = entry?;
                            if entry.file_type()?.is_dir() && adopted_backing(&entry.path())? {
                                return Ok(true);
                            }
                        }
                        Ok(false)
                    };
                    ensure!(
                        known_consumer
                            || known_prefix_container
                            || known_intent
                            || self_linked
                            || adopted_path
                            || adopted_container()?,
                        "unregistered backing namespace"
                    );
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    if operation == Operation::Absorb && backing.exists() {
        ensure!(
            fs::read_dir(&backing)?.next().is_none(),
            "absorb destination is populated"
        );
    }
    Ok(Decision::Ready(Box::new(Plan {
        operation,
        consumer,
        source_identity,
        existing_link,
        source,
        backing,
        mount,
    })))
}
