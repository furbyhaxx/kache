//! Private, bounded inventory and pending transaction intents; no deletion consent.
use super::unix::{Consumer, ObjectId, Plan, checked_path, verify_mount};
use crate::config::managed_storage::ManagedStorage;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inventory {
    pub consumers: BTreeMap<String, Consumer>,
    /// Presence means pending work, not successful publication or cleanup consent.
    pub intents: BTreeMap<String, Plan>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    inventory: Inventory,
}

pub(crate) struct Registry {
    root: PathBuf,
    identity: ObjectId,
}
impl Registry {
    /// Resolve XDG state from a captured environment, avoiding process-global races.
    pub fn open_xdg(
        env: &BTreeMap<std::ffi::OsString, std::ffi::OsString>,
        policy: &ManagedStorage,
    ) -> Result<Self> {
        let state = env
            .get(std::ffi::OsStr::new("XDG_STATE_HOME"))
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env.get(std::ffi::OsStr::new("HOME"))
                    .map(|p| PathBuf::from(p).join(".local/state"))
            })
            .ok_or_else(|| anyhow::anyhow!("XDG state home and HOME unavailable"))?;
        Self::open(&state, policy)
    }
    /// State home must be the resolved XDG state directory, never a build directory.
    /// Conservatively rejects the entire build device, including aliases/subvolumes.
    pub fn open(state_home: &Path, policy: &ManagedStorage) -> Result<Self> {
        let root = state_home.join("kache/managed-targets");
        checked_path(&root, true)?;
        let build = verify_mount(policy)?;
        let existing = root
            .ancestors()
            .find(|p| p.exists())
            .expect("absolute path has root");
        ensure!(
            ObjectId::read(existing)?.device != build.device,
            "registry must be outside the build filesystem/quota"
        );
        #[cfg(target_os = "linux")]
        if let Some(fsid) = super::unix::btrfs_fsid(&policy.mount)?
            && super::unix::btrfs_fsid(existing)? == Some(fsid)
        {
            let build_root = super::unix::mountinfo_fsroot(&policy.mount)?
                .context("could not resolve build Btrfs subvolume root")?;
            let reg_root = super::unix::mountinfo_fsroot(existing)?
                .context("could not resolve registry Btrfs subvolume root")?;
            ensure!(
                reg_root != build_root && !reg_root.starts_with(&build_root),
                "registry must be outside the build Btrfs subvolume (build={}, registry={})",
                build_root.display(),
                reg_root.display()
            );
        }

        // Do not chmod preexisting paths: refuse insecure state rather than hiding it.
        let mut path = PathBuf::new();
        for part in root.components() {
            path.push(part);
            if !path.exists() {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&path)?;
                File::open(path.parent().expect("created directory has parent"))?.sync_all()?;
            }
        }
        checked_path(&root, true)?;
        let m = fs::metadata(&root)?;
        ensure!(
            m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
            "registry directory is not owner-private"
        );
        Ok(Self {
            identity: ObjectId::read(&root)?,
            root,
        })
    }
    /// Owner-private lease root outside the build filesystem/quota.
    pub fn lease_root(&self) -> PathBuf {
        self.root.join("leases")
    }

    /// Target-scoped lease directory for a specific backing namespace.
    pub fn lease_scope(&self, namespace: &Path) -> PathBuf {
        crate::target_use::target_scope(&self.lease_root(), &namespace.to_string_lossy())
    }

    fn verify(&self) -> Result<()> {
        checked_path(&self.root, true)?;
        ensure!(
            ObjectId::read(&self.root)? == self.identity
                && fs::metadata(&self.root)?.mode() & 0o077 == 0,
            "registry directory changed"
        );
        Ok(())
    }
    fn private_file(&self, name: &str, create: bool) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(create)
            .create(create)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.root.join(name))?;
        let m = file.metadata()?;
        ensure!(
            m.is_file() && m.uid() == self.identity.uid && m.mode() & 0o077 == 0 && m.nlink() == 1,
            "registry file is not private and singly linked"
        );
        Ok(file)
    }
    /// Read without creating files, taking reservations or changing inventory.
    pub fn read(&self) -> Result<Inventory> {
        self.verify()?;
        let file = match self.private_file("inventory.json", false) {
            Ok(f) => f,
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(Inventory::default());
            }
            Err(e) => return Err(e),
        };
        ensure!(
            file.metadata()?.len() <= MAX_BYTES,
            "inventory exceeds bound"
        );
        let mut bytes = Vec::new();
        file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= MAX_BYTES, "inventory exceeds bound");
        let envelope: Envelope = serde_json::from_slice(&bytes)?;
        ensure!(envelope.version == 1, "unsupported inventory version");
        Ok(envelope.inventory)
    }
    /// Serialize read-modify-write under an owner lock and fsync before returning.
    /// This persists inventory only; it neither adopts targets nor mutates payload.
    pub fn update(&self, apply: impl FnOnce(&mut Inventory) -> Result<()>) -> Result<()> {
        self.verify()?;
        let lock = self.private_file("inventory.lock", true)?;
        lock.lock()?;
        let mut inventory = self.read()?;
        apply(&mut inventory)?;
        ensure!(
            inventory.consumers.iter().all(|(key, c)| key == &c.key()),
            "consumer key mismatch"
        );
        let bytes = serde_json::to_vec(&Envelope {
            version: 1,
            inventory,
        })?;
        ensure!(bytes.len() as u64 <= MAX_BYTES, "inventory exceeds bound");
        self.verify()?;
        let mut temp = tempfile::NamedTempFile::new_in(&self.root)?;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist(self.root.join("inventory.json"))?;
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }
}
