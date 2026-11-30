use super::unix::ObjectId;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::CString,
    fs::File,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

pub(crate) struct Directory {
    file: File,
    path: PathBuf,
}

fn name(value: &std::ffi::OsStr) -> Result<CString> {
    let path = Path::new(value);
    ensure!(
        path.components().count() == 1
            && matches!(path.components().next(), Some(Component::Normal(_))),
        "not a directory entry name"
    );
    Ok(CString::new(value.as_bytes())?)
}

impl Directory {
    pub fn open(path: &Path) -> Result<Self> {
        ensure!(path.is_absolute(), "directory path is not absolute");
        let root = CString::new("/")?;
        let fd = unsafe {
            libc::open(
                root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        ensure!(fd >= 0, "opening root: {}", std::io::Error::last_os_error());
        let mut directory = Self {
            file: unsafe { File::from_raw_fd(fd) },
            path: PathBuf::from("/"),
        };
        directory.check(false, None)?;
        for part in path.components().skip(1) {
            let Component::Normal(part) = part else {
                anyhow::bail!("unnormalized directory path")
            };
            directory = directory.child(part)?;
            directory.check(false, None)?;
        }
        Ok(directory)
    }

    fn child(&self, entry: &std::ffi::OsStr) -> Result<Self> {
        let entry_name = name(entry)?;
        let fd = unsafe {
            libc::openat(
                self.file.as_raw_fd(),
                entry_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("opening {}", self.path.join(entry).display()));
        }
        Ok(Self {
            file: unsafe { File::from_raw_fd(fd) },
            path: self.path.join(entry),
        })
    }

    pub fn file(&self) -> &File {
        &self.file
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn identity(&self) -> Result<ObjectId> {
        ObjectId::from_file(&self.file)
    }

    pub fn check(&self, owned: bool, device: Option<u64>) -> Result<()> {
        let m = self.file.metadata()?;
        let uid = unsafe { libc::geteuid() };
        ensure!(
            m.uid() == uid || (!owned && m.uid() == 0),
            "foreign directory: {}",
            self.path.display()
        );
        // Allow root/self-owned group-shared roots (e.g. /mnt/Projects 2775); reject world-writable non-sticky.
        ensure!(
            m.mode() & 0o002 == 0 || m.mode() & libc::S_ISVTX != 0,
            "unprotected writable directory: {}",
            self.path.display()
        );
        if let Some(device) = device {
            ensure!(m.dev() == device, "directory crossed filesystem boundary");
        }
        Ok(())
    }

    pub fn verify(&self) -> Result<()> {
        ensure!(
            Self::open(&self.path)?.identity()? == self.identity()?,
            "directory identity changed: {}",
            self.path.display()
        );
        Ok(())
    }

    pub fn create_child(&self, entry: &std::ffi::OsStr, device: u64) -> Result<Self> {
        self.verify()?;
        self.check(false, Some(device))?;
        let entry_name = name(entry)?;
        let result = unsafe { libc::mkdirat(self.file.as_raw_fd(), entry_name.as_ptr(), 0o700) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
        }
        let child = self.child(entry)?;
        child.check(true, Some(device))?;
        self.file.sync_all()?;
        child.verify()?;
        Ok(child)
    }
    pub fn ensure_subpath(&self, relative: &Path, device: u64) -> Result<Self> {
        self.verify()?;
        self.check(false, Some(device))?;
        let mut current = self.reopen()?;
        for part in relative.components() {
            let Component::Normal(part) = part else {
                anyhow::bail!("relative subpath must contain only normal components");
            };
            current = current.create_child(part, device)?;
        }
        Ok(current)
    }

    fn reopen(&self) -> Result<Self> {
        let opened = Self::open(&self.path)?;
        ensure!(
            opened.identity()? == self.identity()?,
            "directory identity changed: {}",
            self.path.display()
        );
        Ok(opened)
    }

    pub fn publish_link(&self, entry: &std::ffi::OsStr, backing: &Directory) -> Result<()> {
        self.verify()?;
        self.check(true, None)?;
        backing.verify()?;
        backing.check(true, None)?;
        let entry_name = name(entry)?;
        let destination = CString::new(backing.path.as_os_str().as_bytes())?;
        let result = unsafe {
            libc::symlinkat(
                destination.as_ptr(),
                self.file.as_raw_fd(),
                entry_name.as_ptr(),
            )
        };
        if result < 0 {
            return Err(std::io::Error::last_os_error())
                .context("publishing target link without overwrite");
        }
        self.file.sync_all()?;
        self.verify()?;
        backing.verify()?;
        Ok(())
    }

    /// Atomically replace an existing symlink with a symlink to `backing`.
    /// Refuses if `entry` is not currently a symlink (never overwrites a real directory).
    pub fn replace_link(&self, entry: &std::ffi::OsStr, backing: &Directory) -> Result<()> {
        self.verify()?;
        self.check(true, None)?;
        backing.verify()?;
        backing.check(true, None)?;
        let entry_name = name(entry)?;
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                self.file.as_raw_fd(),
                entry_name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error()).context("inspecting existing target link");
        }
        ensure!(
            (stat.st_mode & libc::S_IFMT) == libc::S_IFLNK,
            "refusing to replace non-symlink target entry"
        );
        let temp_str = format!(".kache-target-tmp-{}", std::process::id());
        let temp_name = name(temp_str.as_ref())?;
        let destination = CString::new(backing.path.as_os_str().as_bytes())?;
        let _ = unsafe { libc::unlinkat(self.file.as_raw_fd(), temp_name.as_ptr(), 0) };
        let created = unsafe {
            libc::symlinkat(
                destination.as_ptr(),
                self.file.as_raw_fd(),
                temp_name.as_ptr(),
            )
        };
        if created < 0 {
            return Err(std::io::Error::last_os_error())
                .context("creating replacement target link");
        }
        let renamed = unsafe {
            libc::renameat(
                self.file.as_raw_fd(),
                temp_name.as_ptr(),
                self.file.as_raw_fd(),
                entry_name.as_ptr(),
            )
        };
        if renamed < 0 {
            let err = std::io::Error::last_os_error();
            let _ = unsafe { libc::unlinkat(self.file.as_raw_fd(), temp_name.as_ptr(), 0) };
            return Err(err).context("replacing target link");
        }
        self.file.sync_all()?;
        self.verify()?;
        backing.verify()?;
        Ok(())
    }
    /// Maintain the non-authoritative `.usage/<64-hex>` compatibility backlink.
    pub fn publish_usage_projection(
        &self,
        consumer_key: &str,
        workspace_path: &Path,
    ) -> Result<()> {
        let device = self.file.metadata()?.dev();
        let usage = self.create_child(".usage".as_ref(), device)?;
        usage.check(true, Some(device))?;
        let digest = blake3::hash(consumer_key.as_bytes()).to_hex();
        let final_name = name(digest.as_str().as_ref())?;
        let temp_str = format!(".tmp-{}-{}", std::process::id(), &digest.as_str()[..16]);
        let temp_name = name(temp_str.as_ref())?;
        let destination = CString::new(workspace_path.as_os_str().as_bytes())?;
        // Remove any stale temp link from a previous interrupted process with the same PID.
        let _ = unsafe { libc::unlinkat(usage.file.as_raw_fd(), temp_name.as_ptr(), 0) };
        let res = unsafe {
            libc::symlinkat(
                destination.as_ptr(),
                usage.file.as_raw_fd(),
                temp_name.as_ptr(),
            )
        };
        if res < 0 {
            return Err(std::io::Error::last_os_error()).context("creating usage projection link");
        }
        let renamed = unsafe {
            libc::renameat(
                usage.file.as_raw_fd(),
                temp_name.as_ptr(),
                usage.file.as_raw_fd(),
                final_name.as_ptr(),
            )
        };
        if renamed < 0 {
            let err = std::io::Error::last_os_error();
            let _ = unsafe { libc::unlinkat(usage.file.as_raw_fd(), temp_name.as_ptr(), 0) };
            return Err(err).context("publishing usage projection link");
        }
        usage.file.sync_all()?;
        usage.verify()?;
        Ok(())
    }

    pub fn remove_usage_projection(&self, consumer_key: &str) -> Result<()> {
        let Ok(usage) = self.child(".usage".as_ref()) else {
            return Ok(());
        };
        let device = self.file.metadata()?.dev();
        usage.check(true, Some(device))?;
        let digest = blake3::hash(consumer_key.as_bytes()).to_hex();
        let entry_name = name(digest.as_str().as_ref())?;
        let res = unsafe { libc::unlinkat(usage.file.as_raw_fd(), entry_name.as_ptr(), 0) };
        if res < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(err).context("removing usage projection link");
            }
        }
        usage.file.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn publication_never_overwrites_and_checks_entry_names() {
        let root = tempfile::tempdir().unwrap();
        let directory = Directory::open(root.path()).unwrap();
        assert_eq!(
            directory.identity().unwrap(),
            ObjectId::read(root.path()).unwrap()
        );
        let device = directory.identity().unwrap().device;
        let backing = directory.create_child("backing".as_ref(), device).unwrap();
        directory.publish_link("target".as_ref(), &backing).unwrap();
        assert_eq!(
            fs::read_link(root.path().join("target")).unwrap(),
            root.path().join("backing")
        );
        assert!(directory.publish_link("target".as_ref(), &backing).is_err());
        assert!(
            directory
                .create_child("../escape".as_ref(), device)
                .is_err()
        );
        assert!(directory.publish_link(".".as_ref(), &backing).is_err());
    }

    #[test]
    fn swapped_ancestors_do_not_redirect_mutation() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("original")).unwrap();
        fs::create_dir(root.path().join("other")).unwrap();
        let original = Directory::open(&root.path().join("original")).unwrap();
        let device = original.identity().unwrap().device;
        fs::rename(root.path().join("original"), root.path().join("moved")).unwrap();
        symlink(root.path().join("other"), root.path().join("original")).unwrap();
        assert!(original.create_child("payload".as_ref(), device).is_err());
        assert!(!root.path().join("other/payload").exists());
        assert!(!root.path().join("moved/payload").exists());
        assert!(Directory::open(&root.path().join("original")).is_err());
    }

    #[test]
    fn ensure_subpath_and_usage_projection_use_64_hex_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let directory = Directory::open(root.path()).unwrap();
        let device = directory.identity().unwrap().device;
        let nested = directory
            .ensure_subpath(Path::new("owner/repo/feat/app"), device)
            .unwrap();
        assert_eq!(nested.path(), root.path().join("owner/repo/feat/app"));
        nested
            .publish_usage_projection("consumer-1", Path::new("/work/repo"))
            .unwrap();
        let digest = blake3::hash(b"consumer-1").to_hex();
        let link = nested.path().join(".usage").join(digest.as_str());
        assert_eq!(digest.as_str().len(), 64);
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("/work/repo"));
        // Updating the projection atomically replaces the symlink target.
        nested
            .publish_usage_projection("consumer-1", Path::new("/work/moved"))
            .unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("/work/moved"));
        nested.remove_usage_projection("consumer-1").unwrap();
        assert!(fs::symlink_metadata(&link).is_err());
    }
}
