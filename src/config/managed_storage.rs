//! Trusted configuration for managed target storage.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

/// Explicit opt-in to managed target storage; repository configuration is not authority.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedStorage {
    /// Administrative opt-out, independent of configured cleanup consent.
    pub enabled: bool,
    /// Existing filesystem boundary containing the configured target directory.
    pub mount: PathBuf,
    /// Explicit single directory name beneath the mount; no implicit namespace.
    pub target_dir: String,
    /// Expected identity of the build filesystem.
    pub identity: ManagedMount,
    /// Source roots within which managed consumers may be registered.
    pub repository_roots: Vec<PathBuf>,
    /// Explicit cleanup consent; no consent is inherited from external adoptions.
    pub consent: ManagedConsent,
}

/// Filesystem identity that must be verified at transaction boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "backend", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ManagedMount {
    /// Generic local storage with an explicitly configured device identity.
    Generic {
        /// Expected Unix device number, not a filesystem-free-space estimate.
        device: u64,
    },
    /// Linux Btrfs storage; neither nested subvolumes nor qgroups are created.
    Btrfs {
        /// Expected filesystem UUID.
        uuid: String,
        /// Expected mount filesystem root, for example `/@build`.
        subvolume: PathBuf,
    },
}

/// Cleanup authority for newly registered managed backings only.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "policy", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ManagedConsent {
    /// Provision storage without authorizing payload reclamation.
    Retain,
    /// Allow only verified-idle reclamation for the selected triggers.
    VerifiedIdle {
        /// Allow lifecycle-triggered reclamation.
        lifecycle: bool,
        /// Allow pressure-triggered reclamation.
        pressure: bool,
    },
}

impl ManagedStorage {
    /// Resolve the configured namespace beneath the filesystem boundary.
    pub fn target_root(&self) -> PathBuf {
        self.mount.join(&self.target_dir)
    }

    /// Validate syntax without creating directories or consulting a live mount.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            absolute_normal(&self.mount),
            "managed-storage.mount must be an absolute normalized path"
        );
        ensure!(
            !self.target_dir.trim().is_empty()
                && self.target_dir != "."
                && self.target_dir != ".."
                && !self.target_dir.contains(['/', '\\', ':'])
                && !self.target_dir.chars().any(char::is_control),
            "managed-storage.target_dir must be a single directory name without separators, traversal, drive prefixes or control characters"
        );
        ensure!(
            !self.repository_roots.is_empty(),
            "managed-storage.repository_roots must not be empty"
        );
        for root in &self.repository_roots {
            ensure!(
                absolute_normal(root),
                "managed repository roots must be absolute normalized paths"
            );
            ensure!(
                !root.starts_with(&self.mount) && !self.mount.starts_with(root),
                "managed storage and repository roots must not overlap"
            );
        }
        if let ManagedMount::Btrfs { uuid, subvolume } = &self.identity {
            ensure!(
                uuid.len() == 36
                    && uuid
                        .bytes()
                        .enumerate()
                        .all(|(i, b)| if [8, 13, 18, 23].contains(&i) {
                            b == b'-'
                        } else {
                            b.is_ascii_hexdigit()
                        }),
                "managed Btrfs UUID must be a canonical UUID"
            );
            ensure!(
                absolute_normal(subvolume) && subvolume != Path::new("/"),
                "managed Btrfs subvolume must be an absolute non-root filesystem path"
            );
        }
        Ok(())
    }

    fn within(&self, host: &Self) -> bool {
        self.mount == host.mount
            && self.target_dir == host.target_dir
            && self.identity == host.identity
            && self.repository_roots.iter().all(|root| {
                host.repository_roots
                    .iter()
                    .any(|allowed| root.starts_with(allowed))
            })
            && (!self.enabled || host.enabled)
            && self.consent.within(&host.consent)
    }
}

impl ManagedConsent {
    fn within(&self, host: &Self) -> bool {
        match (self, host) {
            (Self::Retain, _) => true,
            (
                Self::VerifiedIdle {
                    lifecycle,
                    pressure,
                },
                Self::VerifiedIdle {
                    lifecycle: host_lifecycle,
                    pressure: host_pressure,
                },
            ) => (!lifecycle || *host_lifecycle) && (!pressure || *host_pressure),
            _ => false,
        }
    }
}

fn absolute_normal(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
        && !path.as_os_str().is_empty()
}

/// Resolve whole-policy user overrides under a host ceiling; never merge identities.
pub(super) fn resolve(
    host: Option<ManagedStorage>,
    user: Option<ManagedStorage>,
) -> Result<Option<ManagedStorage>> {
    for settings in [&host, &user].into_iter().flatten() {
        settings.validate()?;
    }
    if let (Some(host), Some(user)) = (&host, &user) {
        ensure!(
            user.within(host),
            "user managed-storage policy broadens host authority"
        );
    }
    Ok(user.or(host))
}

/// Read only the machine/user layers, never the nearest repository `.kache.toml`.
pub(super) fn load() -> Result<Option<ManagedStorage>> {
    let host = super::read_host_config_snapshot()
        .map(|snapshot| {
            let table = super::parse_host_config(&snapshot)?;
            let config: super::FileConfig = toml::Value::Table(table).try_into()?;
            Ok::<_, anyhow::Error>(config.managed_storage)
        })
        .transpose()?
        .flatten();
    let path = super::user_config_path();
    let user = match std::fs::read_to_string(&path) {
        Ok(text) => {
            toml::from_str::<super::FileConfig>(&text)
                .with_context(|| format!("reading {}", path.display()))?
                .managed_storage
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    resolve(host, user)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> ManagedStorage {
        ManagedStorage {
            enabled: true,
            mount: "/build".into(),
            target_dir: "target".into(),
            identity: ManagedMount::Generic { device: 42 },
            repository_roots: vec!["/sources".into()],
            consent: ManagedConsent::VerifiedIdle {
                lifecycle: true,
                pressure: false,
            },
        }
    }

    #[test]
    fn target_directory_is_explicit_validated_and_bounded_by_host() {
        let encoded = toml::to_string(&policy()).unwrap();
        let mut table: toml::Table = toml::from_str(&encoded).unwrap();
        table.remove("target_dir");
        assert!(
            toml::Value::Table(table.clone())
                .try_into::<ManagedStorage>()
                .is_err()
        );
        for name in ["target", "custom-build", "build_1"] {
            table.insert("target_dir".into(), name.into());
            let settings: ManagedStorage = toml::Value::Table(table.clone()).try_into().unwrap();
            settings.validate().unwrap();
            assert_eq!(settings.target_root(), Path::new("/build").join(name));
            let resolved = resolve(None, Some(settings.clone())).unwrap().unwrap();
            assert_eq!(resolved, settings);
            assert_eq!(
                toml::from_str::<ManagedStorage>(&toml::to_string(&settings).unwrap()).unwrap(),
                settings
            );
            let same_host = resolve(Some(settings.clone()), Some(settings.clone())).unwrap();
            assert_eq!(same_host, Some(settings.clone()));
            if name != "target" {
                assert!(resolve(Some(policy()), Some(settings)).is_err());
            }
        }
        for name in [
            "",
            " ",
            ".",
            "..",
            "/outside",
            "../outside",
            "a/b",
            "a\\b",
            "a/",
            "./a",
            "C:build",
            "a\0b",
            "a\nb",
        ] {
            table.insert("target_dir".into(), name.into());
            let settings: ManagedStorage = toml::Value::Table(table.clone()).try_into().unwrap();
            assert!(settings.validate().is_err(), "{name:?}");
            assert!(resolve(None, Some(settings)).is_err(), "{name:?}");
        }
    }

    #[test]
    fn trusted_loader_preserves_host_ceiling_and_reports_invalid_files() {
        use crate::config::{
            Config, FileConfig, set_host_config_for_test,
            tests::{config_path_lock, set_env_for_test},
        };
        let _lock = config_path_lock();
        let dir = tempfile::tempdir().unwrap();
        let host = dir.path().join("host.toml");
        let user = dir.path().join("user.toml");
        let _host = set_host_config_for_test(&host);
        let _user = set_env_for_test("KACHE_CONFIG", Some(user.as_os_str()));
        let config = FileConfig {
            managed_storage: Some(policy()),
            ..Default::default()
        };
        std::fs::write(&host, toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(Config::managed_storage().unwrap(), Some(policy()));
        let mut narrowed = policy();
        narrowed.enabled = false;
        let override_config = FileConfig {
            managed_storage: Some(narrowed.clone()),
            ..Default::default()
        };
        std::fs::write(&user, toml::to_string(&override_config).unwrap()).unwrap();
        assert_eq!(Config::managed_storage().unwrap(), Some(narrowed));
        let mut broadened = policy();
        broadened.repository_roots = vec!["/elsewhere".into()];
        let override_config = FileConfig {
            managed_storage: Some(broadened),
            ..Default::default()
        };
        std::fs::write(&user, toml::to_string(&override_config).unwrap()).unwrap();
        assert!(Config::managed_storage().is_err());
        std::fs::write(&host, "not valid TOML").unwrap();
        assert!(Config::managed_storage().is_err());
    }

    #[test]
    fn disabled_host_cannot_be_enabled_by_user() {
        let user = policy();
        let mut host = user.clone();
        host.enabled = false;
        assert!(resolve(Some(host.clone()), Some(user)).is_err());
        assert_eq!(resolve(Some(host.clone()), None).unwrap(), Some(host));
        assert!(resolve(None, None).unwrap().is_none());
    }

    #[test]
    fn btrfs_identity_requires_uuid_and_subvolume() {
        let mut settings = policy();
        for (uuid, subvolume, valid) in [
            ("ffae4d25-21fb-4c03-a829-d521b159cf88", "/@build", true),
            ("ffae4d25-21fb-4c03-a829-d521b159cf88", "/", false),
            ("ffae4d25-21fb-4c03-a829-d521b159cf88", "@build", false),
            ("not-a-uuid", "/@build", false),
        ] {
            settings.identity = ManagedMount::Btrfs {
                uuid: uuid.into(),
                subvolume: subvolume.into(),
            };
            assert_eq!(settings.validate().is_ok(), valid);
        }
    }

    #[test]
    fn host_ceiling_allows_narrowing_not_broadening() {
        let host = policy();
        let mut user = host.clone();
        user.repository_roots = vec!["/sources/owner".into()];
        user.consent = ManagedConsent::Retain;
        assert_eq!(
            resolve(Some(host.clone()), Some(user.clone())).unwrap(),
            Some(user.clone())
        );
        user.repository_roots = vec!["/sources-other".into()];
        assert!(resolve(Some(host.clone()), Some(user)).is_err());
        let mut user = host.clone();
        user.consent = ManagedConsent::VerifiedIdle {
            lifecycle: true,
            pressure: true,
        };
        assert!(resolve(Some(host.clone()), Some(user)).is_err());
        let mut user = host.clone();
        user.identity = ManagedMount::Generic { device: 43 };
        assert!(resolve(Some(host), Some(user)).is_err());
    }

    #[test]
    fn rejects_unsafe_paths_and_implicit_policy() {
        for mount in ["relative", "/sources/build", "/build/../elsewhere"] {
            let mut settings = policy();
            settings.mount = mount.into();
            assert!(settings.validate().is_err(), "{mount}");
        }
        let encoded = toml::to_string(&policy()).unwrap();
        assert_eq!(
            toml::from_str::<ManagedStorage>(&encoded).unwrap(),
            policy()
        );
        assert!(
            toml::from_str::<ManagedStorage>(
                &encoded.replace("policy = \"verified-idle\"", "policy = \"automatic\"")
            )
            .is_err()
        );
        assert!(toml::from_str::<ManagedStorage>(&(encoded + "\n[unknown]\nx = true\n")).is_err());
    }
}
