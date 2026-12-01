use crate::config::{ManagedStorage, managed_storage::ManagedMount};
use crate::managed_targets::pressure::{self, PressurePolicy, QgroupHealth};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, time::Duration};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    pub enabled: bool,
    pub start_used_percent: u8,
    pub stop_used_percent: u8,
    pub target_min_age_hours: u32,
    pub other_idle_hours: u32,
    pub check_interval_seconds: u32,
    pub participating_users: Vec<String>,
    pub(super) scratch: Vec<Registration>,
    pub(super) secondary_caches: Vec<Registration>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    pub path: PathBuf,
    pub owner: String,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: false,
            start_used_percent: 70,
            stop_used_percent: 50,
            target_min_age_hours: 6,
            other_idle_hours: 12,
            check_interval_seconds: 300,
            participating_users: Vec::new(),
            scratch: Vec::new(),
            secondary_caches: Vec::new(),
        }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.stop_used_percent > 0
                && self.stop_used_percent < self.start_used_percent
                && self.start_used_percent < 100,
            "reclaim watermarks must satisfy 0 < stop < start < 100"
        );
        ensure!(
            self.target_min_age_hours >= 6,
            "reclaim target age must be at least six hours"
        );
        ensure!(
            self.other_idle_hours > 0,
            "reclaim idle threshold must be positive"
        );
        ensure!(
            self.check_interval_seconds >= 10,
            "reclaim check interval must be at least ten seconds"
        );
        ensure!(
            self.participating_users.len() <= 32,
            "too many reclaim users"
        );
        ensure!(
            self.scratch.len() + self.secondary_caches.len() <= 32,
            "too many registered scratch or cache directories"
        );
        let mut paths: Vec<&PathBuf> = Vec::new();
        for registration in self.scratch.iter().chain(&self.secondary_caches) {
            let path = &registration.path;
            ensure!(
                path.is_absolute()
                    && path.components().all(|c| matches!(
                        c,
                        std::path::Component::RootDir | std::path::Component::Normal(_)
                    )),
                "reclaim registration path must be absolute and normalized"
            );
            ensure!(
                !paths
                    .iter()
                    .any(|other| path.starts_with(other) || other.starts_with(path)),
                "reclaim registration paths overlap"
            );
            paths.push(path);
            ensure!(
                registration.owner == "root"
                    || self.participating_users.contains(&registration.owner),
                "reclaim registration owner must be a participating user"
            );
        }
        Ok(())
    }

    pub(super) fn target_age(&self) -> Duration {
        Duration::from_secs(u64::from(self.target_min_age_hours) * 3600)
    }

    pub(super) fn other_age(&self) -> Duration {
        Duration::from_secs(u64::from(self.other_idle_hours) * 3600)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct Sample {
    pub volume: PathBuf,
    pub limiting_quota: Option<String>,
    pub limit_bytes: u64,
    pub quota_used_bytes: u64,
    pub filesystem_free_bytes: u64,
    pub filesystem_capacity_bytes: u64,
}

impl Sample {
    pub fn read(storage: &ManagedStorage) -> Result<Self> {
        crate::managed_targets::unix::verify_mount(storage)?;
        let expect_quota = matches!(storage.identity, ManagedMount::Btrfs { .. });
        let snapshot = pressure::measure(&storage.mount, PressurePolicy::default(), expect_quota)
            .context("cannot measure reclaim volume")?;
        let (limit_bytes, quota_used_bytes, limiting_quota) = if expect_quota {
            ensure!(
                matches!(snapshot.qgroup_health, QgroupHealth::Healthy),
                "quota accounting unavailable: {:?}",
                snapshot.qgroup_health
            );
            let (group, limit, used) = snapshot
                .qgroups
                .iter()
                .filter_map(|group| {
                    group
                        .tightest_limit_and_usage()
                        .map(|(limit, used)| (group, limit, used))
                })
                .min_by_key(|(_, limit, used)| limit.saturating_sub(*used))
                .context("no quota limit found for the configured Btrfs volume")?;
            let name = match group.path.as_deref() {
                Some(path) if !path.is_empty() => format!("{} ({path})", group.qgroupid),
                _ => group.qgroupid.clone(),
            };
            (limit, used, Some(name))
        } else {
            (
                snapshot.fs_total_bytes,
                snapshot
                    .fs_total_bytes
                    .saturating_sub(snapshot.fs_avail_bytes),
                None,
            )
        };
        ensure!(limit_bytes > 0, "reclaim volume has a zero size limit");
        Ok(Self {
            volume: snapshot.path,
            limiting_quota,
            limit_bytes,
            quota_used_bytes,
            filesystem_free_bytes: snapshot.fs_avail_bytes,
            filesystem_capacity_bytes: snapshot.fs_total_bytes,
        })
    }

    pub fn headroom(&self) -> u64 {
        self.filesystem_free_bytes
            .min(self.limit_bytes.saturating_sub(self.quota_used_bytes))
    }

    fn used_at(&self, percent: u8) -> u64 {
        (u128::from(self.limit_bytes) * u128::from(percent) / 100) as u64
    }

    pub fn latch(&self, policy: &Policy, latched: bool) -> bool {
        if latched {
            self.quota_used_bytes > self.used_at(policy.stop_used_percent)
        } else {
            u128::from(self.quota_used_bytes) * 100
                >= u128::from(self.limit_bytes) * u128::from(policy.start_used_percent)
        }
    }

    pub fn goal(
        &self,
        policy: &Policy,
        quota_latched: bool,
        explicit: Option<u64>,
    ) -> Result<Goal> {
        if let Some(bytes) = explicit {
            ensure!(
                bytes > 0 && bytes <= self.limit_bytes.min(self.filesystem_capacity_bytes),
                "requested minimum free space exceeds the volume limit or is zero"
            );
            return Ok(Goal {
                quota_free_bytes: bytes,
                filesystem_free_bytes: bytes,
            });
        }
        let reserve = (64u64 << 30).min(self.limit_bytes / 5);
        Ok(Goal {
            quota_free_bytes: if quota_latched {
                self.limit_bytes - self.used_at(policy.stop_used_percent)
            } else {
                0
            },
            filesystem_free_bytes: reserve,
        })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub(super) struct Goal {
    pub quota_free_bytes: u64,
    pub filesystem_free_bytes: u64,
}

impl Goal {
    pub fn deficit(self, sample: &Sample) -> u64 {
        self.quota_free_bytes
            .saturating_sub(sample.limit_bytes.saturating_sub(sample.quota_used_bytes))
            .max(
                self.filesystem_free_bytes
                    .saturating_sub(sample.filesystem_free_bytes),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_latch_and_physical_reserve_are_independent() {
        let mut s = Sample {
            volume: "/build".into(),
            limiting_quota: Some("@build".into()),
            limit_bytes: 400 << 30,
            quota_used_bytes: 279 << 30,
            filesystem_free_bytes: 65 << 30,
            filesystem_capacity_bytes: 900 << 30,
        };
        let p = Policy::default();
        assert!(!s.latch(&p, false));
        s.quota_used_bytes = 280 << 30;
        assert!(s.latch(&p, false));
        assert_eq!(s.goal(&p, true, None).unwrap().deficit(&s), 80 << 30);
        s.quota_used_bytes = 240 << 30;
        assert!(!s.latch(&p, false));
        assert!(s.latch(&p, true));
        s.quota_used_bytes = 200 << 30;
        assert!(!s.latch(&p, true));
        s.filesystem_free_bytes = 60 << 30;
        assert_eq!(s.goal(&p, false, None).unwrap().deficit(&s), 4 << 30);
        assert_eq!(
            s.goal(&p, false, Some(70 << 30)).unwrap().deficit(&s),
            10 << 30
        );
    }
}
