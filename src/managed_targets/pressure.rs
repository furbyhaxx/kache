//! Quota-aware Btrfs and filesystem pressure measurement and reclaim coordination.
//!
//! Queries both `statvfs` and Btrfs leaf + ancestor qgroups (`btrfs --format json
//! qgroup show --raw -reF`) so a subvolume quota limit (such as `@build` at 400 GiB)
//! drives proactive reclamation even when the underlying filesystem still reports
//! free space. Missing or inconsistent qgroup data is reported as degraded, never
//! treated as unlimited.

use super::reconcile::{BackingLifecycle, LifecycleClass};
use kache_fs::VolumeUsage;
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// Hysteresis thresholds for proactive quota-aware reclamation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PressurePolicy {
    /// Start reclaiming when effective utilization reaches this percentage (default: 80%).
    pub start_utilization_pct: u8,
    /// Continue reclaiming until effective utilization drops below this percentage (default: 70%).
    pub target_utilization_pct: u8,
    /// Minimum effective headroom in bytes (default: 64 GiB).
    pub min_headroom_bytes: u64,
}

impl Default for PressurePolicy {
    fn default() -> Self {
        Self {
            start_utilization_pct: 80,
            target_utilization_pct: 70,
            min_headroom_bytes: 64 << 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct QgroupLimit {
    pub qgroupid: String,
    pub path: Option<String>,
    pub referenced: u64,
    pub exclusive: u64,
    pub max_referenced: Option<u64>,
    pub max_exclusive: Option<u64>,
}

impl QgroupLimit {
    /// Tightest remaining headroom enforced by this qgroup's referenced/exclusive limits.
    pub fn headroom_bytes(&self) -> Option<u64> {
        let rfer = self
            .max_referenced
            .map(|limit| limit.saturating_sub(self.referenced));
        let excl = self
            .max_exclusive
            .map(|limit| limit.saturating_sub(self.exclusive));
        match (rfer, excl) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Tightest configured limit and corresponding usage on this qgroup.
    pub fn tightest_limit_and_usage(&self) -> Option<(u64, u64)> {
        let rfer = self.max_referenced.map(|l| (l, self.referenced));
        let excl = self.max_exclusive.map(|l| (l, self.exclusive));
        match (rfer, excl) {
            (Some((l1, u1)), Some((l2, u2))) => {
                if l1.saturating_sub(u1) <= l2.saturating_sub(u2) {
                    Some((l1, u1))
                } else {
                    Some((l2, u2))
                }
            }
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub(crate) enum QgroupHealth {
    Healthy,
    Inconsistent { detail: String },
    Unavailable { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub(crate) enum PressureState {
    Normal,
    ReclaimNeeded { reason: String },
    Degraded { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PressureSnapshot {
    pub path: PathBuf,
    pub fs_total_bytes: u64,
    pub fs_avail_bytes: u64,
    pub qgroup_health: QgroupHealth,
    pub qgroups: Vec<QgroupLimit>,
    pub limiting_qgroup: Option<String>,
    pub effective_limit_bytes: u64,
    pub effective_used_bytes: u64,
    pub effective_headroom_bytes: u64,
    pub utilization_pct: u8,
    pub state: PressureState,
}

impl PressureSnapshot {
    /// Whether proactive reclamation should start under `policy`.
    pub fn should_start(&self, policy: PressurePolicy) -> bool {
        self.effective_headroom_bytes < policy.min_headroom_bytes
            || (self.effective_limit_bytes > 0
                && self.utilization_pct >= policy.start_utilization_pct)
    }

    /// Whether an in-progress reclamation cycle should continue under `policy`.
    pub fn should_continue(&self, policy: PressurePolicy) -> bool {
        self.effective_headroom_bytes < policy.min_headroom_bytes
            || (self.effective_limit_bytes > 0
                && self.utilization_pct > policy.target_utilization_pct)
    }

    /// Convert to `VolumeUsage` for quota-aware disk recovery checks.
    pub fn effective_volume_usage(&self) -> VolumeUsage {
        VolumeUsage {
            total: self.effective_limit_bytes,
            free: self.effective_headroom_bytes,
        }
    }
}

#[derive(Deserialize)]
struct BtrfsQgroupJson {
    #[serde(rename = "qgroup-show", default)]
    qgroup_show: Vec<BtrfsQgroupRow>,
}

#[derive(Deserialize)]
struct BtrfsQgroupRow {
    qgroupid: String,
    #[serde(default)]
    path: Option<String>,
    referenced: u64,
    exclusive: u64,
    max_referenced: serde_json::Value,
    max_exclusive: serde_json::Value,
}

fn parse_limit_value(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Number(n) => n.as_u64().filter(|&v| v > 0),
        serde_json::Value::String(s) => {
            if s.eq_ignore_ascii_case("none") || s.is_empty() {
                None
            } else {
                s.parse::<u64>().ok().filter(|&v| v > 0)
            }
        }
        _ => None,
    }
}

/// Parse stdout + stderr from `btrfs --format json qgroup show --raw -reF <path>`.
pub(crate) fn parse_btrfs_qgroup_json(
    stdout: &[u8],
    stderr: &[u8],
) -> (Vec<QgroupLimit>, QgroupHealth) {
    let stderr_text = String::from_utf8_lossy(stderr).trim().to_owned();
    let parsed: BtrfsQgroupJson = match serde_json::from_slice(stdout) {
        Ok(v) => v,
        Err(err) => {
            return (
                Vec::new(),
                QgroupHealth::Unavailable {
                    reason: format!("failed parsing btrfs qgroup JSON: {err}"),
                },
            );
        }
    };
    let limits: Vec<QgroupLimit> = parsed
        .qgroup_show
        .into_iter()
        .map(|row| QgroupLimit {
            qgroupid: row.qgroupid,
            path: row.path,
            referenced: row.referenced,
            exclusive: row.exclusive,
            max_referenced: parse_limit_value(&row.max_referenced),
            max_exclusive: parse_limit_value(&row.max_exclusive),
        })
        .collect();
    let health = if stderr_text.to_ascii_lowercase().contains("inconsistent") {
        QgroupHealth::Inconsistent {
            detail: stderr_text,
        }
    } else {
        QgroupHealth::Healthy
    };
    (limits, health)
}

/// Build a `PressureSnapshot` from filesystem usage, qgroup limits, health, and policy.
pub(crate) fn compute_snapshot(
    path: &Path,
    fs_usage: VolumeUsage,
    qgroups: Vec<QgroupLimit>,
    qgroup_health: QgroupHealth,
    policy: PressurePolicy,
    expect_btrfs: bool,
) -> PressureSnapshot {
    let fs_used = fs_usage.total.saturating_sub(fs_usage.free);
    let mut effective_headroom = fs_usage.free;
    let mut effective_limit = fs_usage.total;
    let mut effective_used = fs_used;
    let mut limiting_qgroup = None;

    for qg in &qgroups {
        if let Some((limit, used)) = qg.tightest_limit_and_usage() {
            let headroom = limit.saturating_sub(used);
            if headroom < effective_headroom
                || (limiting_qgroup.is_none() && limit < effective_limit)
            {
                effective_headroom = headroom.min(fs_usage.free);
                effective_limit = limit.min(fs_usage.total);
                effective_used = used.min(effective_limit);
                limiting_qgroup = Some(match &qg.path {
                    Some(p) if !p.is_empty() => format!("{} ({p})", qg.qgroupid),
                    _ => qg.qgroupid.clone(),
                });
            }
        }
    }

    let utilization_pct = if effective_limit == 0 {
        100
    } else {
        ((effective_used as u128 * 100) / effective_limit as u128).min(100) as u8
    };

    let mut snapshot = PressureSnapshot {
        path: path.to_path_buf(),
        fs_total_bytes: fs_usage.total,
        fs_avail_bytes: fs_usage.free,
        qgroup_health: qgroup_health.clone(),
        qgroups,
        limiting_qgroup,
        effective_limit_bytes: effective_limit,
        effective_used_bytes: effective_used,
        effective_headroom_bytes: effective_headroom,
        utilization_pct,
        state: PressureState::Normal,
    };

    snapshot.state = if snapshot.should_start(policy) {
        PressureState::ReclaimNeeded {
            reason: format!(
                "effective utilization {}% (start {}%) / headroom {} MiB (floor {} MiB)",
                snapshot.utilization_pct,
                policy.start_utilization_pct,
                snapshot.effective_headroom_bytes >> 20,
                policy.min_headroom_bytes >> 20
            ),
        }
    } else {
        match &qgroup_health {
            QgroupHealth::Inconsistent { detail } => PressureState::Degraded {
                reason: format!("btrfs qgroup accounting inconsistent: {detail}"),
            },
            QgroupHealth::Unavailable { reason } if expect_btrfs => PressureState::Degraded {
                reason: format!("btrfs qgroup data unavailable: {reason}"),
            },
            _ => PressureState::Normal,
        }
    };

    snapshot
}

#[cfg(target_os = "linux")]
fn query_btrfs_qgroups(path: &Path) -> (Vec<QgroupLimit>, QgroupHealth) {
    match super::unix::btrfs_fsid(path) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (
                Vec::new(),
                QgroupHealth::Unavailable {
                    reason: "filesystem is not Btrfs".into(),
                },
            );
        }
        Err(err) => {
            return (
                Vec::new(),
                QgroupHealth::Unavailable {
                    reason: format!("failed checking Btrfs identity: {err}"),
                },
            );
        }
    }

    let output = match Command::new("btrfs")
        .args(["--format", "json", "qgroup", "show", "--raw", "-reF"])
        .arg(path)
        .output()
    {
        Ok(o) => o,
        Err(err) => {
            return (
                Vec::new(),
                QgroupHealth::Unavailable {
                    reason: format!("btrfs CLI unavailable: {err}"),
                },
            );
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return (
            Vec::new(),
            QgroupHealth::Unavailable {
                reason: if stderr.is_empty() {
                    format!("btrfs qgroup show exited with {}", output.status)
                } else {
                    stderr
                },
            },
        );
    }

    parse_btrfs_qgroup_json(&output.stdout, &output.stderr)
}

#[cfg(not(target_os = "linux"))]
fn query_btrfs_qgroups(_path: &Path) -> (Vec<QgroupLimit>, QgroupHealth) {
    (
        Vec::new(),
        QgroupHealth::Unavailable {
            reason: "Btrfs qgroups require Linux".into(),
        },
    )
}

/// Measure live quota-aware pressure for `path`.
pub(crate) fn measure(
    path: &Path,
    policy: PressurePolicy,
    expect_btrfs: bool,
) -> Option<PressureSnapshot> {
    let fs_usage = kache_fs::volume_usage(path)?;
    let (qgroups, health) = query_btrfs_qgroups(path);
    Some(compute_snapshot(
        path,
        fs_usage,
        qgroups,
        health,
        policy,
        expect_btrfs,
    ))
}

/// Quota-aware drop-in replacement for `kache_fs::volume_usage` used by disk recovery.
pub(crate) fn effective_volume_usage(path: &Path) -> Option<VolumeUsage> {
    measure(path, PressurePolicy::default(), false).map(|snap| snap.effective_volume_usage())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum BtrfsQuotaMode {
    Qgroup,
    Squota,
}

#[cfg(any(target_os = "linux", test))]
fn parse_quota_mode(stdout: &[u8]) -> Option<BtrfsQuotaMode> {
    let stdout = std::str::from_utf8(stdout).ok()?;
    let mode = stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("Mode:"))?;
    match mode.split_whitespace().next()? {
        "squota" => Some(BtrfsQuotaMode::Squota),
        "qgroup" | "full" => Some(BtrfsQuotaMode::Qgroup),
        _ => None,
    }
}

pub(crate) fn btrfs_quota_mode(path: &Path) -> Option<BtrfsQuotaMode> {
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("btrfs")
            .env("LC_ALL", "C")
            .args(["quota", "status"])
            .arg(path)
            .output()
            .ok()?;
        if output.status.success() {
            return parse_quota_mode(&output.stdout);
        }
    }
    let _ = path;
    None
}

/// Priority order for coordinated managed-target reclamation:
/// 1. Eligible orphaned backings (5m grace elapsed)
/// 2. Eligible explicit-ephemeral backings (30m idle elapsed)
/// 3. Eligible ordinary backings (12h idle elapsed)
///
/// Never returns `Unknown`, unadopted, or actively leased backings.
pub(crate) fn prioritize_victims(backings: &[BackingLifecycle]) -> Vec<&BackingLifecycle> {
    let mut victims: Vec<&BackingLifecycle> = backings
        .iter()
        .filter(|b| b.eligible_for_reap && b.active_leases.is_empty())
        .collect();
    victims.sort_by_key(|b| {
        let rank = match b.class {
            LifecycleClass::Orphaned => 0u8,
            LifecycleClass::Ephemeral => 1u8,
            LifecycleClass::Ordinary => 2u8,
            LifecycleClass::Unknown => 3u8,
        };
        (
            rank,
            b.next_eligible_unix.unwrap_or(u64::MAX),
            b.backing.clone(),
        )
    });
    victims
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    #[test]
    fn quota_mode_uses_the_kernel_report_not_matching_usage_counters() {
        assert_eq!(
            parse_quota_mode(b"Enabled: yes\n  Mode: squota (simplified accounting)\n"),
            Some(BtrfsQuotaMode::Squota)
        );
        assert_eq!(
            parse_quota_mode(b"Enabled: yes\n  Mode: qgroup (full accounting)\n"),
            Some(BtrfsQuotaMode::Qgroup)
        );
        assert_eq!(parse_quota_mode(b"Enabled: no\n"), None);
    }

    #[test]
    fn parses_btrfs_json_leaf_and_ancestor_limits_and_inconsistency() {
        let json = br#"{
          "__header": {"version": "1"},
          "qgroup-show": [
            {
              "qgroupid": "0/257",
              "referenced": 374199042048,
              "max_referenced": 429496729600,
              "exclusive": 374199042048,
              "max_exclusive": "none",
              "path": "@build"
            },
            {
              "qgroupid": "1/10",
              "referenced": 400000000000,
              "max_referenced": 410000000000,
              "exclusive": 100000000000,
              "max_exclusive": "none",
              "path": ""
            }
          ]
        }"#;
        let (limits, health) = parse_btrfs_qgroup_json(json, b"");
        assert_eq!(health, QgroupHealth::Healthy);
        assert_eq!(limits.len(), 2);
        assert_eq!(limits[0].max_referenced, Some(400 * GIB));
        assert_eq!(limits[0].max_exclusive, None);

        // Filesystem shows 200 GiB free, but ancestor qgroup 1/10 has only ~9.3 GiB headroom!
        let snap = compute_snapshot(
            Path::new("/mnt/cache"),
            VolumeUsage {
                total: 954 * GIB,
                free: 200 * GIB,
            },
            limits,
            health,
            PressurePolicy::default(),
            true,
        );
        assert_eq!(snap.limiting_qgroup.as_deref(), Some("1/10"));
        assert_eq!(snap.effective_headroom_bytes, 10_000_000_000);
        assert!(snap.should_start(PressurePolicy::default()));
        assert!(matches!(snap.state, PressureState::ReclaimNeeded { .. }));

        // Inconsistent stderr marks health as Inconsistent (degraded).
        let (_, bad_health) = parse_btrfs_qgroup_json(
            json,
            b"WARNING: qgroup data inconsistent, rescan recommended\n",
        );
        assert!(matches!(bad_health, QgroupHealth::Inconsistent { .. }));
    }

    #[test]
    fn hysteresis_starts_at_80_pct_and_stops_at_70_pct_with_64_gib_headroom() {
        let policy = PressurePolicy::default();
        let make = |used_gib: u64| {
            let qg = QgroupLimit {
                qgroupid: "0/257".into(),
                path: Some("@build".into()),
                referenced: used_gib * GIB,
                exclusive: used_gib * GIB,
                max_referenced: Some(400 * GIB),
                max_exclusive: None,
            };
            compute_snapshot(
                Path::new("/mnt/cache"),
                VolumeUsage {
                    total: 954 * GIB,
                    free: 265 * GIB,
                },
                vec![qg],
                QgroupHealth::Healthy,
                policy,
                true,
            )
        };

        // 348 GiB / 400 GiB = 87% (headroom 52 GiB < 64 GiB) -> must start & continue.
        let high = make(348);
        assert!(high.should_start(policy));
        assert!(high.should_continue(policy));

        // 300 GiB / 400 GiB = 75% (headroom 100 GiB >= 64 GiB) -> does not start, but continues if started.
        let mid = make(300);
        assert!(!mid.should_start(policy));
        assert!(mid.should_continue(policy));

        // 280 GiB / 400 GiB = 70% (headroom 120 GiB >= 64 GiB) -> stops reclaiming!
        let target = make(280);
        assert!(!target.should_start(policy));
        assert!(!target.should_continue(policy));
    }

    #[test]
    fn missing_btrfs_qgroup_data_is_degraded_not_unlimited() {
        let snap = compute_snapshot(
            Path::new("/mnt/cache"),
            VolumeUsage {
                total: 954 * GIB,
                free: 500 * GIB,
            },
            Vec::new(),
            QgroupHealth::Unavailable {
                reason: "permission denied".into(),
            },
            PressurePolicy::default(),
            true,
        );
        assert!(matches!(snap.state, PressureState::Degraded { .. }));
    }

    #[test]
    fn victim_priority_orders_orphaned_then_ephemeral_then_ordinary() {
        let mk = |name: &str, class: LifecycleClass, eligible: bool| BackingLifecycle {
            namespace: PathBuf::from(name),
            backing: PathBuf::from("/mnt/cache/target").join(name),
            exists: true,
            adoption_id: Some(1),
            class,
            live_consumers: 0,
            removed_consumers: 1,
            unknown_consumers: 0,
            active_leases: Vec::new(),
            eligible_for_reap: eligible,
            next_eligible_unix: Some(100),
            reason: "ok".into(),
        };
        let list = vec![
            mk("ord", LifecycleClass::Ordinary, true),
            mk("unk", LifecycleClass::Unknown, false),
            mk("eph", LifecycleClass::Ephemeral, true),
            mk("orp", LifecycleClass::Orphaned, true),
        ];
        let ordered: Vec<_> = prioritize_victims(&list)
            .into_iter()
            .map(|b| b.namespace.to_str().unwrap())
            .collect();
        assert_eq!(ordered, vec!["orp", "eph", "ord"]);
    }
}
