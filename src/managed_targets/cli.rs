//! CLI handlers for `kache targets` managed-storage subcommands.

use crate::config::Config;
use anyhow::Result;
use std::path::Path;

#[cfg(unix)]
mod unix_cli {
    use super::*;
    use crate::compiler_store::Store;
    use crate::managed_targets::{
        registry::Registry,
        transaction::{ProvisionOptions, ProvisionReport, provision as run_provision},
    };
    use anyhow::{Context, ensure};
    use std::{collections::BTreeMap, ffi::OsString, path::PathBuf};

    fn captured_env() -> BTreeMap<OsString, OsString> {
        std::env::vars_os().collect()
    }

    fn resolve_cwd(path: Option<&Path>) -> Result<PathBuf> {
        let raw = match path {
            Some(p) if p.is_absolute() => p.to_path_buf(),
            Some(p) => std::env::current_dir()?.join(p),
            None => std::env::current_dir()?,
        };
        std::fs::canonicalize(&raw)
            .with_context(|| format!("resolving workspace path {}", raw.display()))
    }

    fn resolve_cargo(env: &BTreeMap<OsString, OsString>) -> PathBuf {
        env.get(std::ffi::OsStr::new("CARGO"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cargo"))
    }

    fn resolve_cargo_home(env: &BTreeMap<OsString, OsString>) -> Result<PathBuf> {
        env.get(std::ffi::OsStr::new("CARGO_HOME"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env.get(std::ffi::OsStr::new("HOME"))
                    .map(|h| PathBuf::from(h).join(".cargo"))
            })
            .context("CARGO_HOME and HOME are unavailable")
    }

    pub(super) fn provision(
        config: &Config,
        path: Option<&Path>,
        dry_run: bool,
        ephemeral: bool,
        json: bool,
    ) -> Result<()> {
        let policy = Config::managed_storage()?
            .context("managed-storage is not configured in host or user config")?;
        let env = captured_env();
        let cwd = resolve_cwd(path)?;
        let cargo = resolve_cargo(&env);
        let cargo_home = resolve_cargo_home(&env)?;
        let registry = Registry::open_xdg(&env, &policy)?;

        let mut adopt_roots = config.external_target_roots.clone();
        let target_root = policy.target_root();
        if !adopt_roots.iter().any(|r| r == &target_root) {
            adopt_roots.push(target_root);
        }

        let report = run_provision(
            &policy,
            &registry,
            &cwd,
            &cargo,
            &cargo_home,
            &env,
            ProvisionOptions { dry_run, ephemeral },
            |backing_path, backing_file| {
                let store = Store::open(config)?;
                let adoption =
                    store.adopt_external_target_pinned(backing_path, &adopt_roots, backing_file)?;
                Ok(adoption.id)
            },
        )?;

        if json {
            crate::machine::emit("targets-provision", &report, Vec::new())?;
        } else {
            match &report {
                ProvisionReport::OptOut { reason } => {
                    println!("Skipped managed target provisioning: {reason}.");
                }
                ProvisionReport::DryRun {
                    action,
                    source,
                    backing,
                } => {
                    println!(
                        "Dry-run ({action}): {} -> {}",
                        source.display(),
                        backing.display()
                    );
                }
                ProvisionReport::Provisioned {
                    source,
                    backing,
                    adoption_id,
                    switched_from,
                } => {
                    let adoption_note = match adoption_id {
                        Some(id) => format!(" (adopted #{id})"),
                        None => " (retain policy; not adopted)".to_string(),
                    };
                    if let Some(old) = switched_from {
                        println!(
                            "Switched {} from {} to {}{adoption_note}.",
                            source.display(),
                            old.display(),
                            backing.display()
                        );
                    } else {
                        println!(
                            "Provisioned {} -> {}{adoption_note}.",
                            source.display(),
                            backing.display()
                        );
                    }
                }
                ProvisionReport::PartialAdoptionFailed {
                    source,
                    backing,
                    error,
                } => {
                    eprintln!(
                        "Partial provision: linked {} -> {}, but adoption failed: {error}",
                        source.display(),
                        backing.display()
                    );
                }
            }
        }

        if let ProvisionReport::PartialAdoptionFailed { error, .. } = report {
            ensure!(false, "managed target adoption failed: {error}");
        }
        Ok(())
    }

    pub(super) fn absorb(
        config: &Config,
        path: &Path,
        dry_run: bool,
        yes: bool,
        json: bool,
    ) -> Result<()> {
        use crate::managed_targets::absorb::{
            AbsorbItemOutcome, AbsorbOptions, absorb as run_absorb,
        };

        let policy = Config::managed_storage()?
            .context("managed-storage is not configured in host or user config")?;
        let env = captured_env();
        let scan_root = resolve_cwd(Some(path))?;
        let cargo = resolve_cargo(&env);
        let cargo_home = resolve_cargo_home(&env)?;
        let registry = Registry::open_xdg(&env, &policy)?;

        let mut adopt_roots = config.external_target_roots.clone();
        let target_root = policy.target_root();
        if !adopt_roots.iter().any(|r| r == &target_root) {
            adopt_roots.push(target_root);
        }

        let report = run_absorb(
            &policy,
            &registry,
            &scan_root,
            &cargo,
            &cargo_home,
            &env,
            AbsorbOptions { dry_run, yes },
            |backing_path, backing_file| {
                let store = Store::open(config)?;
                let adoption =
                    store.adopt_external_target_pinned(backing_path, &adopt_roots, backing_file)?;
                Ok(adoption.id)
            },
        )?;

        if json {
            crate::machine::emit("targets-absorb", &report, Vec::new())?;
        } else {
            for item in &report.items {
                match item {
                    AbsorbItemOutcome::DryRun { source, backing } => {
                        println!("dry-run: {} -> {}", source.display(), backing.display());
                    }
                    AbsorbItemOutcome::OptOut { workspace, reason } => {
                        println!("opt-out: {} ({reason})", workspace.display());
                    }
                    AbsorbItemOutcome::Migrated {
                        source,
                        backing,
                        adoption_id,
                    } => {
                        let note = match adoption_id {
                            Some(id) => format!("adopted #{id}"),
                            None => "retain policy".into(),
                        };
                        println!(
                            "migrated: {} -> {} ({note})",
                            source.display(),
                            backing.display()
                        );
                    }
                    AbsorbItemOutcome::PartialAdoptionFailed {
                        source,
                        backing,
                        error,
                    } => {
                        eprintln!(
                            "adoption-failed: {} -> {} ({error})",
                            source.display(),
                            backing.display()
                        );
                    }
                    AbsorbItemOutcome::Error { workspace, error } => {
                        eprintln!("error: {} ({error})", workspace.display());
                    }
                }
            }
            for err in &report.discovery_errors {
                eprintln!("discovery-error: {err}");
            }
            println!(
                "absorb: candidates={} migrated={} adopted={} adoption-failed={} opted-out={} errors={} discovery-errors={} dry-run={}",
                report.candidates,
                report.migrated,
                report.adopted,
                report.adoption_failed,
                report.opted_out,
                report.errors,
                report.discovery_errors.len(),
                if report.dry_run { "yes" } else { "no" },
            );
        }

        ensure!(
            !report.has_failures(),
            "absorb finished with errors={}, adoption_failed={}, discovery_errors={}",
            report.errors,
            report.adoption_failed,
            report.discovery_errors.len()
        );
        Ok(())
    }
}

pub(crate) fn provision(
    config: &Config,
    path: Option<&Path>,
    dry_run: bool,
    ephemeral: bool,
    json: bool,
) -> Result<()> {
    #[cfg(unix)]
    {
        unix_cli::provision(config, path, dry_run, ephemeral, json)
    }
    #[cfg(not(unix))]
    {
        let _ = (config, path, dry_run, ephemeral, json);
        anyhow::bail!("managed target provisioning is only supported on Unix");
    }
}

pub(crate) fn absorb(
    config: &Config,
    path: &Path,
    dry_run: bool,
    yes: bool,
    json: bool,
) -> Result<()> {
    #[cfg(unix)]
    {
        unix_cli::absorb(config, path, dry_run, yes, json)
    }
    #[cfg(not(unix))]
    {
        let _ = (config, path, dry_run, yes, json);
        anyhow::bail!("managed target absorption is only supported on Unix");
    }
}
