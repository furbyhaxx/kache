# External target reaper

- `mod.rs` implements Linux best-effort cleanup of explicitly adopted backings; `../maintenance.rs` schedules passes and `../unit_prune.rs` observes Cargo inactivity.
- Run in every user's daemon regardless of `cache.maintenance_owner`: adoptions come from the private `cache.runtime_dir` inventory and backings must be owned by the effective user. Keep shared-store maintenance owner-only.
- Preserve the backing directory inode and workspace target symlinks. Move children with fd-relative, no-replacement renames into a same-filesystem mode-0700 quarantine before admitting deletion.
- Recheck adoption, quarantined Cargo lock identities and readable procfs consumers after renaming. Ignore only owned descriptors; real consumers inside quarantines still block deletion. Roll back without overwriting recreated names; retain conflicts.
- Keep quarantine names excluded from `../unit_prune.rs` observations and `../cli.rs` ordinary Cargo lock searches. Recovery inspects their locks explicitly.
- Persist the adoption/backing/quarantine identity marker before moving children. Restore verified crash leftovers when names are free; retain legacy or unverified asides. Never delete leftovers as a recovery shortcut.
- Treat locks and procfs scans as best-effort admission, not a reference barrier: hidden consumers and activity after the final scan remain possible. Update user configuration and command docs when admission changes.
- `pressure.rs` exposes local pressure candidate preview (`pressure_candidates`), apply (`pressure_apply`), and lightweight warm observation/crash-quarantine recovery (`pressure_observe`) for verified managed/adopted backings under a mount using generation age (6h floor, reset on refill) rather than idle, opaque generation-and-backing-bound tokens, non-mutating `observe=false` preview, and the same Linux safe quarantine and active-consumer/lock/lease protections.
