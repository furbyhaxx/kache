# External target reaper

- `mod.rs` implements Linux best-effort cleanup of explicitly adopted backings; `../maintenance.rs` schedules passes and `../unit_prune.rs` observes Cargo inactivity.
- Verify adoption identity before removing children. Preserve the backing directory inode and workspace target symlinks.
- Cargo locks and readable process observations reduce interference; they do not exclude races or hidden consumers.
