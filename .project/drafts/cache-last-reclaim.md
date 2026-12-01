---
document:
  type: "draft"
  id: "DRAFT-cache-last-reclaim"
  title: "One reclaim command, build outputs first"
  description: "A shared pressure policy for the CLI, daemon and host guard"
  status: "draft"
  revision: 1
  created_at: "2026-12-01T08:57:50+01:00"
  updated_at: "2026-12-01T08:57:50+01:00"
  created_by: "orchestrator"
  updated_by: "orchestrator"
  changelog:
    - revision: 1
      reason: "Define the proposed recovery contract before implementation"
      changes: ["Set one idle threshold, one space goal and an ordered cleanup pass"]
---

# Reclaim enough space, then stop

`kache reclaim` is the public command for recovering local disk space. The CLI, periodic recovery, wrapper low-space hint and host guard enter the same policy. No new system service. Keep deliberate cache administration (`clean --cache`, `gc`) separate: a user explicitly asking to empty a store is a different operation. The guard never calls either one.

## Command and goal

- `kache reclaim`: measure the configured build volume. If healthy, exit successfully without deleting. Under pressure, show the proposed work and ask once before applying in a terminal. Without a terminal require `--yes` to apply. `--dry-run` never changes state, even observation timestamps; incompatible with `--yes`. `--json` selects machine-readable output.
- `kache reclaim --min-free 64GiB --yes`: ensure **total remaining headroom**, not an additional 64 GiB. An explicit goal replaces automatic thresholds for this invocation, works below the automatic trigger, and is a no-op if already met. Refuse an impossible or invalid goal before mutation.
- Automatic mode starts at 80% utilization or below the headroom floor. Once started, continue until utilization is at most 70% and the floor is met. The default floor is the smaller of 64 GiB and 20% of the effective limit. On this host's 400 GiB quota that means 120 GiB remaining. Reject infeasible explicit settings. Measure both underlying filesystem free space and applicable quota limits; the stricter constraint wins. An unreadable known quota is an unknown result, not permission to substitute `df` and declare victory.
- Report the limiting volume/quota, goal, before/after headroom, observed net change, estimates, skipped paths and reasons, cache bytes evicted, and residual shortfall. Outcomes: healthy, goal met, partial (blocked or exhausted), pending (accounting not settled), or failed. Apply exits nonzero unless the goal is confirmed; so does a noninteractive request that needs confirmation. Pending means remeasure on the next tick, not escalate. Preview reports estimates only.

## Twelve hours is eligibility, not expiry

One effective reclaim idle duration, default **12h**, for stale target data, obsolete units, registered disposable scratch, and cache entries considered as the last resort. Never expire a useful cache entry because its birthday arrived. No implicit shorter orphan/ephemeral window, 30-day guard filter, or critical-pressure override. Use existing `cache.target_idle_hours` as the migration source for explicitly configured sites; migrate old explicit overrides intentionally and flag conflicting settings rather than silently choosing one. Keep object-specific crash protocols and locks independent of stale age.

For a target use last credible build/use evidence, including cooperating leases, Cargo lock/fingerprint observations and observed activity from a no-op build where available. Looking at a checkout during reconciliation is **not activity** (`src/managed_targets/reconcile.rs:278-285,370-390`). For an orphan require both the last-use and positively-gone evidence to be at least 12h old. For cache entries use last access; for disposable scratch use its owner's recorded last use. No credible history means observe now and defer. Persist trustworthy history across daemon restarts; revalidate identity/boot-dependent evidence before reuse. Preview gives the blocking fact or earliest next check. No enqueue-and-forget success.

Take the latest credible evidence, including direct Cargo activity without Kache shims. A lack of recent writes does not establish inactivity by itself. Process checks see only observable consumers; long-running binaries should hold a lease.

## One ordered pass per constrained volume

1. Remove stale, abandoned Kache-owned staging and explicitly registered disposable build scratch. Require a completed/abandoned operation and no current user. Never infer permission from a path named `scratch`. An alternate compiler cache is a cache, even when it lives under a scratch directory: consider it only in the final tier with its owner's consent.
2. Clear adopted backings whose checkouts are gone. Then prune proven obsolete Cargo units inside retained targets, using the recorded Cargo invocation where supported. Preserve backing directories, workspace links and adoption records.
3. Clear eligible build outputs of still-existing checkouts, explicitly ephemeral first and ordinary last. Require verified idle, matching adoption/consent, scope, no active lease or Cargo locks, and no observed running binary from the backing. Reuse the pinned-directory, quarantine and crash-recovery path. Missing or changed evidence means skip. Never delete a worktree, source checkout, `.git`, unknown flat backing or arbitrary cache tree.
   Apply the same identity, lease, lock, process and final revalidation checks to orphan cleanup and obsolete-unit pruning. Skip unit pruning where a safe operation cannot be established.
4. **Only for the remaining deficit**, evict eligible cold entries from explicitly registered disposable/secondary compiler caches first, the primary shared store last. Use the store's existing eviction ranking and pin/shared-reference protections, applied to the 12h-eligible set. Reprobe sharing after target removal: previously retained blobs may now be private. Stop on goal or exhaustion. No implicit purge, including at critical pressure.

Within a tier prefer real reclaimable space, then older activity; use cheap estimates and bounded probes. Do not add `du` totals across reflinks. Recheck safety immediately before each deletion. Remeasure the limiting quota and filesystem after each bounded batch and before advancing a tier. Allow bounded time for Btrfs delayed accounting; if still unsettled, report pending and retry instead of escalating blindly. Zero measured gain from one shared target is not exhaustion of the entire tier. Advance past exhausted/no-progress candidates, and do not retry them in a tight loop.

## Who does the work

The configured store maintenance owner coordinates one run per volume. On a single-user installation it is the caller. On this host root measures the quota and asks each configured participating user's daemon for owner-local candidates and actions. Use authenticated local requests with bounded replies; send the volume, run ID, tier and remaining goal, never a root-supplied path to delete. Discover participating accounts from host configuration, not arbitrary home-directory walks. The ordinary CLI can always preview its own scope; if it cannot reach the coordinator, it must label the missing scopes and cannot claim host-wide recovery. Root never treats its empty target inventory as the machine's inventory.

Collect summaries from all configured owners; each candidate carries a sub-tier, estimated reclaimable bytes, idle age and an opaque owner-local token. Finish each sub-tier across owners before advancing. Dispatch one bounded batch at a time. Do not hold a store GC lock across a reply. Concurrent triggers join the current run. Ordinary callers may request their own scope or signal real pressure; cross-user apply and arbitrary host-wide goals require coordinator authorization.

Distinguish “busy” from “unreachable.” A verified busy target is ineligible. If a participating daemon cannot be reached, try to activate it within a bounded time. Continue with known non-cache work, then report partial rather than drain cache on the assumption that the missing inventory is empty. No automatic override, even at the critical threshold. An unfinished batch or unsettled measurement also blocks cache escalation. Keep owner-local watches warm between runs; pressure scans the backlog without the four-per-hour limit and without bypassing per-target admission.

Pressure-driven store eviction must not race ahead from an older maintenance path. Keep the configured store capacity budget as a **separate** limit on private cache growth; it is not a volume-recovery goal and must not cause target deletion on a healthy volume. Serialize its eviction with an active reclaim cycle, reassess after targets, and label capacity maintenance separately. No default age sweep of a healthy store. Explicit administrative retention policies stay explicit.

Replace the pressure use of `auto_recover_min_free_bytes` and `auto_recover_targets` at cutover; explicit disablement or narrower consent must not be silently widened. Fold explicit `auto_clean_idle_targets_hours`/`auto_clean_idle_targets_days` and `auto_clean_unused_units_days` into the migration report: convert matching enabled durations to hours, leave disabled classes disabled, and require a configuration choice on conflict. Do not leave the old pressure sweeps running in parallel.

## Rollout and proof

Build on `dev` and port the useful parts of `fix/automatic-space-recovery` (commits `8569dbc8`, `1bed2062`): quota signal, reserve handling and progress-aware probing. Do not merge its store-first pass, pressure-shortened idle window or stale identity assumptions over the reboot fixes. First deliver read-only `reclaim --dry-run --json`, including private inventories and the actual reaper's admission reasons. Then wire apply and automatic triggers. Replace the host guard's `clean --cache --stale 30d --yes` with `kache reclaim --yes` only after a quota-backed acceptance run. Preserve the guard's independent critical alarm/freeze. For existing flat targets, offer explicit adoption of verified backing/checkout pairs. For spare stores, require explicit registration. Nested `.worktrees` under `@projects` are a separate worktree-creation and cleanup issue, never a reclaim target.

Acceptance: a target-only pass meets its measured goal with zero store evictions; a shortfall reaches cache only after earlier tiers finish and stops as soon as enough space returns. At 11h59m all stale classes stay untouched; at 12h eligibility still requires the class-specific checks. Include a reflink pair, a busy executable, an unreachable owner, interrupted quarantine, a missing quota read and a restart between batches. A second run at goal does nothing. Manual and automatic entry points produce the same decisions from the same facts.
