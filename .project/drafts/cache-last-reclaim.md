---
document:
  type: "draft"
  id: "DRAFT-cache-last-reclaim"
  title: "One reclaim command, build outputs first"
  description: "A shared pressure policy for the CLI, daemon and host guard"
  status: "draft"
  revision: 2
  created_at: "2026-12-01T08:57:50+01:00"
  updated_at: "2026-12-01T09:24:14+01:00"
  created_by: "orchestrator"
  updated_by: "orchestrator"
  changelog:
    - revision: 2
      reason: "Recover space automatically on parallel build hosts"
      changes: ["Set 70/50 watermarks, protect young target generations for six hours, specify daemon triggers, host settings and optional harness adapters"]
---

# Reclaim enough space, then stop

`kache reclaim` is the public command for recovering local disk space. The CLI, periodic recovery, wrapper low-space hint and host guard enter the same policy. No new system service. Keep deliberate cache administration (`clean --cache`, `gc`) separate: a user explicitly asking to empty a store is a different operation. The guard never calls either one.

## Command and goal

- `kache reclaim`: measure the configured build volume. If healthy, exit successfully without deleting. Under pressure, show the proposed work and ask once before applying in a terminal. Without a terminal require `--yes` to apply. `--dry-run` never changes state, even observation timestamps; incompatible with `--yes`. `--json` selects machine-readable output.
- `kache reclaim --min-free 64GiB --yes`: ensure **total remaining headroom**, not an additional 64 GiB. An explicit goal replaces automatic thresholds for this invocation, works below the automatic trigger, and is a no-op if already met. Refuse an impossible or invalid goal before mutation.
- Start at **70% used**, inclusive, on the managed quota (filesystem capacity if unquota'd). Latch the run until usage is **50% or less**. On `@build` that is 280 GiB used to start and 200 GiB used to stop. In the band, an idle daemon does nothing; an interrupted run resumes. Persist the latch against the stable volume identity. Never interpret an unreadable configured quota as an unquota'd filesystem.
- Also measure available filesystem bytes: a sibling subvolume can fill the device first. Keep a physical reserve of `min(64 GiB, 20% of the managed limit)`. If only the reserve is breached, recover only its deficit. If both conditions apply, satisfy both. Never try to empty half the shared SSD by deleting `@build`. Manual `--min-free` uses the smaller of quota and physical headroom.
- Report the limiting volume/quota, goal, before/after headroom, observed net change, estimates, skipped paths and reasons, cache bytes evicted, and residual shortfall. Outcomes: healthy, goal met, partial (blocked or exhausted), pending (accounting not settled), or failed. Apply exits nonzero unless the goal is confirmed; so does a noninteractive request that needs confirmation. Pending means remeasure on the next tick, not escalate. Preview reports estimates only.

## Which outputs can go

A verified Cargo target backing is disposable by default. Its **current output generation must be at least six hours old and unused right now**. Age starts at creation or first output after a clear, whichever applies; use trustworthy creation evidence or conservatively start at first observation. Clearing a backing starts a new generation on refill. Do not use the birth time of the permanent directory for all subsequent builds. This is an age floor, not six hours since last use: a build finishing on an older generation releases its protection as soon as the last consumer leaves. Recent real use breaks ties between otherwise comparable candidates.

Apply that rule to live checkouts, orphans, shared targets and target-unit pruning alike. No orphan grace period, extra idle timer or per-worktree opt-in. A checked-out branch, an open agent session and a reconciliation sighting do not count as use. Existing managed-storage authority still defines *what is a target*. Verify backing, owner, mount, identity and scope; a directory name alone establishes none of them.

Check all mapped consumers of the backing. A lease, held Cargo lock, observable running executable, mapped library or other live file user blocks the clear. Serialize new Kache leases against quarantine. For direct Cargo, take the relevant profile locks, move children by fd-relative no-replacement rename into private quarantine, then recheck lock identities and readable procfs consumers there. On conflict, restore without overwriting recreated names. If required checks fail, defer. Revalidate after reboot and preserve the backing inode and checkout link. This is best effort for unleased processes: other namespaces and opens after the final scan can escape observation. Use a process-lifetime lease when a build or running binary needs guaranteed protection.

Other classes retain the **12h idle** default: abandoned Kache staging, registered disposable scratch and cold compiler entries. Age alone never forces eviction. Unknown history or an operation still in flight defers reclamation. Preview explains why and, for an age block, when eligibility begins.

## One ordered pass per constrained volume

1. Remove stale, abandoned Kache-owned staging and explicitly registered disposable build scratch. Require a completed/abandoned operation and no current user. Never infer permission from a path named `scratch`. An alternate compiler cache is a cache, even when it lives under a scratch directory: consider it only in the final tier with its owner's consent.
2. Clear eligible target generations. Prefer the most bytes likely to come back; for comparable gains prefer orphaned outputs, then less recently used ones. A verified older target whose worktree still exists is a normal candidate. Preserve the backing and links. Prune obsolete units instead of clearing the whole target only if it is safe and sufficient for the remaining deficit; never bypass the target admission check.
3. Remeasure. Report unverifiable legacy backings for mapping; never recurse through checkout trees, `.git`, arbitrary paths named `target`, or unrelated scratch to make up a shortfall.
4. **Only for the remaining deficit**, evict eligible cold entries from explicitly registered disposable/secondary compiler caches first, the primary shared store last. Use the store's existing eviction ranking and pin/shared-reference protections, applied to the 12h-eligible set. Reprobe sharing after target removal: previously retained blobs may now be private. Stop on goal or exhaustion. No implicit purge, including at critical pressure.

Within a tier prefer real reclaimable space, then older activity; use cheap estimates and bounded probes. Do not add `du` totals across reflinks. Recheck safety immediately before each deletion. Remeasure the limiting quota and filesystem after each bounded batch and before advancing a tier. Allow bounded time for Btrfs delayed accounting; if still unsettled, report pending and retry instead of escalating blindly. Zero measured gain from one shared target is not exhaustion of the entire tier. Advance past exhausted/no-progress candidates, and do not retry them in a tight loop.

## Who does the work

The configured store maintenance owner coordinates one run per volume. On a single-user installation it is the caller. On this host root measures the quota and asks each configured participating user's daemon for owner-local candidates and actions. Use authenticated local requests with bounded replies; send the volume, run ID, tier and remaining goal, never a root-supplied path to delete. Discover participating accounts from host configuration, not arbitrary home-directory walks. The ordinary CLI can always preview its own scope; if it cannot reach the coordinator, it must label the missing scopes and cannot claim host-wide recovery. Root never treats its empty target inventory as the machine's inventory.

Collect summaries from all configured owners with a tier, estimated reclaimable bytes and an opaque owner-local token. For targets include generation age, orphan status and last real use. Rank eligible targets across owners by the rule in step 2, without separate orphan or live queues. Finish non-cache tiers before cache, then secondary caches before the primary store. Dispatch one bounded batch at a time. Do not hold a store GC lock across a reply. Concurrent triggers join the current run. Ordinary callers may request their own scope or signal real pressure; cross-user apply and arbitrary host-wide goals require coordinator authorization.

Distinguish “busy” from “unreachable.” A verified busy target is ineligible. If a participating daemon cannot be reached, try to activate it within a bounded time. Continue with known non-cache work, then report partial rather than drain cache on the assumption that the missing inventory is empty. No automatic override, even at the critical threshold. An unfinished batch or unsettled measurement also blocks cache escalation. Keep owner-local watches warm between runs; pressure scans the backlog without the four-per-hour limit and without bypassing per-target admission.

Pressure-driven store eviction must not race ahead from an older maintenance path. Keep the configured store capacity budget as a **separate** limit on private cache growth; it is not a volume-recovery goal and must not cause target deletion on a healthy volume. Serialize its eviction with an active reclaim cycle, reassess after targets, and label capacity maintenance separately. No default age sweep of a healthy store. Explicit administrative retention policies stay explicit.

## Daemon checks and triggers

Only the coordinator schedules volume checks. Reuse `src/maintenance.rs`: first scheduled check after 60 s, then every 5 min. On restart, immediately reconcile an interrupted run before starting new work. A healthy tick only samples pressure. Participating user daemons watch local targets, answer inventory and apply requests, and forward pressure hints; they do not need privileged quota reads. A low-space wrapper hint, `ENOSPC`/`EDQUOT` on the managed volume, a guard request or a manual apply wakes the coordinator. Provision, build completion, lease release and checkout removal update the inventory and wake a pending run. No synchronous full scan per compilation. Coalesce bursts by volume, allow one outstanding wakeup and one active run. Bound batch size and retry rate; on no progress wait for changed evidence, the next eligibility deadline or the next tick. The timer covers missed events and agents killed without cleanup.

## Proposed devsrv01 configuration

Add the following **new** host-only table to `/etc/kache/config.toml` alongside the existing `[managed_storage]` authority for `/mnt/cache/target`. Repository or session settings cannot broaden its scope.

```toml
[reclaim]
enabled = true
start_used_percent = 70
stop_used_percent = 50
target_min_age_hours = 6
other_idle_hours = 12
check_interval_seconds = 300
participating_users = ["furbyhaxx"]
```

`kache-root.service` coordinates quota measurement and store eviction; the user's `kache.service` handles that user's target inventory. Include root-owned targets locally if present. Keep `maintenance_owner = "root"` and the separate `local_max_size = "75GiB"` store budget. For this host explicitly replace `auto_recover_targets = false`, `target_idle_hours = 12` and the external reaper as pressure-policy inputs. Remove superseded pressure and idle-sweep settings from the effective root and user configs at cutover. Elsewhere, report conflicting legacy settings and preserve opt-outs until an administrator selects the replacement.

In `devlap05:/mnt/Projects/hosts/devsrv01/rootfs/etc/devsrv01/storage.toml`, change only the Kache action to invoke `/usr/local/bin/kache reclaim --yes` as root. Keep the one-minute guard and global 80/88/95 warning/prune/freeze thresholds: those also protect non-Kache workloads. The 88% guard call joins or wakes the daemon; the daemon starts independently at 70%. Keep the 95% freeze and ballast independent even if Kache is unavailable. Stage the matching system Kache config in the host source tree and update `HOST.md` when deployed. These are proposed deployment changes, not settings accepted by today's binary.

## Optional adapters for omp, Pi and PiG

Ship the daemon first. Add thin adapters for attribution and explicit leased execution if useful. Git hooks and Kache still own provisioning and lookup; the adapters never invent a backing from a branch name. At session/worktree start or switch, report the actual checkout, an opaque session ID and optional parent ID to the owner-local daemon. Resolve each command's actual working directory, including child worktrees. Keep mappings many-to-many: closing one session removes its association, not another agent's lease. Discard stale session associations after a crash. Session presence, heartbeats and shutdown must never reset target age, hold a permanent lease or authorize deletion.

Offer a leased build/test action backed by `kache targets lease -- <argv>` for the actual command lifetime, and a read-only status/preview showing checkout → backing, holders, age and skip reason. Use structured arguments; never rewrite arbitrary shell text. Do not send prompts, logs or command history. Adapters neither scan nor delete files. Uninstalled or crashed adapters have no bearing on daemon correctness.

Start with one shared adapter contract and fixtures. Try one TypeScript entry point for omp and Pi and test it in both; give PiG the smallest supported package entry point, reusing that adapter if its installed bridge passes the same tests. This host already loads a shared session adapter in all three (see `/etc/agents/HOST.md`, “Services”). This establishes a packaging precedent, not parity for tool or worktree events. Verify start, actual subagent cwd, leased child survival and forced shutdown in each installed harness before advertising support; use explicit leased execution where a hook is missing.

## Rollout and proof

Build on `dev` and port the useful parts of `fix/automatic-space-recovery` (commits `8569dbc8`, `1bed2062`): quota signal, reserve handling and progress-aware probing. Do not merge its store-first pass, pressure-shortened idle window or stale identity assumptions over the reboot fixes. First deliver read-only `reclaim --dry-run --json`, including private inventories and the actual reaper's admission reasons. Then wire apply and automatic triggers. Replace the host guard's `clean --cache --stale 30d --yes` with `kache reclaim --yes` only after a quota-backed acceptance run. Preserve the guard's independent critical alarm/freeze. For existing flat targets, offer explicit adoption of verified backing/checkout pairs. For spare stores, require explicit registration. Nested `.worktrees` under `@projects` are a separate worktree-creation and cleanup issue, never a reclaim target.

Acceptance: at 69% a fresh run stays idle; at 70% it starts; after a restart at 60% it continues; at 50% it stops. Check physical-reserve-only pressure separately. Keep a 5h59m generation; at 6h clear it only after its last consumer releases. Cover a recently refilled old backing, an older target just used, two agents sharing a target, a racing direct Cargo build and a running executable. Other classes keep their 12h boundary. Show that target-only recovery evicts zero store bytes; if it falls short, evict only enough eligible cache to meet the measured goal. Test reflinks, burst and missed triggers, unreachable owners, interrupted quarantine, a missing quota read and operation with no extensions. A second run at goal does nothing. Manual and automatic entry points use the same admission rules.
