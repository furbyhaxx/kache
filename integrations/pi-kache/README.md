# Kache Harness Adapter (`@furbyhaxx/kache-harness-adapter`)

Optional TypeScript extension for `omp`, Pi (`pi-bolt`), and `PiG` that reports active checkout sessions to Kache, runs build/test commands under a process-lifetime target lease, and shows read-only target status and reclaim previews.

Kache works without this adapter. Uninstalling or crashing the adapter never affects daemon safety or reclaim correctness.

## Quick start (isolated test run)

Load the extension in a single session without changing live settings:

```sh
# omp
omp --no-extensions --session-dir /tmp/kache-test -e integrations/pi-kache/src/index.ts

# pi-bolt
pi-bolt --no-extensions --session-dir /tmp/kache-test -e integrations/pi-kache/src/index.ts

# PiG
pig --no-extensions --session-dir /tmp/kache-test -e integrations/pi-kache/src/index.ts
```

## What it provides

| Surface | Backing command | Purpose |
|---|---|---|
| Session lifecycle hooks | `kache reclaim-session --session <id> [--parent <id>] [--pid <pid>] [--end]` | Associates each persisted session (and subagent) with its actual Git checkout/worktree root. Skipped on `--no-session` runs. |
| Tool `kache_leased_exec` | `kache targets lease --path <cwd> [--label <label>] -- <argv...>` | Runs a build or test command with structured `argv` (no shell interpolation) while holding a target lease for the command's exact lifetime. |
| Tool `kache_target_status` | `kache targets status --json` and `kache reclaim --dry-run --json` | Shows checkout → backing, active lease holders, generation age/eligibility, skip reason, and reclaim preview. |
| Command `/kache-status` | Same as `kache_target_status` | Displays the read-only target status and reclaim preview in the harness UI. |

### Example tool calls

Run tests under a Kache target lease in a child worktree:

```json
{
  "argv": ["cargo", "test", "-p", "kache-core"],
  "cwd": ".worktrees/feat-example",
  "label": "unit-tests"
}
```

Inspect the current checkout's backing and reclaim status:

```json
{
  "include_reclaim_preview": true
}
```


## Harness hook support

| Capability | omp | pi / pi-bolt | PiG | Notes |
|---|---|---|---|---|
| `session_start` / `session_shutdown` | Verified | Verified | Verified | Reports resolved checkout/worktree root and host PID; skipped on `--no-session`. Pi (`pi`, `pi-bolt`) and PiG also re-fire `session_start` on switch. |
| `kache_leased_exec` / `kache_target_status` / `/kache-status` | Verified | Verified | Verified | Explicit structured execution and read-only status/preview. |
| `session_switch` | Best-effort | Not registered | Not registered | Registered only when the omp API surface is detected; Pi and PiG removed `session_switch`. |
| Worktree-change / implicit shell lease hook | Missing | Missing | Missing | Use explicit `kache_leased_exec` rather than rewriting shell commands. |
## Enabling in a harness

When you are ready to enable the adapter in your local harness configuration:

- **omp** (host-local link):
  ```sh
  omp plugin link --dry-run /path/to/kache/integrations/pi-kache
  omp plugin link /path/to/kache/integrations/pi-kache
  ```
- **pi-bolt** / **PiG**: add the absolute path to `integrations/pi-kache/src/index.ts` to the `"packages"` array in `~/.pi/agent/settings.json` or `~/.pig/agent/settings.json`.

## Environment variables

| Variable | Default | Effect |
|---|---|---|
| `KACHE_BIN` | `kache` | Override the `kache` executable path (used in tests). |
| `KACHE_ADAPTER_OFF` | unset | Set to `1` to disable session attribution. |
| `KACHE_ADAPTER_ALLOW_EPHEMERAL` | unset | Set to `1` to allow session attribution on `--no-session` runs that still expose a session ID. |

## Safety boundaries

- **Read-only status**: never passes `--apply` or `--yes` and never deletes files.
- **No shell interpolation**: `kache_leased_exec` requires a string array (`argv`) and spawns with `shell: false`.
- **No prompt or log exfiltration**: only opaque session IDs, optional parent ID, optional harness PID, and actual checkout paths cross the boundary.
- **Graceful fallback**: if the installed `kache` binary does not yet support `reclaim-session` or `reclaim --dry-run --json`, the adapter degrades without interrupting the harness.

## Development and checks

```sh
cd integrations/pi-kache
bun install
bun run check
```

Requires Bun `>= 1.4.0`. Runtime loading in `omp`, `pi-bolt`, and `PiG` requires no build step and no `node_modules`.
