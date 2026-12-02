# AGENTS.md — integrations/pi-kache

Shared TypeScript harness adapter for `omp`, Pi (`pi-bolt`), and `PiG` (`@furbyhaxx/kache-harness-adapter`). Zero runtime npm dependencies so `omp`, `pi-bolt`, and `pig` load `./src/index.ts` directly without a build or install step.

## Layout
- `src/index.ts` — thin extension entry point (`default` export for harnesses) and public re-exports.
- `src/adapter.ts` — per-session lifecycle registration (`session_start`, `session_switch`, `session_shutdown`), tools (`kache_leased_exec`, `kache_target_status`), and `/kache-status`.
- `src/kache-cli.ts` — process boundary to `kache` (`shell: false`, process-group termination on abort/timeout).
- `src/contract.ts` — shared types and boundary parsers for `kache targets status --json`, `kache reclaim --dry-run --json`, and tool inputs.
- `src/identity.ts` — cross-harness session ID, parent ID, and host-PID resolution (`/proc/<pid>/comm`, `/proc/<ppid>/comm`).
- `src/cwd.ts` — canonical working directory and Git checkout/worktree root resolution.
- `src/format.ts` — human-readable formatting for status/preview and leased execution results.
- `fixtures/` — `targets-status.json`, `reclaim-dry-run.json` (Rust `reclaim::Report`), and `reclaim-dry-run-local-fallback.json` (local fallback with `null` `goal`/`before`/`after`/`remaining_bytes`).
- `tests/live-boundary.test.ts` — live `kache` CLI and isolated `omp`/`pi-bolt`/`pig` integration tests (including child worktree `cwd` resolution and forced `SIGKILL` crash-PID verification).

## CLI Boundary
- Session attribution: `kache reclaim-session --session <id> [--parent <id>] [--pid <pid>] [--end]` with `cwd` set to the resolved checkout root. Degrades to `unsupported` if the installed `kache` lacks `reclaim-session`.
- Leased execution: `kache targets lease --path <cwd> [--label <label>] -- <argv...>`.
- Read-only status: `kache targets status --json` and `kache reclaim --dry-run --json` (`src/reclaim/{mod,policy}.rs`: `Report`, `Sample`, `Goal`, `targets[]` `PressureCandidate`, `notes`, and local-only fallback).

## Harness Hook Support
- `session_start`, `session_shutdown`, `registerTool`, `registerCommand`: verified live in `omp`, `pi-bolt`, `pi`, and `pig`.
- `session_switch`: registered only on `omp` (detected via `registerFileWriteFallback`); Pi (`pi`, `pi-bolt`) and `PiG` removed `session_switch` and re-fire `session_start` on switch.
- Missing cross-harness hooks: no portable worktree-change hook or implicit shell-command lease hook exists across harnesses; explicit `kache_leased_exec` is the supported execution path.
## Invariants
- Keep all session state inside `registerKacheAdapter()`, never module-level (`omp` invokes the entry point once per session, including subagents, in one process).
- Never shell-interpolate `argv`; always spawn with `shell: false`.
- Never invoke deletion or cache-cleaning commands (`reclaim --yes`, `reap --apply`, `clean`, `gc`, `release`) and never send prompts, logs, or command history.
- Never invent a backing path from a branch name; always resolve actual checkout/worktree directories.
- Change `kache targets status --json`, `kache reclaim --dry-run --json`, or `kache reclaim-session` flags → update `src/contract.ts`, `src/kache-cli.ts`, and `fixtures/`.

## Verification
```sh
cd integrations/pi-kache
bun run check
```
Runs Biome (`lint`), TypeScript 7 (`typecheck`), unit tests, and isolated live checks against installed `kache`, `omp`, `pi-bolt`, `pi`, and `pig`.
