# AGENTS.md — integrations

Optional external tool and agent-harness adapters for Kache.

## Layout
- `pi-kache/` — shared TypeScript adapter for `omp`, Pi (`pi-bolt`), and `PiG` (`@furbyhaxx/kache-harness-adapter`). Rules and verification: `pi-kache/AGENTS.md`.

## Rules
- Adapters are strictly optional; Kache daemon correctness must never depend on an installed or live adapter.
- Adapters have zero deletion privileges and never invent target backing paths from branch names.
- Never install adapters into live user settings (`~/.omp/`, `~/.pi/`, `~/.pig/`) during automated tests; use isolated `--no-extensions --session-dir <tmp>` runs.
