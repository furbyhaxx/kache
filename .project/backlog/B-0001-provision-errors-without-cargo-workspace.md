---
document:
  type: "backlog-item"
  id: "B-0001"
  title: "targets provision fails with an error in a directory without a Cargo workspace"
  description: "kache targets provision exits 1 and prints a Cargo error wherever cargo locate-project finds no manifest, so the global git hook warns on every checkout of a non-Rust repository."
  status: "open"
  revision: 1
  created_at: "2026-12-13T07:57:51+01:00"
  updated_at: "2026-12-13T07:57:51+01:00"
  created_by: "orchestrator"
  updated_by: "orchestrator"
  changelog:
    - revision: 1
      reason: "Seen in test logs of other projects on 2026-12-13."
      changes: ["created"]
  kind: "bug"
  priority: "P3"
  scope: ["src/managed_targets/unix.rs"]
---

# targets provision fails without a Cargo workspace

## Current behavior

- `plan_with_intents` (`src/managed_targets/unix.rs:406`) runs
  `cargo locate-project --workspace` and turns a failure into an error
  (`ensure!` at line 477, "Cargo workspace resolution failed").
- In a fresh `git init` directory on devsrv01 (kache 1.2.2):

  ```text
  $ kache targets provision .
  error: Cargo workspace resolution failed: error: could not find `Cargo.toml` in `<dir>` or any parent directory
  rc=1
  ```

- The global `post-checkout` hook on devsrv01 and devlap05 calls `kache targets provision .`
  after every branch checkout, clone and `git worktree add`. In a repository without a
  Cargo workspace it prints that error plus
  `post-checkout: kache targets provision failed; continuing`.
- Tests that create git repositories in a temp dir (seen in pi-rs and nukii-revived test
  logs) get these two lines per checkout.

## Target behavior

No Cargo workspace is a decision, not a failure: `targets provision` returns
`Decision::OptOut` with a reason such as "no Cargo workspace", prints nothing on stderr
and exits 0. A manifest that exists and does not resolve stays an error.

## Why it matters

The message reads like a broken build setup and shows up in every non-Rust checkout and
in test output, where it is mistaken for a failure of the test.
