# Managed target planning and inventory

- `unix.rs`: read-only Cargo/Git discovery, identity snapshots and provision/absorb planning.
- `registry.rs`: private bounded XDG inventory and pending intents; no cleanup consent database.
- `tests.rs`: isolated Git/Cargo fixtures; use disk-backed TMPDIR and direct compiler/runner.
- Plans are not reservations or permission to mutate. Future transactions must revalidate mount/path identities and prove source idleness at every publication boundary.
- Keep backlinks non-authoritative. Reuse kache-store for consent and deletion authority; do not add cleanup to this module.
- Inode identities survive moves but do not prove absence or protect against reuse. Unknown mount/namespace evidence must fail closed.
