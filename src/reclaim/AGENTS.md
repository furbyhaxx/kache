# Managed volume reclaim

- `policy.rs` validates host settings and calculates the quota latch and physical reserve. An unreadable configured quota is an error.
- `ipc.rs` carries bounded Unix requests between the coordinator and each configured owner. Peer credentials grant authority; request bodies never do.
- `mod.rs` runs staging, scratch, targets and then compiler caches. Recheck measured headroom before moving to a later tier. An unfinished earlier tier blocks cache eviction.
- Target owners keep their own deletion authority. Never accept a caller's path as a target or act in place of an unreachable owner.
