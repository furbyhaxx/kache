//! Read-only managed target planning and owner inventory, never cleanup authority.
//!
//! Plans are snapshots, not reservations: transaction callers must revalidate paths,
//! mounts, identities and liveness before each mutation. Inode identities survive
//! renames, not inode reuse; they cannot prove a missing consumer was destroyed.

#![allow(dead_code)] // Transaction and CLI integration are separate delivery slices.

#[cfg(unix)]
pub(crate) mod absorb;
pub(crate) mod cli;
#[cfg(unix)]
pub(crate) mod directory;
#[cfg(unix)]
pub(crate) mod pressure;
#[cfg(unix)]
pub(crate) mod reconcile;
#[cfg(unix)]
pub(crate) mod registry;
#[cfg(all(test, unix))]
mod tests;
#[cfg(unix)]
pub(crate) mod transaction;
#[cfg(unix)]
pub(crate) mod unix;
