#[path = "../../../tests/common/poll.rs"]
mod poll;

mod approval_cas;
mod audit_crash;
mod cluster_chaos;
mod cluster_failover;
mod migration_crash;
mod put_if_absent_durability;
mod rbac_concurrent_assignments;
mod realm_concurrent_io;
mod realm_crash;
mod session_crash;
mod snapshot_install_crash;
mod snapshot_restore_crash;
mod sst_compact_crash;
mod sst_crash;
mod tiered_crash;
mod tiered_fill_race;
mod txn_concurrent;
mod txn_raft_concurrent;
mod txn_single_use;
mod wal_crash;
mod wal_fsync_before_ack;
mod wal_group_commit;
mod wal_memtable_order;
mod wal_rotation_crash;
// Counts threads from /proc/self/status.
#[cfg(target_os = "linux")]
mod write_stall_threads;
