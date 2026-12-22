use super::{encode_batch_payload, BatchEntry, WalEntry, WalOperation};
use crate::core::{RealmId, Timestamp};
use crate::storage::kani_support::{any_bytes, discard, is_err, ok, same_bytes};
use uuid::Uuid;

fn any_operation() -> WalOperation {
    match kani::any::<u8>() % 3 {
        0 => WalOperation::Put,
        1 => WalOperation::Delete,
        _ => WalOperation::Batch,
    }
}

fn any_batch_entry(key_len: usize, value_len: usize) -> BatchEntry {
    BatchEntry {
        operation: if kani::any() {
            WalOperation::Put
        } else {
            WalOperation::Delete
        },
        key: any_bytes::<2>(key_len),
        value: any_bytes::<2>(value_len),
    }
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
fn a_nested_batch_is_refused() {
    let mut entry = any_batch_entry(kani::any_where(|len| *len <= 2), 0);
    entry.operation = WalOperation::Batch;
    assert!(is_err(encode_batch_payload(&[entry])));
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(2)]
fn wal_entry_deserialize_never_panics() {
    let data = kani::vec::any_vec::<u8, 41>();
    discard(WalEntry::deserialize(&data));
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(4)]
fn wal_entry_round_trips() {
    for key_len in 0..=2 {
        for value_len in 0..=2 {
            wal_entry_round_trips_at(key_len, value_len);
        }
    }
}

fn wal_entry_round_trips_at(key_len: usize, value_len: usize) {
    let entry = WalEntry {
        timestamp: Timestamp::from_micros(kani::any()),
        realm_id: RealmId::new(Uuid::from_u128(kani::any())),
        operation: any_operation(),
        key: any_bytes::<2>(key_len),
        value: any_bytes::<2>(value_len),
    };
    let read_back = ok(WalEntry::deserialize(&ok(entry.serialize())));
    assert_eq!(read_back.timestamp, entry.timestamp);
    assert_eq!(
        read_back.realm_id.as_uuid().as_u128(),
        entry.realm_id.as_uuid().as_u128()
    );
    assert_eq!(read_back.operation, entry.operation);
    assert!(same_bytes(&read_back.key, &entry.key));
    assert!(same_bytes(&read_back.value, &entry.value));
}
