use super::{
    read_entry, read_footer_key, read_index_entry, write_footer_key, BlockHandle, BloomFilter,
    DataBlock, IndexBlock, SstReader, SstWriter, HANDLE_BYTES,
};
use crate::core::RealmId;
use crate::storage::kani_support::{any_bytes, discard, ok, same_bytes};
use crate::storage::memtable::{CompositeKey, MemtableValue};
use uuid::Uuid;

fn any_key<const N: usize>(len: usize) -> CompositeKey {
    CompositeKey::new(
        RealmId::new(Uuid::from_u128(kani::any())),
        any_bytes::<N>(len),
    )
}

fn any_value<const N: usize>(len: Option<usize>) -> MemtableValue {
    match len {
        Some(len) => MemtableValue::Data(any_bytes::<N>(len)),
        None => MemtableValue::Tombstone,
    }
}

fn value_lens<const N: usize>() -> impl Iterator<Item = Option<usize>> {
    std::iter::once(None).chain((0..=N).map(Some))
}

fn any_handle() -> BlockHandle {
    BlockHandle {
        file_offset: kani::any(),
        ciphertext_len: kani::any(),
        plaintext_len: kani::any(),
        ordinal: kani::any(),
    }
}

fn any_pos(len: usize) -> usize {
    let pos: usize = kani::any();
    kani::assume(pos <= len);
    pos
}

fn same_key(a: &CompositeKey, b: &CompositeKey) -> bool {
    a.realm_id().as_uuid().as_u128() == b.realm_id().as_uuid().as_u128()
        && same_bytes(a.key(), b.key())
}

fn assert_entry_at(data: &[u8], pos: usize, key: &CompositeKey, value: &MemtableValue) -> usize {
    let (entry, end) = ok(read_entry(data, pos));
    assert_eq!(
        u128::from_be_bytes(*entry.realm),
        key.realm_id().as_uuid().as_u128()
    );
    assert!(same_bytes(entry.key(), key.key()));
    match (entry.value(), value) {
        (Some(read), MemtableValue::Data(written)) => assert!(same_bytes(read, written)),
        (None, MemtableValue::Tombstone) => {}
        _ => panic!("the entry type changed"),
    }
    end
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(5)]
fn sst_entry_round_trips() {
    for key_len in 0..=2 {
        for value_len in value_lens::<2>() {
            let key = any_key::<2>(key_len);
            let value = any_value::<2>(value_len);
            let mut buf = Vec::new();
            ok(SstWriter::serialize_entry(&mut buf, &key, &value));
            assert_eq!(assert_entry_at(&buf, 0, &key, &value), buf.len());
        }
    }
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(3)]
fn data_block_round_trips() {
    data_block_round_trips_at(Some(1), None);
}

fn data_block_round_trips_at(first_len: Option<usize>, second_len: Option<usize>) {
    let key_len = first_len.unwrap_or(1);
    let (first_key, first_value) = (any_key::<2>(key_len), any_value::<2>(first_len));
    let (second_key, second_value) = (any_key::<2>(2 - key_len), any_value::<2>(second_len));
    let mut buf = Vec::new();
    ok(SstWriter::serialize_entry(
        &mut buf,
        &first_key,
        &first_value,
    ));
    let second_at = buf.len();
    ok(SstWriter::serialize_entry(
        &mut buf,
        &second_key,
        &second_value,
    ));
    let block = ok(DataBlock::decode(buf));
    assert_eq!(block.offsets.len(), 2);
    assert_eq!(block.offsets[0], 0);
    assert_eq!(block.offsets[1] as usize, second_at);
    assert_entry_at(&block.plaintext, 0, &first_key, &first_value);
    let end = assert_entry_at(&block.plaintext, second_at, &second_key, &second_value);
    assert_eq!(end, block.plaintext.len());
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(4)]
fn data_block_decode_never_panics() {
    let data = kani::vec::any_vec::<u8, 53>();
    discard(DataBlock::decode(data));
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(2)]
fn read_entry_never_panics() {
    let data = kani::vec::any_vec::<u8, 29>();
    let pos = any_pos(data.len());
    match read_entry(&data, pos) {
        Ok((_, end)) => assert!(end > pos && end <= data.len()),
        Err(err) => std::mem::forget(err),
    }
}

#[kani::proof]
fn block_handle_round_trips() {
    let handle = any_handle();
    let mut buf = Vec::new();
    handle.write(&mut buf);
    assert_eq!(buf.len(), HANDLE_BYTES);
    assert_eq!(BlockHandle::read(&buf, 0), Some(handle));
}

#[kani::proof]
#[kani::unwind(2)]
fn block_handle_read_never_panics() {
    let data = kani::vec::any_vec::<u8, 24>();
    let _ = BlockHandle::read(&data, kani::any());
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(10)]
fn footer_key_round_trips() {
    for key_len in 0..=8 {
        let key = any_key::<8>(key_len);
        let mut buf = Vec::new();
        ok(write_footer_key(&mut buf, &key));
        let (read_back, end) = ok(read_footer_key(&buf, 0));
        assert_eq!(end, buf.len());
        assert!(same_key(&read_back, &key));
    }
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(2)]
fn read_footer_key_never_panics() {
    let data = kani::vec::any_vec::<u8, 25>();
    let pos = any_pos(data.len());
    match read_footer_key(&data, pos) {
        Ok((_, end)) => assert!(end >= pos + 20 && end <= data.len()),
        Err(err) => std::mem::forget(err),
    }
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(10)]
fn index_entry_round_trips() {
    for key_len in 0..=8 {
        index_entry_round_trips_at(key_len);
    }
}

fn index_entry_round_trips_at(key_len: usize) {
    let key = any_key::<8>(key_len);
    let handle = any_handle();
    let mut buf = Vec::new();
    ok(write_footer_key(&mut buf, &key));
    handle.write(&mut buf);
    let (entry, end) = ok(read_index_entry(&buf, 0));
    assert_eq!(end, buf.len());
    assert_eq!(
        u128::from_be_bytes(*entry.realm),
        key.realm_id().as_uuid().as_u128()
    );
    assert!(same_bytes(entry.key, key.key()));
    assert_eq!(entry.handle, handle);
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(3)]
fn index_block_decode_never_panics() {
    let data = kani::vec::any_vec::<u8, 45>();
    discard(IndexBlock::decode(data));
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(10)]
fn bloom_filter_round_trips() {
    for len in 0..=8 {
        let filter = BloomFilter {
            bits: any_bytes::<8>(len),
            k: kani::any(),
        };
        let read_back = ok(BloomFilter::decode(&filter.encode()));
        assert_eq!(read_back.k, filter.k);
        assert!(same_bytes(&read_back.bits, &filter.bits));
    }
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(2)]
fn bloom_filter_decode_never_panics() {
    let data = kani::vec::any_vec::<u8, 9>();
    discard(BloomFilter::decode(&data));
}

#[kani::proof]
#[kani::stub(std::fmt::format, crate::storage::kani_support::format)]
#[kani::unwind(2)]
fn v3_footer_parse_never_panics() {
    let data = kani::vec::any_vec::<u8, 45>();
    discard(SstReader::parse_v3_footer(&data));
}
