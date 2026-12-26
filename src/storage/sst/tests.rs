use super::writer::V3BodyWriter;
use super::*;
use crate::core::RealmId;
use crate::storage::encryption::{self, counter_nonce, SST_FOOTER_BLOCK_INDEX};
use crate::storage::fs::FsFile;
use crate::storage::memtable::{Memtable, MemtableConfig};
use proptest::prelude::*;

mod compaction;
mod filters;
mod format_versions;
mod integrity;
mod reads;
mod realm_ids;
mod write_sync;

fn test_encryption_context() -> (DataEncryptionKey, EncryptionHeader) {
    let dek = encryption::generate_dek().expect("dek");
    let kek = encryption::generate_kek().expect("kek");
    let kek_id = [0x42u8; encryption::KEK_ID_SIZE];
    let enc_header = encryption::wrap_dek(&dek, &kek, kek_id).expect("wrap");
    (dek, enc_header)
}

fn compact(
    input_ssts: &[&SstReader],
    output_path: &Path,
    output_sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
) -> Result<SstMetadata, StorageError> {
    compact_with_fs_opts(
        input_ssts,
        output_path,
        &RealFs,
        output_sst_number,
        dek,
        enc_header,
        true,
    )
}

fn compact_with_fs_opts(
    input_ssts: &[&SstReader],
    output_path: &Path,
    fs: &dyn Fs,
    output_sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
    drop_tombstones: bool,
) -> Result<SstMetadata, StorageError> {
    let merged = KMergeIter::new(input_ssts);

    SstWriter::write_sst_streaming_with_fs(
        output_path,
        merged,
        drop_tombstones,
        fs,
        output_sst_number,
        dek,
        enc_header,
    )
}

fn data_blocks(reader: &SstReader) -> Vec<Arc<CachedBlock>> {
    let SstBody::Blocked(body) = &reader.body else {
        panic!("expected a block-structured SST");
    };
    let mut walk = BlockWalk::from_start(body, reader.sst_number, false);
    let mut blocks = Vec::new();
    while let Some(block) = walk.next_block(None).expect("walk") {
        blocks.push(block);
    }
    blocks
}

fn partitions(reader: &SstReader) -> &[Partition] {
    let SstBody::Blocked(body) = &reader.body else {
        panic!("expected a block-structured SST");
    };
    &body.partitions
}

fn write_v3_for_test(
    path: &Path,
    entries: &[(CompositeKey, MemtableValue)],
    sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
) {
    let mut file = RealFs.create(path).expect("create");
    let mut body =
        V3BodyWriter::start(&mut *file, enc_header, entries.len(), sst_number, dek).expect("start");
    for (key, value) in entries {
        body.push(key, value).expect("push");
    }
    body.finish().expect("finish");
    file.sync_all().expect("sync");
}

fn fixed_entries(realm: &RealmId, n: u32) -> Vec<(CompositeKey, MemtableValue)> {
    (0..n)
        .map(|i| {
            (
                CompositeKey::new(realm.clone(), format!("k{i:06}").into_bytes()),
                MemtableValue::Data(vec![(i % 251) as u8; 80]),
            )
        })
        .collect()
}

fn read_v3_index(raw: &[u8], sst_number: u64, dek: &DataEncryptionKey) -> Vec<BlockIndexEntry> {
    let len = raw.len();
    let trailer = &raw[len - TRAILER_SIZE..];
    let footer_offset = usize::try_from(u64::from_le_bytes(trailer[0..8].try_into().expect("off")))
        .expect("footer offset fits usize");
    let footer_len = u32::from_le_bytes(trailer[8..12].try_into().expect("len")) as usize;
    let footer_ct = &raw[footer_offset..footer_offset + footer_len];
    let nonce = block_nonce(sst_number, SST_FOOTER_BLOCK_INDEX);
    let footer_plain =
        encryption::decrypt_section(footer_ct, dek, &nonce, &nonce).expect("decrypt footer");
    let (index, _, _) = SstReader::parse_v3_footer(&footer_plain).expect("parse footer");
    index
}

fn write_either(
    v3: bool,
    path: &Path,
    entries: &[(CompositeKey, MemtableValue)],
    sst_number: u64,
    dek: &DataEncryptionKey,
    enc: &EncryptionHeader,
) {
    if v3 {
        write_v3_for_test(path, entries, sst_number, dek, enc);
    } else {
        SstWriter::write_sst(path, entries, sst_number, dek, enc).expect("write v4");
    }
}

fn stored(piece: &Piece) -> BlockHandle {
    match piece {
        Piece::Stored(handle) => *handle,
        Piece::Pinned(_) => panic!("expected a v4 piece stored in the file"),
    }
}

const PARTITIONED_ROWS: u32 = 40_000;

fn write_v1_manual(
    path: &Path,
    entries: &[(CompositeKey, MemtableValue)],
    sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
) {
    let mut plaintext = Vec::new();
    for (k, v) in entries {
        SstWriter::serialize_entry(&mut plaintext, k, v).expect("serialize");
    }
    let crc = crc32fast::hash(&plaintext);
    let nonce = counter_nonce(sst_number);
    let aad = sst_number.to_le_bytes();
    let ct = encryption::encrypt_section(&plaintext, dek, &nonce, &aad).expect("encrypt");
    let mut out = Vec::new();
    out.extend_from_slice(SST_MAGIC);
    out.extend_from_slice(
        &u32::try_from(entries.len())
            .expect("entry count fits u32")
            .to_le_bytes(),
    );
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&enc_header.to_bytes());
    out.extend_from_slice(&ct);
    std::fs::write(path, &out).expect("write v1");
}

fn write_v2_manual(
    path: &Path,
    entries: &[(CompositeKey, MemtableValue)],
    sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
) {
    let mut payload = Vec::new();
    for (k, v) in entries {
        SstWriter::serialize_entry(&mut payload, k, v).expect("serialize");
    }
    let count = u32::try_from(entries.len()).expect("entry count fits u32");
    let mut plaintext = Vec::new();
    let filter = BloomFilter::build(entries);
    let filter_len = u32::try_from(filter.bits.len()).expect("filter length fits u32");
    plaintext.extend_from_slice(&filter_len.to_le_bytes());
    plaintext.extend_from_slice(&filter.encode());
    plaintext.extend_from_slice(&payload);
    write_v2_plaintext(path, &plaintext, count, sst_number, dek, enc_header);
}

fn write_v2_plaintext(
    path: &Path,
    plaintext: &[u8],
    count: u32,
    sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
) {
    let crc = crc32fast::hash(plaintext);
    let nonce = counter_nonce(sst_number);
    let aad = sst_number.to_le_bytes();
    let ct = encryption::encrypt_section(plaintext, dek, &nonce, &aad).expect("encrypt");
    let mut out = Vec::new();
    out.extend_from_slice(SST_MAGIC_V2);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&enc_header.to_bytes());
    out.extend_from_slice(&ct);
    std::fs::write(path, &out).expect("write v2");
}
