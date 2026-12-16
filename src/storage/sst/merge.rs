use std::path::Path;

use crate::storage::encryption::{DataEncryptionKey, EncryptionHeader};
use crate::storage::error::StorageError;
use crate::storage::fs::Fs;
#[cfg(test)]
use crate::storage::fs::RealFs;
use crate::storage::memtable::{CompositeKey, MemtableValue};

use super::{
    BlockWalk, EntryRef, KMergeIter, MergeHead, SstBody, SstCursor, SstMetadata, SstReader,
    SstWriter,
};

impl<'a> SstCursor<'a> {
    fn new(reader: &'a SstReader) -> Self {
        let walk = match &reader.body {
            SstBody::Blocked(body) => Some(BlockWalk::from_start(body, reader.sst_number, false)),
            SstBody::Eager(_) => None,
        };
        Self {
            reader,
            buf: std::collections::VecDeque::new(),
            walk,
            exhausted: false,
        }
    }

    fn fill(&mut self) -> Result<(), StorageError> {
        while self.buf.is_empty() && !self.exhausted {
            match (&self.reader.body, &mut self.walk) {
                (SstBody::Blocked(_), Some(walk)) => match walk.next_block(None)? {
                    Some(block) => self
                        .buf
                        .extend(block.block.data()?.iter().map(EntryRef::into_owned)),
                    None => self.exhausted = true,
                },
                (SstBody::Eager(entries), _) => {
                    self.buf.extend(entries.iter().cloned());
                    self.exhausted = true;
                }
                (SstBody::Blocked(_), None) => self.exhausted = true,
            }
        }
        Ok(())
    }

    fn peek_key(&mut self) -> Result<Option<&CompositeKey>, StorageError> {
        self.fill()?;
        Ok(self.buf.front().map(|(k, _)| k))
    }

    fn pop(&mut self) -> Result<Option<(CompositeKey, MemtableValue)>, StorageError> {
        self.fill()?;
        Ok(self.buf.pop_front())
    }
}

impl PartialEq for MergeHead {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.idx == other.idx
    }
}
impl Eq for MergeHead {}
impl Ord for MergeHead {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .key
            .cmp(&self.key)
            .then_with(|| other.idx.cmp(&self.idx))
    }
}
impl PartialOrd for MergeHead {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl<'a> KMergeIter<'a> {
    pub(super) fn new(inputs: &[&'a SstReader]) -> Self {
        Self {
            cursors: inputs.iter().map(|r| SstCursor::new(r)).collect(),
            heap: std::collections::BinaryHeap::new(),
            seeded: false,
        }
    }

    fn seed(&mut self) -> Result<(), StorageError> {
        for idx in 0..self.cursors.len() {
            if let Some(key) = self.cursors[idx].peek_key()? {
                let key = key.clone();
                self.heap.push(MergeHead { key, idx });
            }
        }
        self.seeded = true;
        Ok(())
    }

    fn repush(&mut self, idx: usize) -> Result<(), StorageError> {
        if let Some(key) = self.cursors[idx].peek_key()? {
            let key = key.clone();
            self.heap.push(MergeHead { key, idx });
        }
        Ok(())
    }

    fn advance(&mut self) -> Result<Option<(CompositeKey, MemtableValue)>, StorageError> {
        if !self.seeded {
            self.seed()?;
        }
        let Some(MergeHead { key: min_key, idx }) = self.heap.pop() else {
            return Ok(None);
        };
        let mut equal = vec![idx];
        while self.heap.peek().is_some_and(|top| top.key == min_key) {
            if let Some(head) = self.heap.pop() {
                equal.push(head.idx);
            }
        }
        let newest = equal.iter().copied().max().unwrap_or(idx);
        let mut winner: Option<MemtableValue> = None;
        for ci in equal {
            if let Some((_, value)) = self.cursors[ci].pop()? {
                if ci == newest {
                    winner = Some(value);
                }
            }
            self.repush(ci)?;
        }
        let value = winner.ok_or_else(|| StorageError::InvalidSstFormat {
            reason: "compaction merge: winning entry vanished".to_string(),
        })?;
        Ok(Some((min_key, value)))
    }
}

impl Iterator for KMergeIter<'_> {
    type Item = Result<(CompositeKey, MemtableValue), StorageError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.advance().transpose()
    }
}

#[cfg(test)]
pub(crate) fn compact(
    input_ssts: &[&SstReader],
    output_path: &Path,
    output_sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
) -> Result<SstMetadata, StorageError> {
    compact_with_fs(
        input_ssts,
        output_path,
        &RealFs,
        output_sst_number,
        dek,
        enc_header,
    )
}

pub(crate) fn compact_with_fs(
    input_ssts: &[&SstReader],
    output_path: &Path,
    fs: &dyn Fs,
    output_sst_number: u64,
    dek: &DataEncryptionKey,
    enc_header: &EncryptionHeader,
) -> Result<SstMetadata, StorageError> {
    compact_with_fs_opts(
        input_ssts,
        output_path,
        fs,
        output_sst_number,
        dek,
        enc_header,
        true,
    )
}

pub(crate) fn compact_with_fs_opts(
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
