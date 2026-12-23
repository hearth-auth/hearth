use std::collections::{BTreeMap, BTreeSet};
use std::io;

use redb::{ReadableTable, Table};
use ring::aead::{Aad, LessSafeKey, Nonce};

use crate::storage::encryption::{counter_nonce, ENCRYPTION_HEADER_SIZE, TAG_SIZE};
use crate::storage::{SealedFiles, StorageError};

const SEALED: u8 = 1;
const PREFIX_LEN: usize = 1 + 8 + 8;
const AAD_LEN: usize = 8 + 8;

pub(super) struct LogSeal {
    files: SealedFiles,
    keys: BTreeMap<u64, LessSafeKey>,
    last: u64,
    current: Option<u64>,
    used: u64,
    pub(super) reads_clear_rows: bool,
}

fn damaged(reason: String) -> StorageError {
    StorageError::DeserializationFailed { reason }
}

pub(super) fn db_err(e: impl Into<redb::Error>) -> StorageError {
    StorageError::Io(io::Error::other(e.into().to_string()))
}

fn aad(index: u64, key: u64) -> [u8; AAD_LEN] {
    let mut aad = [0; AAD_LEN];
    aad[..8].copy_from_slice(&index.to_be_bytes());
    aad[8..].copy_from_slice(&key.to_be_bytes());
    aad
}

fn number(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, byte| n << 8 | u64::from(*byte))
}

impl LogSeal {
    pub(super) fn load(
        files: &SealedFiles,
        table: Option<&impl ReadableTable<u64, &'static [u8]>>,
        reads_clear_rows: bool,
    ) -> Result<Self, StorageError> {
        let mut keys = BTreeMap::new();
        if let Some(table) = table {
            for row in table.iter().map_err(db_err)? {
                let (key, wrapped) = row.map_err(db_err)?;
                let wrapped: [u8; ENCRYPTION_HEADER_SIZE] =
                    wrapped.value().try_into().map_err(|_| {
                        damaged(format!("raft.db: data key {} is damaged", key.value()))
                    })?;
                keys.insert(key.value(), files.data_key(&wrapped)?);
            }
        }
        let last = keys.last_key_value().map_or(0, |(last, _)| *last);
        Ok(Self {
            files: files.clone(),
            keys,
            last,
            current: None,
            used: 0,
            reads_clear_rows,
        })
    }

    pub(super) fn begin(
        &mut self,
        log: &impl ReadableTable<u64, &'static [u8]>,
        table: &mut Table<'_, u64, &'static [u8]>,
    ) -> Result<(), StorageError> {
        if self.current.is_some() {
            return Ok(());
        }
        self.drop_unused_keys(log, table)?;
        // INVARIANT: every process makes a key of its own before its first entry, so the counter
        // of the nonces may begin at zero, whatever an earlier process wrote or lost.
        let (wrapped, key) = self.files.new_data_key()?;
        self.last += 1;
        table
            .insert(self.last, wrapped.as_slice())
            .map_err(db_err)?;
        self.keys.insert(self.last, key);
        self.current = Some(self.last);
        self.used = 0;
        Ok(())
    }

    pub(super) fn forget_current_key(&mut self) {
        self.current = None;
    }

    pub(super) fn seal(&mut self, index: u64, mut plain: Vec<u8>) -> Result<Vec<u8>, StorageError> {
        let failed = |reason: &str| StorageError::Crypto {
            reason: format!("raft.db: {reason}"),
        };
        let missing = || failed("the data key of this process is missing");
        let current = self.current.ok_or_else(missing)?;
        // INVARIANT: the counter goes up before the row is written and never down, so a row that
        // replaces a truncated one, or one whose transaction failed, gets another nonce.
        let nonce = self.used;
        self.used = nonce
            .checked_add(1)
            .ok_or_else(|| failed("the data key has no nonce left"))?;
        let key = self.keys.get(&current).ok_or_else(missing)?;
        let tag = key
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(counter_nonce(nonce)),
                Aad::from(aad(index, current)),
                &mut plain,
            )
            .map_err(|_| failed("a log entry could not be encrypted"))?;
        let mut row = Vec::with_capacity(PREFIX_LEN + plain.len() + TAG_SIZE);
        row.push(SEALED);
        row.extend_from_slice(&current.to_be_bytes());
        row.extend_from_slice(&nonce.to_be_bytes());
        row.extend_from_slice(&plain);
        row.extend_from_slice(tag.as_ref());
        Ok(row)
    }

    pub(super) fn open(&self, index: u64, row: &[u8]) -> Result<Vec<u8>, StorageError> {
        if self.reads_clear_rows && row.first() == Some(&b'{') {
            return Ok(row.to_vec());
        }
        let refused = || damaged(format!("raft.db: log entry {index} is damaged"));
        if row.first() != Some(&SEALED) || row.len() < PREFIX_LEN + TAG_SIZE {
            return Err(refused());
        }
        let (prefix, sealed) = row.split_at(PREFIX_LEN);
        let (number_of_key, nonce) = (number(&prefix[1..9]), number(&prefix[9..]));
        let key = self.keys.get(&number_of_key).ok_or_else(refused)?;
        let mut plain = sealed.to_vec();
        let len = key
            .open_in_place(
                Nonce::assume_unique_for_key(counter_nonce(nonce)),
                Aad::from(aad(index, number_of_key)),
                &mut plain,
            )
            .map_err(|_| refused())?
            .len();
        plain.truncate(len);
        Ok(plain)
    }

    fn drop_unused_keys(
        &mut self,
        log: &impl ReadableTable<u64, &'static [u8]>,
        table: &mut Table<'_, u64, &'static [u8]>,
    ) -> Result<(), StorageError> {
        let mut used = BTreeSet::new();
        for row in log.iter().map_err(db_err)? {
            let (_, row) = row.map_err(db_err)?;
            if let Some(prefix) = row.value().get(..PREFIX_LEN) {
                if prefix[0] == SEALED {
                    used.insert(number(&prefix[1..9]));
                }
            }
        }
        table.retain(|key, _| used.contains(&key)).map_err(db_err)?;
        self.keys.retain(|key, _| used.contains(key));
        Ok(())
    }
}
