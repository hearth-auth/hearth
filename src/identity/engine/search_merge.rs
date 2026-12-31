use crate::core::LockUnpoisoned;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;

use crate::core::{RealmId, UserId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::search_index::{self as si, PostingBlock, Trigram};
use crate::storage::{Precondition, StorageEngine, StorageError};

use super::EmbeddedIdentityEngine;

type BlockChange = (u16, bool);

type Row = (Vec<u8>, Option<Vec<u8>>);

const GENERATION_ROW: usize = si::GENERATION_KEY.len() + 8;

struct IndexWriter<'a> {
    storage: &'a dyn StorageEngine,
    realm_id: &'a RealmId,
    generation: Option<Vec<u8>>,
    rows: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    size: usize,
}

impl<'a> IndexWriter<'a> {
    fn begin(storage: &'a dyn StorageEngine, realm_id: &'a RealmId) -> Result<Self, StorageError> {
        Ok(Self {
            storage,
            realm_id,
            generation: storage.get(realm_id, si::GENERATION_KEY)?,
            rows: BTreeMap::new(),
            size: GENERATION_ROW,
        })
    }

    fn add(&mut self, together: Vec<Row>) -> Result<bool, StorageError> {
        let size: usize = together
            .iter()
            .map(|(key, value)| key.len() + value.as_ref().map_or(0, Vec::len))
            .sum();
        if self.size + size > si::MAX_WRITE_BYTES && !self.flush()? {
            return Ok(false);
        }
        self.size += size;
        self.rows.extend(together);
        Ok(true)
    }

    fn flush(&mut self) -> Result<bool, StorageError> {
        if self.rows.is_empty() {
            return Ok(true);
        }
        let next = si::next_generation(self.generation.as_deref());
        let mut puts = vec![(si::GENERATION_KEY.to_vec(), next.clone())];
        let mut deletes = Vec::new();
        for (key, value) in std::mem::take(&mut self.rows) {
            match value {
                Some(value) => puts.push((key, value)),
                None => deletes.push(key),
            }
        }
        self.size = GENERATION_ROW;
        let unchanged = Precondition {
            key: si::GENERATION_KEY.to_vec(),
            expected: self.generation.replace(next),
        };
        self.storage
            .write_batch_if(self.realm_id, &[unchanged], &puts, &deletes)
    }
}

#[derive(Default)]
struct MergePlan {
    registered: Vec<Vec<Row>>,
    blocks: BTreeMap<(Trigram, u64), Vec<BlockChange>>,
    settled: Vec<Vec<Row>>,
}

impl EmbeddedIdentityEngine {
    pub(crate) fn merge_search_outbox(
        &self,
        realm_id: &RealmId,
        max_entries: usize,
    ) -> Result<usize, IdentityError> {
        let mut cursors = self.search_merge_lock.lock_unpoisoned();
        let mut writer = IndexWriter::begin(&*self.storage, realm_id).map_err(Self::storage_err)?;

        let cursor = cursors.get(realm_id).map(Vec::as_slice);
        let outbox = self.read_outbox(realm_id, cursor, max_entries.max(1))?;
        let Some(last) = outbox.last().cloned() else {
            cursors.remove(realm_id);
            return Ok(0);
        };
        let merged = outbox.len();

        let plan = self.plan_search_merge(realm_id, outbox)?;
        let blocks = self.changed_blocks(realm_id, plan.blocks)?;
        let steps = plan
            .registered
            .into_iter()
            .chain(blocks)
            .chain(plan.settled);
        for together in steps {
            if !writer.add(together).map_err(Self::storage_err)? {
                return Ok(0);
            }
        }
        if !writer.flush().map_err(Self::storage_err)? {
            return Ok(0);
        }
        if merged < max_entries {
            cursors.remove(realm_id);
        } else {
            cursors.insert(realm_id.clone(), last);
        }
        Ok(merged)
    }

    fn plan_search_merge(
        &self,
        realm_id: &RealmId,
        outbox: Vec<Vec<u8>>,
    ) -> Result<MergePlan, IdentityError> {
        let mut entries: BTreeMap<Option<UserId>, Vec<Row>> = BTreeMap::new();
        for key in outbox {
            let user = si::outbox_user(&key);
            entries.entry(user).or_default().push((key, None));
        }

        let start_docid = self.read_next_docid(realm_id)?;
        let mut next_docid = start_docid;
        let mut plan = MergePlan::default();
        for (user_id, mut settled) in entries {
            if let Some(user_id) = user_id {
                self.plan_user(realm_id, &user_id, &mut next_docid, &mut plan, &mut settled)?;
            }
            plan.settled.push(settled);
        }
        if next_docid != start_docid {
            let seq = (
                si::SEQ_KEY.to_vec(),
                Some(next_docid.to_be_bytes().to_vec()),
            );
            plan.registered.insert(0, vec![seq]);
        }
        Ok(plan)
    }

    fn plan_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        next_docid: &mut u64,
        plan: &mut MergePlan,
        settled: &mut Vec<Row>,
    ) -> Result<(), IdentityError> {
        let record = self
            .storage
            .get(realm_id, &keys::encode_user_id(user_id))
            .map_err(Self::storage_err)?
            .map(|bytes| Self::deserialize_user(&bytes))
            .transpose()?;
        let forward_key = si::forward_key(user_id);
        let forward = self
            .storage
            .get(realm_id, &forward_key)
            .map_err(Self::storage_err)?
            .and_then(|bytes| si::decode_forward(&bytes));
        if record.is_none() && forward.is_none() {
            return Ok(());
        }
        let wanted = record.as_ref().map(si::user_trigrams).unwrap_or_default();

        let is_new = forward.is_none();
        let (docid, noted) = forward.unwrap_or_else(|| {
            let docid = *next_docid;
            *next_docid += 1;
            (docid, BTreeSet::new())
        });
        let all: BTreeSet<Trigram> = noted.union(&wanted).copied().collect();
        if is_new || all != noted {
            let mut registered = vec![(forward_key.clone(), Some(si::encode_forward(docid, &all)))];
            if is_new {
                let id = user_id.as_uuid().as_bytes().to_vec();
                registered.push((si::doc_key(docid), Some(id)));
            }
            plan.registered.push(registered);
        }

        let (offset, bucket) = (si::offset_of(docid), si::bucket_of(docid));
        for t in &all {
            let change = (offset, wanted.contains(t));
            plan.blocks.entry((*t, bucket)).or_default().push(change);
        }

        if record.is_none() {
            settled.push((forward_key, None));
            settled.push((si::doc_key(docid), None));
        } else if wanted != all {
            settled.push((forward_key, Some(si::encode_forward(docid, &wanted))));
        }
        Ok(())
    }

    fn changed_blocks(
        &self,
        realm_id: &RealmId,
        blocks: BTreeMap<(Trigram, u64), Vec<BlockChange>>,
    ) -> Result<Vec<Vec<Row>>, IdentityError> {
        let mut rows = Vec::new();
        for ((trigram, bucket), changes) in blocks {
            let key = si::posting_key(&trigram, si::first_docid_of(bucket));
            let mut block = self
                .storage
                .get(realm_id, &key)
                .map_err(Self::storage_err)?
                .map_or_else(PostingBlock::default, |bytes| {
                    PostingBlock::decode(&bytes).unwrap_or_else(|| {
                        tracing::warn!("search index: an unreadable posting block is rebuilt");
                        PostingBlock::default()
                    })
                });
            let mut changed = false;
            for (offset, add) in changes {
                changed |= if add {
                    block.insert(offset)
                } else {
                    block.remove(offset)
                };
            }
            if changed {
                let value = (!block.is_empty()).then(|| block.encode());
                rows.push(vec![(key, value)]);
            }
        }
        Ok(rows)
    }

    fn read_outbox(
        &self,
        realm_id: &RealmId,
        cursor: Option<&[u8]>,
        max: usize,
    ) -> Result<Vec<Vec<u8>>, IdentityError> {
        let end = keys::prefix_end(si::OUTBOX_PREFIX);
        let start = cursor.unwrap_or(si::OUTBOX_PREFIX);
        let mut out = Vec::new();
        self.visit_outbox(realm_id, start, &end, max, &mut out)?;
        if let Some(cursor) = cursor {
            if out.len() < max {
                self.visit_outbox(realm_id, si::OUTBOX_PREFIX, cursor, max, &mut out)?;
            }
        }
        Ok(out)
    }

    fn visit_outbox(
        &self,
        realm_id: &RealmId,
        start: &[u8],
        end: &[u8],
        max: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), IdentityError> {
        self.storage
            .visit_keys(realm_id, start, end, &mut |key| {
                out.push(key.to_vec());
                if out.len() >= max {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })
            .map_err(Self::storage_err)
    }

    fn read_next_docid(&self, realm_id: &RealmId) -> Result<u64, IdentityError> {
        let bytes = self
            .storage
            .get(realm_id, si::SEQ_KEY)
            .map_err(Self::storage_err)?;
        Ok(bytes
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, u64::from_be_bytes))
    }
}
