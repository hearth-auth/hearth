use std::sync::Mutex;

use openraft::raft::AppendEntriesRequest;
use openraft::{CommittedLeaderId, Entry, LogId};

use crate::cluster::rpc;
use crate::cluster::types::HearthRaftConfig;
use crate::cluster::wire::{self, MAX_PEER_MESSAGE_BYTES};
use crate::core::LockUnpoisoned;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryPiece {
    pub(crate) entry: LogId<u64>,
    pub(crate) entry_bytes: usize,
    pub(crate) offset: usize,
    pub(crate) data: Vec<u8>,
}

impl From<EntryPiece> for rpc::EntryPiece {
    fn from(piece: EntryPiece) -> Self {
        Self {
            term: piece.entry.leader_id.term,
            node_id: piece.entry.leader_id.node_id,
            index: piece.entry.index,
            entry_bytes: piece.entry_bytes as u64,
            offset: piece.offset as u64,
            data: piece.data,
        }
    }
}

impl From<rpc::EntryPiece> for EntryPiece {
    fn from(piece: rpc::EntryPiece) -> Self {
        Self {
            entry: LogId::new(
                CommittedLeaderId::new(piece.term, piece.node_id),
                piece.index,
            ),
            entry_bytes: usize::try_from(piece.entry_bytes).unwrap_or(usize::MAX),
            offset: usize::try_from(piece.offset).unwrap_or(usize::MAX),
            data: piece.data,
        }
    }
}

#[derive(Debug)]
pub(crate) struct OutgoingEntry {
    pub(crate) entry: LogId<u64>,
    bytes: Vec<u8>,
    held: usize,
}

impl OutgoingEntry {
    pub(crate) fn new(entry: &Entry<HearthRaftConfig>) -> Result<Self, String> {
        Ok(Self {
            entry: entry.log_id,
            bytes: wire::encode(entry)?,
            held: 0,
        })
    }

    pub(crate) fn next_piece(&self, limit: usize) -> EntryPiece {
        let last_start = self.bytes.len().saturating_sub(1);
        let offset = self.held.min(last_start);
        let end = offset.saturating_add(limit).min(self.bytes.len());
        EntryPiece {
            entry: self.entry,
            entry_bytes: self.bytes.len(),
            offset,
            data: self.bytes[offset..end].to_vec(),
        }
    }

    pub(crate) fn peer_holds(&mut self, held: u64) -> bool {
        self.held = usize::try_from(held).map_or(0, |held| held.min(self.bytes.len()));
        self.held == self.bytes.len()
    }
}

#[derive(Debug)]
struct Arriving {
    entry: LogId<u64>,
    entry_bytes: usize,
    bytes: Vec<u8>,
}

#[derive(Debug, Default)]
pub(crate) struct ArrivingEntry(Mutex<Option<Arriving>>);

impl ArrivingEntry {
    pub(crate) fn take_in(
        &self,
        piece: Option<EntryPiece>,
        rpc: &mut AppendEntriesRequest<HearthRaftConfig>,
    ) -> Result<Option<u64>, String> {
        let mut slot = self.0.lock_unpoisoned();
        let Some(piece) = piece else {
            let sent_through = rpc.entries.last().map(|e| e.log_id).or(rpc.prev_log_id);
            slot.take_if(|a| Some(a.entry) <= sent_through);
            return Ok(None);
        };
        let end = piece.offset.saturating_add(piece.data.len());
        if piece.entry_bytes > MAX_PEER_MESSAGE_BYTES || end > piece.entry_bytes {
            return Err("a piece of a log entry is out of range".to_string());
        }
        let continues = |a: &Arriving| (a.entry, a.entry_bytes) == (piece.entry, piece.entry_bytes);
        let arriving = match slot.take().filter(continues) {
            Some(arriving) => slot.insert(arriving),
            None => slot.insert(Arriving {
                entry: piece.entry,
                entry_bytes: piece.entry_bytes,
                bytes: Vec::new(),
            }),
        };
        if piece.offset <= arriving.bytes.len() && end > arriving.bytes.len() {
            arriving.bytes.truncate(piece.offset);
            arriving.bytes.extend_from_slice(&piece.data);
        }
        let held = arriving.bytes.len();
        if held == arriving.entry_bytes {
            let entry = wire::decode::<Entry<HearthRaftConfig>>(&arriving.bytes)
                .and_then(|entry| {
                    let is_it = entry.log_id == arriving.entry;
                    is_it
                        .then_some(entry)
                        .ok_or_else(|| "the pieces of a log entry make another one".to_string())
                })
                .inspect_err(|_| *slot = None)?;
            rpc.entries.push(entry);
        }
        Ok(Some(held as u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::RaftCommand;
    use crate::core::RealmId;
    use openraft::{EntryPayload, Vote};

    fn large_entry(index: u64, size: usize) -> Entry<HearthRaftConfig> {
        Entry {
            log_id: LogId::new(CommittedLeaderId::new(3, 1), index),
            payload: EntryPayload::Normal(RaftCommand::Put {
                leader_timestamp: 0,
                realm: RealmId::new(uuid::Uuid::nil()),
                key: b"large".to_vec(),
                value: (0..=250).cycle().take(size).collect(),
            }),
        }
    }

    fn heartbeat() -> AppendEntriesRequest<HearthRaftConfig> {
        AppendEntriesRequest {
            vote: Vote::new_committed(3, 1),
            prev_log_id: None,
            entries: Vec::new(),
            leader_commit: None,
        }
    }

    fn arrived(at: &ArrivingEntry, piece: EntryPiece) -> (u64, Vec<Entry<HearthRaftConfig>>) {
        let mut rpc = heartbeat();
        let held = at.take_in(Some(piece), &mut rpc).unwrap().unwrap();
        (held, rpc.entries)
    }

    #[test]
    fn an_entry_sent_in_pieces_arrives_whole_with_the_last_piece() {
        let entry = large_entry(7, 1_000);
        let mut out = OutgoingEntry::new(&entry).unwrap();
        let at = ArrivingEntry::default();
        let mut calls = 0;
        loop {
            calls += 1;
            let (held, entries) = arrived(&at, out.next_piece(300));
            if out.peer_holds(held) {
                assert_eq!(wire::encode(&entries), wire::encode(&[&entry]));
                break;
            }
            assert!(entries.is_empty(), "no part of an entry reaches the log");
        }
        assert_eq!(calls, 4);
    }

    #[test]
    fn a_piece_whose_answer_was_lost_is_sent_again_without_harm() {
        let entry = large_entry(7, 1_000);
        let mut out = OutgoingEntry::new(&entry).unwrap();
        let at = ArrivingEntry::default();
        arrived(&at, out.next_piece(400));
        let (held, _) = arrived(&at, out.next_piece(100));
        assert_eq!(held, 400, "a smaller second try does not take bytes away");
        out.peer_holds(held);
        let last = out.next_piece(5_000);
        for _ in 0..2 {
            let (held, entries) = arrived(&at, last.clone());
            assert_eq!(held, last.entry_bytes as u64);
            assert_eq!(wire::encode(&entries), wire::encode(&[&entry]));
        }
    }

    #[test]
    fn a_node_that_lost_the_first_pieces_asks_for_them_again() {
        let entry = large_entry(7, 1_000);
        let mut out = OutgoingEntry::new(&entry).unwrap();
        out.peer_holds(300);
        let at = ArrivingEntry::default();
        let (held, _) = arrived(&at, out.next_piece(300));
        assert_eq!(held, 0);
        assert!(!out.peer_holds(held));
        assert_eq!(out.next_piece(300).offset, 0);
    }

    #[test]
    fn pieces_of_two_entries_are_not_mixed_and_go_when_the_log_is_past_them() {
        let (first, second) = (large_entry(7, 1_000), large_entry(8, 1_000));
        let out = OutgoingEntry::new(&first).unwrap();
        let mut other = OutgoingEntry::new(&second).unwrap();
        let at = ArrivingEntry::default();
        arrived(&at, out.next_piece(300));
        other.peer_holds(300);
        assert_eq!(arrived(&at, other.next_piece(300)).0, 0);

        arrived(&at, out.next_piece(300));
        let holds_pieces = |sent_through| {
            let mut rpc = heartbeat();
            rpc.prev_log_id = sent_through;
            assert_eq!(at.take_in(None, &mut rpc), Ok(None));
            at.0.lock().unwrap().is_some()
        };
        assert!(holds_pieces(None), "a heartbeat in between keeps them");
        assert!(!holds_pieces(Some(first.log_id)));
    }

    #[test]
    fn a_piece_that_does_not_fit_its_entry_is_refused() {
        let out = OutgoingEntry::new(&large_entry(7, 1_000)).unwrap();
        let at = ArrivingEntry::default();
        let good = out.next_piece(300);
        for bad in [
            EntryPiece {
                entry_bytes: 299,
                ..good.clone()
            },
            EntryPiece {
                entry_bytes: usize::MAX,
                ..good.clone()
            },
            EntryPiece {
                offset: usize::MAX,
                ..good.clone()
            },
        ] {
            assert!(at
                .take_in(Some(bad), &mut heartbeat())
                .unwrap_err()
                .contains("out of range"));
        }
        let mut wrong_name = out.next_piece(5_000);
        wrong_name.entry.index = 9;
        let refused = at.take_in(Some(wrong_name), &mut heartbeat());
        assert!(refused.unwrap_err().contains("make another one"));
    }
}
