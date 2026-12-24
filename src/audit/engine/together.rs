use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::oneshot;

use crate::audit::error::AuditError;
use crate::audit::keys;
use crate::audit::types::{AuditEvent, CreateAuditEvent};
use crate::cluster::{AuditedWrite, InTime};
use crate::core::{LockUnpoisoned, RealmId};
use crate::storage::{
    is_ending_access, with_ending_access, Precondition, RowWrite, StorageError, WriteTrace,
};

use super::append::{ForwardedEvent, Row, MAX_HEAD_CHANGES};
use super::{lock_off_worker, ChainHead, EmbeddedAuditEngine};

const MAX_EVENTS_PER_ENTRY: usize = 512;

pub(super) const PEER_WRITERS: usize = 64;

const MAX_BYTES_PER_ENTRY: usize = 1024 * 1024;

const EVENT_OVERHEAD: usize = 512;

const ITEM_OVERHEAD: usize = 64;

#[derive(Debug)]
enum Answer {
    Written(AuditEvent),
    Refused,
    TooLate,
    Alone,
    NoRealm,
    Failed(StorageError),
}

enum Message {
    Answered(Answer),
    YourTurn(Turn),
}

struct Waiting {
    bytes: usize,
    request: CreateAuditEvent,
    conditions: Vec<Precondition>,
    puts: Vec<Row>,
    deletes: Vec<Vec<u8>>,
    ends_access: bool,
    in_time: Option<InTime>,
    reply: Option<oneshot::Sender<Message>>,
}

#[derive(Default)]
struct QueueState {
    writing: bool,
    waiting: Vec<Waiting>,
}

#[derive(Default)]
pub(super) struct ChainQueue(Mutex<QueueState>);

impl ChainQueue {
    fn state(&self) -> MutexGuard<'_, QueueState> {
        self.0.lock_unpoisoned()
    }

    fn join(self: &Arc<Self>, mut write: Waiting) -> oneshot::Receiver<Message> {
        let (reply, answer) = oneshot::channel();
        write.bytes = entry_bytes(&write);
        write.reply = Some(reply);
        let mut state = self.state();
        state.waiting.push(write);
        if !state.writing {
            state.writing = true;
            drop(state);
            drop(Turn(Some(Arc::clone(self))));
        }
        answer
    }
}

fn entry_bytes(write: &Waiting) -> usize {
    let puts = write.puts.iter().map(|(k, v)| k.len() + v.len());
    let deletes = write.deletes.iter().map(Vec::len);
    let read = write.conditions.iter();
    let read = read.map(|c| c.key.len() + c.expected.as_ref().map_or(0, Vec::len));
    let event = ForwardedEvent::of(&write.request).map_or(0, |event| event.bytes());
    EVENT_OVERHEAD
        + event
        + puts
            .chain(deletes)
            .chain(read)
            .map(|len| len + ITEM_OVERHEAD)
            .sum::<usize>()
}

impl Waiting {
    fn rows(&self) -> RowWrite<'_> {
        RowWrite {
            conditions: &self.conditions,
            puts: &self.puts,
            deletes: &self.deletes,
        }
    }

    fn touched(&self) -> impl Iterator<Item = &[u8]> {
        let puts = self.puts.iter().map(|(key, _)| key.as_slice());
        puts.chain(self.deletes.iter().map(Vec::as_slice))
    }

    fn too_late(&self) -> bool {
        self.in_time.as_ref().is_some_and(|in_time| !in_time())
    }
}

struct Turn(Option<Arc<ChainQueue>>);

impl Turn {
    fn take_batch(&self) -> Vec<Waiting> {
        let Some(queue) = &self.0 else {
            return Vec::new();
        };
        let mut state = queue.state();
        let mut bytes = 0;
        let fits = state
            .waiting
            .iter()
            .take(MAX_EVENTS_PER_ENTRY)
            .take_while(|write| {
                bytes += write.bytes;
                bytes <= MAX_BYTES_PER_ENTRY
            })
            .count()
            .max(1)
            .min(state.waiting.len());
        state.waiting.drain(..fits).collect()
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let Some(queue) = self.0.take() else { return };
        loop {
            let next = {
                let mut state = queue.state();
                state
                    .waiting
                    .retain(|write| write.reply.as_ref().is_some_and(|reply| !reply.is_closed()));
                let next = state
                    .waiting
                    .first_mut()
                    .and_then(|first| first.reply.take());
                state.writing = next.is_some();
                next
            };
            let Some(next) = next else { return };
            match next.send(Message::YourTurn(Turn(Some(Arc::clone(&queue))))) {
                Ok(()) => return,
                Err(Message::YourTurn(mut unused)) => unused.0 = None,
                Err(Message::Answered(_)) => {}
            }
        }
    }
}

impl EmbeddedAuditEngine {
    pub(super) fn append_together(
        &self,
        request: &CreateAuditEvent,
        rows: RowWrite<'_>,
    ) -> Result<AuditEvent, AuditError> {
        let waiting = self.wait_for_turn(request, rows, is_ending_access(), None);
        let answer = match tokio::task::block_in_place(|| waiting.blocking_recv()) {
            Ok(Message::Answered(answer)) => answer,
            Ok(Message::YourTurn(turn)) => {
                WriteTrace::default().during(|| self.write_waiting(turn, &request.realm_id))
            }
            Err(_) => Answer::Failed(writer_stopped()),
        };
        self.finish(seen_by_its_caller(answer), request, rows, None)
    }

    pub(super) async fn append_together_async(
        self: Arc<Self>,
        request: CreateAuditEvent,
        write: AuditedWrite,
        in_time: InTime,
    ) -> Result<AuditEvent, AuditError> {
        let waiting = self.wait_for_turn(
            &request,
            write.rows(),
            write.ends_access,
            Some(in_time.clone()),
        );
        let message = match waiting.await {
            Ok(Message::Answered(Answer::Written(event))) => return Ok(event),
            Ok(Message::Answered(Answer::Refused)) => return Err(AuditError::WriteRefused),
            Ok(Message::Answered(Answer::TooLate)) => return Err(AuditError::TooLate),
            Ok(Message::Answered(Answer::NoRealm)) => return Err(AuditError::UnknownRealm),
            Ok(Message::Answered(Answer::Failed(e))) => return Err(AuditError::from(e)),
            Ok(message) => message,
            Err(_) => return Err(AuditError::from(writer_stopped())),
        };
        let _one_of_few = self.peer_writers.acquire().await;
        let engine = Arc::clone(&self);
        tokio::task::spawn_blocking(move || {
            let answer = match message {
                Message::Answered(answer) => answer,
                Message::YourTurn(turn) => engine.write_waiting(turn, &request.realm_id),
            };
            with_ending_access(write.ends_access, || {
                engine.finish(answer, &request, write.rows(), Some(&in_time))
            })
        })
        .await
        .unwrap_or_else(|_| Err(AuditError::from(writer_stopped())))
    }

    fn wait_for_turn(
        &self,
        request: &CreateAuditEvent,
        rows: RowWrite<'_>,
        ends_access: bool,
        in_time: Option<InTime>,
    ) -> oneshot::Receiver<Message> {
        let queue = {
            let mut queues = self.chain_queues.lock_unpoisoned();
            queues.retain(|_, queue| Arc::strong_count(queue) > 1);
            Arc::clone(queues.entry(request.realm_id.clone()).or_default())
        };
        queue.join(Waiting {
            bytes: 0,
            request: request.clone(),
            conditions: rows.conditions.to_vec(),
            puts: rows.puts.to_vec(),
            deletes: rows.deletes.to_vec(),
            ends_access,
            in_time,
            reply: None,
        })
    }

    fn finish(
        &self,
        answer: Answer,
        request: &CreateAuditEvent,
        rows: RowWrite<'_>,
        in_time: Option<&InTime>,
    ) -> Result<AuditEvent, AuditError> {
        match answer {
            Answer::Written(event) => Ok(event),
            Answer::Refused => Err(AuditError::WriteRefused),
            Answer::TooLate => Err(AuditError::TooLate),
            Answer::NoRealm => Err(AuditError::UnknownRealm),
            Answer::Failed(e) => Err(AuditError::from(e)),
            Answer::Alone => self.settle(self.append_here(request, rows, in_time)?),
        }
    }

    fn write_waiting(&self, turn: Turn, realm_id: &RealmId) -> Answer {
        let batch = turn.take_batch();
        let ends_access = batch.iter().all(|write| write.ends_access);
        let answers = with_ending_access(ends_access, || self.write_together(realm_id, &batch));
        drop(turn);
        let mut own = Answer::Alone;
        for (write, answer) in batch.into_iter().zip(answers) {
            match write.reply {
                Some(reply) => drop(reply.send(Message::Answered(answer))),
                None => own = answer,
            }
        }
        own
    }

    fn write_together(&self, realm_id: &RealmId, batch: &[Waiting]) -> Vec<Answer> {
        let all_alone = || batch.iter().map(|_| Answer::Alone).collect();
        match self.takes_events_of(realm_id) {
            Ok(true) => {}
            Ok(false) => return batch.iter().map(|_| Answer::NoRealm).collect(),
            Err(e) => {
                let e = e.into_storage();
                return batch.iter().map(|_| Answer::Failed(copy_of(&e))).collect();
            }
        }
        if let [only] = batch {
            let written = self
                .append_here(&only.request, only.rows(), only.in_time.as_ref())
                .and_then(|pending| self.settle(pending));
            return match written {
                Ok(event) => vec![Answer::Written(event)],
                Err(AuditError::WriteRefused) => vec![Answer::Refused],
                Err(AuditError::TooLate) => vec![Answer::TooLate],
                Err(AuditError::Storage(e)) => {
                    vec![Answer::Failed(AuditError::Storage(e).into_storage())]
                }
                Err(_) => all_alone(),
            };
        }
        let chain_lock = self.realm_chain_lock(realm_id);
        let mut cached = lock_off_worker(&chain_lock);
        match self.chain_batch(realm_id, batch, &mut cached) {
            Ok(answers) => answers,
            Err(AuditError::Storage(e)) => {
                let e = AuditError::Storage(e).into_storage();
                let no_leader = crate::cluster::is_not_leader(&e);
                let disk_full = matches!(e, StorageError::DiskFull);
                let answer = |write: &Waiting| match write.in_time {
                    _ if disk_full => Answer::Alone,
                    None if no_leader => Answer::Alone,
                    _ => Answer::Failed(copy_of(&e)),
                };
                batch.iter().map(answer).collect()
            }
            Err(_) => all_alone(),
        }
    }

    fn chain_batch(
        &self,
        realm_id: &RealmId,
        batch: &[Waiting],
        cached: &mut Option<ChainHead>,
    ) -> Result<Vec<Answer>, AuditError> {
        let hmac_key = self.get_realm_hmac_key(realm_id)?;
        for _ in 0..MAX_HEAD_CHANGES {
            let (mut head, unchanged) = self.head_to_extend(realm_id, &hmac_key, cached.take())?;
            let mut conditions = vec![unchanged];
            let mut puts = Vec::new();
            let mut deletes = Vec::new();
            let mut written = HashSet::new();
            let mut limits: Vec<InTime> = Vec::new();
            let mut answers = Vec::with_capacity(batch.len());
            for write in batch {
                if write.too_late() {
                    answers.push(Answer::TooLate);
                    continue;
                }
                if !self.joins(realm_id, write, &written)? {
                    answers.push(Answer::Alone);
                    continue;
                }
                let staged = self.stage(&write.request, &hmac_key, &head)?;
                head = staged.head;
                conditions.extend_from_slice(&write.conditions);
                puts.extend_from_slice(&write.puts);
                deletes.extend_from_slice(&write.deletes);
                limits.extend(write.in_time.clone());
                puts.extend(staged.event_rows);
                written.extend(write.touched());
                answers.push(Answer::Written(staged.event));
            }
            if puts.is_empty() {
                return Ok(answers);
            }
            puts.push((keys::chain_head_key(), Self::head_bytes(&head)?));
            let all_in_time: Option<InTime> = (!limits.is_empty())
                .then(|| -> InTime { Arc::new(move || limits.iter().all(|in_time| in_time())) });
            let rows = RowWrite {
                conditions: &conditions,
                puts: &puts,
                deletes: &deletes,
            };
            let enqueued = match self.enqueue_in_time(realm_id, rows, all_in_time.as_ref()) {
                Err(AuditError::TooLate) => continue,
                enqueued => enqueued?,
            };
            if let Some(handle) = enqueued {
                self.storage.await_batch_durable(handle)?;
                *cached = Some(head);
                Self::record_chain_anchor(self.storage.as_ref(), realm_id);
                return Ok(answers);
            }
        }
        Err(AuditError::chain_busy())
    }

    fn joins(
        &self,
        realm_id: &RealmId,
        write: &Waiting,
        written: &HashSet<&[u8]>,
    ) -> Result<bool, AuditError> {
        let read = write.conditions.iter().map(|c| c.key.as_slice());
        if write.touched().chain(read).any(|key| written.contains(key)) {
            return Ok(false);
        }
        for condition in &write.conditions {
            let stored = self.storage.get(realm_id, &condition.key)?;
            if !condition.holds(stored.as_deref()) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

fn seen_by_its_caller(answer: Answer) -> Answer {
    match answer {
        Answer::Written(event) => {
            WriteTrace::note_write();
            Answer::Written(event)
        }
        Answer::Failed(e @ StorageError::ClusterWriteOutcomeUnknown { .. }) => {
            WriteTrace::note_write();
            Answer::Failed(e)
        }
        Answer::Failed(StorageError::ClusterUnavailable { cause, reason }) => {
            Answer::Failed(WriteTrace::unavailable(cause, reason))
        }
        answer => answer,
    }
}

pub(super) fn writer_stopped() -> StorageError {
    StorageError::ClusterWriteOutcomeUnknown {
        reason: "the writer of the audit chain stopped".to_string(),
    }
}

fn copy_of(e: &StorageError) -> StorageError {
    match e {
        StorageError::ClusterUnavailable { cause, reason } => StorageError::ClusterUnavailable {
            cause: *cause,
            reason: reason.clone(),
        },
        StorageError::ClusterWriteOutcomeUnknown { reason } => {
            StorageError::ClusterWriteOutcomeUnknown {
                reason: reason.clone(),
            }
        }
        StorageError::DiskFull => StorageError::DiskFull,
        e => StorageError::Io(std::io::Error::other(e.to_string())),
    }
}

#[cfg(test)]
mod tests;
