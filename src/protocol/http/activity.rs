use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use hyper::body::{Buf, Frame, SizeHint};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::conn_guard::LastAnswer;

pub(super) struct Activity {
    opened: Instant,
    last_nanos: AtomicU64,
    ready: AtomicBool,
    receiving_head: AtomicBool,
    make_room: Notify,
    begun: AtomicUsize,
    unfinished: AtomicUsize,
    at_work: AtomicUsize,
}

impl Default for Activity {
    fn default() -> Self {
        Self {
            opened: Instant::now(),
            last_nanos: AtomicU64::new(0),
            ready: AtomicBool::new(false),
            receiving_head: AtomicBool::new(false),
            make_room: Notify::new(),
            begun: AtomicUsize::new(0),
            unfinished: AtomicUsize::new(0),
            at_work: AtomicUsize::new(0),
        }
    }
}

impl Activity {
    pub(super) fn touch(&self) {
        self.last_nanos.store(self.now_nanos(), Ordering::SeqCst);
    }

    pub(super) fn set_ready(&self) {
        self.ready.store(true, Ordering::SeqCst);
    }

    pub(super) fn set_receiving_head(&self, receiving: bool) {
        self.receiving_head.store(receiving, Ordering::SeqCst);
    }

    pub(super) fn idle_since(&self) -> Option<Instant> {
        let idle = self.ready.load(Ordering::SeqCst)
            && !self.receiving_head.load(Ordering::SeqCst)
            && !self.has_unfinished();
        idle.then(|| self.last())
    }

    pub(super) fn ask_to_make_room(&self) {
        self.make_room.notify_one();
    }

    pub(super) async fn asked_to_make_room(&self) {
        self.make_room.notified().await;
    }

    fn last(&self) -> Instant {
        self.opened + Duration::from_nanos(self.last_nanos.load(Ordering::SeqCst))
    }

    pub(super) fn begun(&self) -> usize {
        self.begun.load(Ordering::SeqCst)
    }

    pub(super) fn has_unfinished(&self) -> bool {
        self.unfinished.load(Ordering::SeqCst) > 0
    }

    fn now_nanos(&self) -> u64 {
        u64::try_from(self.opened.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn quiet_for(&self) -> Duration {
        if self.at_work.load(Ordering::SeqCst) > 0 {
            return Duration::ZERO;
        }
        self.last().elapsed()
    }
}

pub(super) enum Quiet {
    Idle,
    ClientStalled(Duration),
}

impl LastAnswer {
    pub(super) async fn quiet(&self, idle: Duration, stalled: Duration) -> Quiet {
        loop {
            let unfinished = self.activity.has_unfinished();
            let limit = if unfinished {
                self.write_limit(stalled)
            } else {
                idle
            };
            let quiet = self.activity.quiet_for();
            if quiet >= limit {
                return if unfinished {
                    Quiet::ClientStalled(limit)
                } else {
                    Quiet::Idle
                };
            }
            tokio::time::sleep(limit.saturating_sub(quiet).min(idle).min(stalled)).await;
        }
    }
}

struct Unfinished(Arc<LastAnswer>);

impl Drop for Unfinished {
    fn drop(&mut self) {
        self.0.activity.unfinished.fetch_sub(1, Ordering::SeqCst);
        self.0.activity.touch();
    }
}

struct AtWork {
    request: Arc<Unfinished>,
    ours: bool,
}

impl AtWork {
    fn set(&mut self, ours: bool) {
        let activity = &self.request.0.activity;
        if ours && !self.ours {
            activity.at_work.fetch_add(1, Ordering::SeqCst);
        }
        activity.touch();
        if self.ours && !ours {
            activity.at_work.fetch_sub(1, Ordering::SeqCst);
        }
        self.ours = ours;
    }
}

impl Drop for AtWork {
    fn drop(&mut self) {
        self.set(false);
    }
}

pub(super) struct Request(AtWork);

impl Request {
    pub(super) fn begin(answer: &Arc<LastAnswer>) -> Self {
        answer.activity.begun.fetch_add(1, Ordering::SeqCst);
        answer.activity.unfinished.fetch_add(1, Ordering::SeqCst);
        answer.activity.set_receiving_head(false);
        let mut at_work = AtWork {
            request: Arc::new(Unfinished(Arc::clone(answer))),
            ours: false,
        };
        at_work.set(true);
        Self(at_work)
    }

    pub(super) fn answer(mut self, body: Body) -> TrackedBody {
        self.0.set(false);
        TrackedBody {
            body,
            at_work: self.0,
        }
    }
}

pub(super) struct TrackedBody {
    body: Body,
    at_work: AtWork,
}

impl hyper::body::Body for TrackedBody {
    type Data = TrackedBytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<TrackedBytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        self.at_work.set(polled.is_pending());
        let request = Arc::clone(&self.at_work.request);
        polled.map(|frame| {
            frame.map(|frame| {
                frame.map(|frame| frame.map_data(|bytes| TrackedBytes { bytes, request }))
            })
        })
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub(super) struct TrackedBytes {
    bytes: Bytes,
    request: Arc<Unfinished>,
}

impl Buf for TrackedBytes {
    fn remaining(&self) -> usize {
        self.bytes.remaining()
    }

    fn chunk(&self) -> &[u8] {
        self.bytes.chunk()
    }

    fn advance(&mut self, count: usize) {
        self.bytes.advance(count);
        self.request.0.activity.touch();
    }
}
