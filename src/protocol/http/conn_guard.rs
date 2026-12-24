use crate::core::LockUnpoisoned;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::MatchedPath;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};

use super::activity::Activity;
use crate::core::TrustedProxies;

const LARGE_ANSWER_FACTOR: u32 = 10;

const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(60);

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub(crate) struct PerIpLimiter {
    max: usize,
    exempt: TrustedProxies,
    addresses: Mutex<HashMap<IpAddr, Address>>,
}

#[derive(Default)]
struct Address {
    open: Vec<Arc<LastAnswer>>,
    making_room: usize,
    refused: u64,
    refusal_logged: Option<Instant>,
}

impl Address {
    fn is_unused(&self) -> bool {
        self.open.is_empty() && self.making_room == 0 && !self.logged_lately()
    }

    fn logged_lately(&self) -> bool {
        self.refusal_logged
            .is_some_and(|at| at.elapsed() < REFUSAL_LOG_INTERVAL)
    }

    fn refusals_to_log(&mut self) -> Option<u64> {
        self.refused += 1;
        if self.logged_lately() {
            return None;
        }
        self.refusal_logged = Some(Instant::now());
        Some(std::mem::take(&mut self.refused))
    }

    fn make_room(&mut self, max: usize) -> bool {
        if self.making_room >= max.div_ceil(4) {
            return false;
        }
        let longest_idle = self
            .open
            .iter()
            .enumerate()
            .filter_map(|(at, answer)| Some((answer.activity.idle_since()?, at)))
            .min();
        let Some((_, at)) = longest_idle else {
            return false;
        };
        self.open.remove(at).activity.ask_to_make_room();
        self.making_room += 1;
        true
    }
}

impl PerIpLimiter {
    pub(crate) fn new(max: u32, exempt: TrustedProxies) -> Arc<Self> {
        Arc::new(Self {
            max: usize::try_from(max).unwrap_or(usize::MAX),
            exempt,
            addresses: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn try_acquire(self: &Arc<Self>, peer: IpAddr) -> Option<PerIpGuard> {
        let peer = peer.to_canonical();
        let answer = Arc::<LastAnswer>::default();
        if self.max == 0 || self.exempt.contains(peer) {
            return Some(PerIpGuard {
                owner: None,
                bucket: peer,
                answer,
            });
        }
        let bucket = bucket_of(peer);
        let mut addresses = self.addresses.lock_unpoisoned();
        let address = addresses.entry(bucket).or_default();
        if address.open.len() >= self.max && !address.make_room(self.max) {
            self.refuse(&mut addresses, bucket);
            return None;
        }
        address.open.push(Arc::clone(&answer));
        Some(PerIpGuard {
            owner: Some(Arc::clone(self)),
            bucket,
            answer,
        })
    }

    fn refuse(&self, addresses: &mut HashMap<IpAddr, Address>, bucket: IpAddr) {
        crate::metrics::metrics()
            .connections_refused_per_ip_total
            .inc();
        let Some(address) = addresses.get_mut(&bucket) else {
            return;
        };
        let Some(refused) = address.refusals_to_log() else {
            return;
        };
        tracing::warn!(
            address = %bucket,
            refused,
            limit = self.max,
            "refusing connections: operational.max_connections_per_ip reached and none is idle"
        );
        addresses.retain(|_, address| !address.is_unused());
    }

    #[cfg(test)]
    fn count(&self, peer: IpAddr) -> usize {
        let addresses = self.addresses.lock_unpoisoned();
        addresses
            .get(&bucket_of(peer.to_canonical()))
            .map_or(0, |address| address.open.len() + address.making_room)
    }
}

fn bucket_of(peer: IpAddr) -> IpAddr {
    crate::protocol::client_info::rate_limit_key(peer)
}

pub(crate) struct PerIpGuard {
    owner: Option<Arc<PerIpLimiter>>,
    bucket: IpAddr,
    answer: Arc<LastAnswer>,
}

impl PerIpGuard {
    pub(super) fn answer(&self) -> Arc<LastAnswer> {
        Arc::clone(&self.answer)
    }
}

impl Drop for PerIpGuard {
    fn drop(&mut self) {
        let Some(owner) = self.owner.take() else {
            return;
        };
        let mut addresses = owner.addresses.lock_unpoisoned();
        let Some(address) = addresses.get_mut(&self.bucket) else {
            return;
        };
        let at = address
            .open
            .iter()
            .position(|open| Arc::ptr_eq(open, &self.answer));
        if let Some(at) = at {
            address.open.remove(at);
        } else {
            address.making_room = address.making_room.saturating_sub(1);
        }
        if address.is_unused() {
            addresses.remove(&self.bucket);
        }
    }
}

#[derive(Default)]
pub(crate) struct LastAnswer {
    route: Mutex<Option<MatchedPath>>,
    bytes_sent: AtomicUsize,
    slow_reader: AtomicBool,
    pub(super) activity: Activity,
}

impl LastAnswer {
    pub(super) fn begin(&self, route: Option<MatchedPath>) {
        *self.route.lock_unpoisoned() = route;
        self.bytes_sent.store(0, Ordering::Relaxed);
    }

    pub(super) fn allow_slow_reader(&self) {
        self.slow_reader.store(true, Ordering::Relaxed);
    }

    pub(super) fn write_limit(&self, limit: Duration) -> Duration {
        if self.slow_reader.load(Ordering::Relaxed) {
            limit * LARGE_ANSWER_FACTOR
        } else {
            limit
        }
    }

    pub(super) fn log_cut(&self, limit: Duration) {
        let route = self.route.lock_unpoisoned();
        tracing::warn!(
            route = route.as_ref().map_or("unknown", MatchedPath::as_str),
            bytes_sent = self.bytes_sent.load(Ordering::Relaxed),
            limit_secs = limit.as_secs(),
            "connection closed: the client took no response bytes"
        );
    }
}

enum Protocol {
    Unknown { matched: usize },
    Http1 { begun: usize },
    Http2,
}

pub(crate) struct ClientDeadlines<IO> {
    io: IO,
    protocol: Protocol,
    head_budget: Duration,
    deadline: Option<Pin<Box<Sleep>>>,
    write_budget: Duration,
    write_deadline: Option<Pin<Box<Sleep>>>,
    answer: Arc<LastAnswer>,
}

impl<IO> ClientDeadlines<IO> {
    pub(crate) fn new(
        io: IO,
        head_budget: Duration,
        write_budget: Duration,
        answer: Arc<LastAnswer>,
    ) -> Self {
        Self {
            io,
            protocol: Protocol::Unknown { matched: 0 },
            head_budget,
            deadline: Some(Box::pin(tokio::time::sleep(head_budget))),
            write_budget,
            write_deadline: None,
            answer,
        }
    }

    fn count(&self, written: &Poll<io::Result<usize>>) {
        if let Poll::Ready(Ok(bytes)) = written {
            self.answer.bytes_sent.fetch_add(*bytes, Ordering::Relaxed);
        }
    }

    fn limit_write<T>(
        &mut self,
        cx: &mut Context<'_>,
        written: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if written.is_ready() {
            self.write_deadline = None;
            return written;
        }
        let budget = self.answer.write_limit(self.write_budget);
        let deadline = self
            .write_deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(budget)));
        if deadline.as_mut().poll(cx).is_ready() {
            self.answer.log_cut(budget);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the client took no response bytes",
            )));
        }
        Poll::Pending
    }

    fn expect_head(&mut self) {
        self.answer.activity.set_receiving_head(true);
        self.deadline = Some(Box::pin(tokio::time::sleep(self.head_budget)));
    }

    fn observe(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            self.deadline = None;
            return;
        }
        let activity = &self.answer.activity;
        match &mut self.protocol {
            Protocol::Unknown { matched } => {
                let left = &H2_PREFACE[*matched..];
                let compared = left.len().min(bytes.len());
                if left[..compared] != bytes[..compared] {
                    self.protocol = Protocol::Http1 {
                        begun: activity.begun(),
                    };
                    self.expect_head();
                } else if compared == left.len() {
                    self.protocol = Protocol::Http2;
                    self.deadline = None;
                    activity.set_receiving_head(false);
                } else {
                    *matched += compared;
                    activity.set_receiving_head(true);
                }
            }
            Protocol::Http1 { .. } => {
                if self.deadline.is_none() && !activity.has_unfinished() {
                    self.expect_head();
                }
            }
            Protocol::Http2 => {}
        }
    }

    fn forget_a_complete_head(&mut self) {
        if let Protocol::Http1 { begun } = &mut self.protocol {
            let now = self.answer.activity.begun();
            if std::mem::replace(begun, now) != now {
                self.deadline = None;
            }
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ClientDeadlines<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.forget_a_complete_head();
        let before = buf.filled().len();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                this.observe(&buf.filled()[before..]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if let Some(deadline) = this.deadline.as_mut() {
                    if deadline.as_mut().poll(cx).is_ready() {
                        this.deadline = None;
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "client sent no request within operational.header_read_timeout_secs",
                        )));
                    }
                }
                Poll::Pending
            }
        }
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ClientDeadlines<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.io).poll_write(cx, buf);
        this.count(&written);
        this.limit_write(cx, written)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = Pin::new(&mut this.io).poll_write_vectored(cx, bufs);
        this.count(&written);
        this.limit_write(cx, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let flushed = Pin::new(&mut this.io).poll_flush(cx);
        this.limit_write(cx, flushed)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let closed = Pin::new(&mut this.io).poll_shutdown(cx);
        this.limit_write(cx, closed)
    }
}

#[cfg(test)]
mod tests {
    use super::super::activity::Request;
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn v4(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    #[test]
    fn the_cap_refuses_past_the_allowance_and_a_drop_readmits() {
        let limiter = PerIpLimiter::new(2, TrustedProxies::default());
        let a = limiter.try_acquire(v4(1)).expect("first");
        let _b = limiter.try_acquire(v4(1)).expect("second");
        assert!(
            limiter.try_acquire(v4(1)).is_none(),
            "the third connection from one address must be refused"
        );
        assert!(
            limiter.try_acquire(v4(2)).is_some(),
            "another address has its own allowance"
        );
        drop(a);
        assert!(
            limiter.try_acquire(v4(1)).is_some(),
            "releasing a connection must readmit"
        );
    }

    fn idle(limiter: &Arc<PerIpLimiter>) -> PerIpGuard {
        let guard = limiter.try_acquire(v4(1)).expect("admitted");
        guard.answer.activity.set_ready();
        guard
    }

    async fn is_asked_to_make_room(guard: &PerIpGuard) -> bool {
        let asked = guard.answer.activity.asked_to_make_room();
        tokio::time::timeout(Duration::ZERO, asked).await.is_ok()
    }

    #[tokio::test]
    async fn a_busy_or_starting_connection_never_makes_room() {
        let limiter = PerIpLimiter::new(3, TrustedProxies::default());
        let handshake = limiter.try_acquire(v4(1)).expect("admitted");
        let busy = idle(&limiter);
        let request = Request::begin(&busy.answer);
        let head = idle(&limiter);
        head.answer.activity.set_receiving_head(true);
        assert!(limiter.try_acquire(v4(1)).is_none(), "none of them is idle");

        drop(request);
        let _new = limiter.try_acquire(v4(1)).expect("one is idle now");
        assert!(is_asked_to_make_room(&busy).await);
        assert!(!is_asked_to_make_room(&handshake).await);
        assert!(!is_asked_to_make_room(&head).await);
    }

    #[test]
    fn connections_that_do_not_go_cannot_pile_up() {
        let limiter = PerIpLimiter::new(4, TrustedProxies::default());
        let first: Vec<_> = (0..5).map(|_| idle(&limiter)).collect();
        assert_eq!(limiter.count(v4(1)), 5);
        assert!(
            limiter.try_acquire(v4(1)).is_none(),
            "a quarter of the allowance may be on its way out, not more"
        );
        drop(first);
        assert_eq!(limiter.count(v4(1)), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn refusals_of_one_address_are_logged_once_a_minute() {
        let limiter = PerIpLimiter::new(1, TrustedProxies::default());
        let held = limiter.try_acquire(v4(1)).expect("admitted");
        assert!(limiter.try_acquire(v4(1)).is_none());
        drop(held);
        let refuse_again = || {
            let mut addresses = limiter.addresses.lock_unpoisoned();
            let address = addresses.get_mut(&v4(1));
            address
                .expect("the time of the line outlives the connections")
                .refusals_to_log()
        };
        assert_eq!(refuse_again(), None);
        assert_eq!(refuse_again(), None);
        tokio::time::advance(REFUSAL_LOG_INTERVAL).await;
        assert_eq!(refuse_again(), Some(3));

        tokio::time::advance(REFUSAL_LOG_INTERVAL).await;
        let _held = limiter.try_acquire(v4(2)).expect("admitted");
        assert!(limiter.try_acquire(v4(2)).is_none());
        assert_eq!(limiter.addresses.lock_unpoisoned().len(), 1, "swept");
    }

    #[test]
    fn released_buckets_are_removed_so_the_map_does_not_grow() {
        let limiter = PerIpLimiter::new(4, TrustedProxies::default());
        let guard = limiter.try_acquire(v4(9)).expect("admit");
        assert_eq!(limiter.count(v4(9)), 1);
        drop(guard);
        assert_eq!(limiter.count(v4(9)), 0);
        let addresses = limiter.addresses.lock().expect("lock");
        assert!(
            addresses.is_empty(),
            "a zero count must not stay in the map"
        );
    }

    #[test]
    fn ipv6_peers_share_one_allowance_per_slash_64() {
        let limiter = PerIpLimiter::new(1, TrustedProxies::default());
        let first: IpAddr = "2001:db8:1:2::1".parse().expect("ip");
        let same_64: IpAddr = "2001:db8:1:2:ffff::9".parse().expect("ip");
        let other_64: IpAddr = "2001:db8:1:3::1".parse().expect("ip");
        let _held = limiter.try_acquire(first).expect("first");
        assert!(
            limiter.try_acquire(same_64).is_none(),
            "a second address in the same /64 is the same client"
        );
        assert!(limiter.try_acquire(other_64).is_some());
    }

    #[test]
    fn mapped_ipv4_counts_as_the_ipv4_address() {
        let limiter = PerIpLimiter::new(1, TrustedProxies::default());
        let _held = limiter.try_acquire(v4(7)).expect("first");
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().expect("ip");
        assert!(limiter.try_acquire(mapped).is_none());
    }

    fn exempt(entries: &[&str]) -> TrustedProxies {
        TrustedProxies::parse(entries).expect("valid trusted_proxies")
    }

    #[test]
    fn peers_inside_a_trusted_cidr_are_exempt_and_peers_outside_are_capped() {
        let limiter = PerIpLimiter::new(1, exempt(&["192.0.2.0/28"]));
        let _a = limiter.try_acquire(v4(1)).expect("in range");
        let _b = limiter.try_acquire(v4(1)).expect("in range, again");
        let _c = limiter
            .try_acquire(v4(15))
            .expect("last address in the /28");
        let _d = limiter.try_acquire(v4(15)).expect("last address, again");
        assert_eq!(limiter.count(v4(1)), 0, "exempt peers are never counted");

        let _e = limiter
            .try_acquire(v4(16))
            .expect("first connection outside");
        assert!(
            limiter.try_acquire(v4(16)).is_none(),
            "one past the /28 is an ordinary client and is capped"
        );

        let mapped: IpAddr = "::ffff:192.0.2.3".parse().expect("ip");
        let _f = limiter.try_acquire(mapped).expect("mapped, in range");
        let _g = limiter
            .try_acquire(mapped)
            .expect("mapped, in range, again");
    }

    #[test]
    fn peers_inside_a_trusted_ipv6_cidr_are_exempt() {
        let limiter = PerIpLimiter::new(1, exempt(&["2001:db8:42::/48"]));
        let inside: IpAddr = "2001:db8:42:7::1".parse().expect("ip");
        let _a = limiter.try_acquire(inside).expect("in range");
        let _b = limiter.try_acquire(inside).expect("in range, again");
        let outside: IpAddr = "2001:db8:43::1".parse().expect("ip");
        let _c = limiter.try_acquire(outside).expect("first outside");
        assert!(limiter.try_acquire(outside).is_none());
    }

    #[test]
    fn exempt_peers_and_a_zero_cap_are_never_counted() {
        let limiter = PerIpLimiter::new(1, exempt(&["192.0.2.5"]));
        let _a = limiter.try_acquire(v4(5)).expect("exempt");
        let _b = limiter.try_acquire(v4(5)).expect("exempt again");
        assert_eq!(limiter.count(v4(5)), 0);

        let uncapped = PerIpLimiter::new(0, TrustedProxies::default());
        let _c = uncapped.try_acquire(v4(6)).expect("uncapped");
        let _d = uncapped.try_acquire(v4(6)).expect("uncapped again");
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_times_out() {
        let (client, server) = tokio::io::duplex(64);
        let mut guarded = ClientDeadlines::new(
            server,
            Duration::from_secs(5),
            Duration::from_secs(5),
            Arc::default(),
        );
        let mut buf = [0_u8; 8];
        let err = guarded
            .read(&mut buf)
            .await
            .expect_err("a peer that sends nothing must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        drop(client);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_http2_preface_times_out() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut guarded = ClientDeadlines::new(
            server,
            Duration::from_secs(5),
            Duration::from_secs(5),
            Arc::default(),
        );
        client.write_all(&H2_PREFACE[..10]).await.expect("write");
        let mut buf = [0_u8; 64];
        let n = guarded.read(&mut buf).await.expect("first bytes");
        assert_eq!(n, 10);
        let err = guarded
            .read(&mut buf)
            .await
            .expect_err("the rest of the preface never came");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn an_http1_head_has_its_own_time_limit_and_the_pause_before_it_has_none() {
        let limit = Duration::from_secs(5);
        let (mut client, server) = tokio::io::duplex(64);
        let answer = Arc::<LastAnswer>::default();
        let mut guarded = ClientDeadlines::new(server, limit, limit, Arc::clone(&answer));
        let mut buf = [0_u8; 64];
        for _ in 0..2 {
            client
                .write_all(b"GET / HTTP/1.1\r\n\r\n")
                .await
                .expect("head");
            assert!(guarded.read(&mut buf).await.expect("head") > 0);
            drop(Request::begin(&answer));
            let pause = tokio::time::timeout(limit * 4, guarded.read(&mut buf)).await;
            assert!(
                pause.is_err(),
                "a pause between requests is not limited here"
            );
        }

        client
            .write_all(b"GET / HTTP/1.1\r\n")
            .await
            .expect("write");
        assert!(guarded.read(&mut buf).await.expect("the begin of a head") > 0);
        let err = tokio::time::timeout(limit * 2, guarded.read(&mut buf))
            .await
            .expect("a head that has begun is limited")
            .expect_err("the rest of the head never came");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn a_complete_http2_preface_disarms_the_deadline() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut guarded = ClientDeadlines::new(
            server,
            Duration::from_secs(5),
            Duration::from_secs(5),
            Arc::default(),
        );
        client.write_all(H2_PREFACE).await.expect("write");
        let mut buf = [0_u8; 64];
        let mut got = 0;
        while got < H2_PREFACE.len() {
            got += guarded.read(&mut buf).await.expect("preface");
        }
        let pending = tokio::time::timeout(Duration::from_secs(60), guarded.read(&mut buf)).await;
        assert!(
            pending.is_err(),
            "an HTTP/2 connection is not timed out here"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_that_reads_slowly_is_kept_and_one_that_stops_is_not() {
        let budget = Duration::from_secs(5);
        let (mut client, server) = tokio::io::duplex(8);
        let mut guarded = ClientDeadlines::new(server, budget, budget, Arc::default());
        client.write_all(b"GET /").await.expect("write");
        let mut buf = [0_u8; 64];
        let n = guarded.read(&mut buf).await.expect("first bytes");
        assert_eq!(n, 5);

        let writer = tokio::spawn(async move { guarded.write_all(&[b'x'; 64]).await });
        for _ in 0..4 {
            tokio::time::sleep(budget / 5 * 4).await;
            client.read_exact(&mut buf[..8]).await.expect("slow read");
        }
        assert!(
            !writer.is_finished(),
            "a peer that takes bytes within the limit must be kept"
        );
        let err = writer
            .await
            .expect("join")
            .expect_err("a peer that stops reading must time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }
}
