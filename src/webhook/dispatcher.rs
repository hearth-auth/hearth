use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tokio::sync::{broadcast, OwnedSemaphorePermit, Semaphore, SemaphorePermit};
use tracing::{debug, error, info, warn};

use crate::audit::AuditEvent;
use crate::core::{
    AuditEventId, Clock, LockUnpoisoned, RealmId, Timestamp, WebhookDeliveryId, WebhookId,
};

use super::engine::make_delivery;
use super::types::{
    DeliveryStatus, PendingDelivery, WebhookQuery, WebhookSubscription, BACKOFF_SECONDS,
    MAX_DELIVERY_ATTEMPTS,
};
use super::{WebhookEngine, WebhookError};

type HmacSha256 = Hmac<Sha256>;

pub const WEBHOOK_REPLAY_WINDOW_SECS: i64 = 300;

const SHARED_DELIVERIES: usize = 48;
const RESERVED_DELIVERIES: usize = 16;
const RESERVED_PER_REALM: usize = 2;

static SHARED_PERMITS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(SHARED_DELIVERIES));
static RESERVED_PERMITS: LazyLock<Semaphore> =
    LazyLock::new(|| Semaphore::new(RESERVED_DELIVERIES));
static REALM_SHARES: LazyLock<Mutex<HashMap<RealmId, Arc<Semaphore>>>> =
    LazyLock::new(Mutex::default);

static SLOW_REALMS: LazyLock<Mutex<HashSet<RealmId>>> = LazyLock::new(Mutex::default);

const SLOW_DELIVERY: Duration = CONNECT_TIMEOUT;

struct DeliveryPlace {
    _place: Option<SemaphorePermit<'static>>,
    _realm_share: Option<OwnedSemaphorePermit>,
    realm_id: RealmId,
    since: tokio::time::Instant,
}

impl Drop for DeliveryPlace {
    fn drop(&mut self) {
        let mut slow = SLOW_REALMS.lock_unpoisoned();
        if self.since.elapsed() >= SLOW_DELIVERY {
            slow.insert(self.realm_id.clone());
        } else {
            slow.remove(&self.realm_id);
        }
    }
}

fn realm_share(realm_id: &RealmId) -> Arc<Semaphore> {
    let mut shares = REALM_SHARES.lock_unpoisoned();
    shares.retain(|_, share| Arc::strong_count(share) > 1);
    Arc::clone(
        shares
            .entry(realm_id.clone())
            .or_insert_with(|| Arc::new(Semaphore::new(RESERVED_PER_REALM))),
    )
}

async fn delivery_place(realm_id: &RealmId) -> DeliveryPlace {
    let reserved = async {
        let share = realm_share(realm_id).acquire_owned().await;
        let place = RESERVED_PERMITS.acquire().await;
        if SLOW_REALMS.lock_unpoisoned().contains(realm_id) {
            drop((place, share));
            return std::future::pending().await;
        }
        (place, share)
    };
    let (place, share) = tokio::select! {
        biased;
        place = SHARED_PERMITS.acquire() => (place, None),
        (place, share) = reserved => (place, share.ok()),
    };
    DeliveryPlace {
        _place: place.ok(),
        _realm_share: share,
        realm_id: realm_id.clone(),
        since: tokio::time::Instant::now(),
    }
}

pub type AuditEventSender = broadcast::Sender<AuditEvent>;
pub type AuditEventReceiver = broadcast::Receiver<AuditEvent>;

pub fn audit_event_channel() -> (AuditEventSender, AuditEventReceiver) {
    broadcast::channel(1_024)
}

const TRY_AGAIN_EVERY: Duration = Duration::from_secs(2);
const TRIES: u32 = 150;
const FIRST_SWEEP_WAIT: Duration = Duration::from_millis(250);
const SWEEP_EVERY: Duration = Duration::from_secs(60);
const RENEW_AFTER_SECS: i64 = 60;
const TAKE_OVER_AFTER_SECS: i64 = 180;

#[derive(Clone)]
pub struct DeliveringNode {
    id: Option<u64>,
    leads: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl DeliveringNode {
    pub fn only_node() -> Self {
        Self {
            id: None,
            leads: Arc::new(|| true),
        }
    }

    pub fn of_cluster(id: Option<u64>, leads: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            id,
            leads: Arc::new(leads),
        }
    }
}

type DeliveryId = (WebhookId, AuditEventId);

#[derive(Clone)]
struct Dispatcher {
    engine: Arc<dyn WebhookEngine>,
    clock: Arc<dyn Clock>,
    node: DeliveringNode,
    in_flight: Arc<Mutex<HashSet<DeliveryId>>>,
}

struct InFlight {
    id: DeliveryId,
    all: Arc<Mutex<HashSet<DeliveryId>>>,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.all.lock_unpoisoned().remove(&self.id);
    }
}

pub async fn run_dispatcher(
    engine: Arc<dyn WebhookEngine>,
    clock: Arc<dyn Clock>,
    node: DeliveringNode,
    mut rx: AuditEventReceiver,
    mut shutdown: tokio::sync::watch::Receiver<()>,
) {
    let dispatcher = Dispatcher {
        engine,
        clock,
        node,
        in_flight: Arc::default(),
    };
    tokio::spawn(dispatcher.clone().sweep_until(shutdown.clone()));
    loop {
        tokio::select! {
            result = rx.recv() => {
                match result {
                    Ok(event) => {
                        let outcome = catch_unwind(AssertUnwindSafe(|| {
                            dispatcher.dispatch(&event);
                        }));
                        if outcome.is_err() {
                            error!("webhook dispatch panicked; the event was not delivered");
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        warn!("webhook dispatcher lagged, skipped {n} events");
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        debug!("webhook audit channel closed, dispatcher exiting");
                        return;
                    }
                }
            }
            _ = shutdown.changed() => {
                debug!("webhook dispatcher received shutdown signal");
                return;
            }
        }
    }
}

async fn until_ok<T, F: std::future::Future<Output = Result<T, WebhookError>>>(
    what: &str,
    mut call: impl FnMut() -> F,
) -> Option<T> {
    for n in 1..=TRIES {
        match call().await {
            Ok(done) => return Some(done),
            Err(e) if n == 1 => warn!("failed to {what}; trying again for some minutes: {e}"),
            Err(e) => debug!("failed to {what}: {e}"),
        }
        tokio::time::sleep(TRY_AGAIN_EVERY).await;
    }
    error!("failed to {what}; giving up");
    None
}

impl Dispatcher {
    fn dispatch(&self, event: &AuditEvent) {
        let query = WebhookQuery {
            realm_id: event.realm_id.clone(),
            enabled_only: true,
        };
        if let Ok(subs) = self.engine.list(&query) {
            return self.start_deliveries(event, subs);
        }
        let (this, event) = (self.clone(), event.clone());
        tokio::spawn(async move {
            let what = "list the webhooks for an event";
            let list = || super::off_thread::list(&this.engine, query.clone());
            if let Some(subs) = until_ok(what, list).await {
                this.start_deliveries(&event, subs);
            }
        });
    }

    fn start_deliveries(&self, event: &AuditEvent, subs: Vec<WebhookSubscription>) {
        for sub in subs {
            if !sub.matches(&event.action) {
                continue;
            }
            let pending = PendingDelivery {
                webhook_id: sub.id,
                event: event.clone(),
                next_attempt: 0,
                due_at: self.clock.now(),
                owner: self.node.id,
            };
            let Some(in_flight) = self.take(&pending) else {
                continue;
            };
            let this = self.clone();
            tokio::spawn(async move {
                let save = || super::off_thread::save_pending(&this.engine, pending.clone());
                let saved = until_ok("store a webhook delivery", save).await;
                let stored = saved.map(|()| pending.clone());
                this.deliver_with_retry(pending, stored, in_flight).await;
            });
        }
    }

    fn take(&self, pending: &PendingDelivery) -> Option<InFlight> {
        let id = (pending.webhook_id.clone(), pending.event.id.clone());
        let new = self.in_flight.lock_unpoisoned().insert(id.clone());
        new.then(|| InFlight {
            id,
            all: Arc::clone(&self.in_flight),
        })
    }

    async fn sweep_until(self, mut shutdown: tokio::sync::watch::Receiver<()>) {
        let mut wait = FIRST_SWEEP_WAIT;
        loop {
            wait = if self.sweep().await {
                SWEEP_EVERY
            } else {
                (wait * 2).min(SWEEP_EVERY)
            };
            tokio::select! {
                () = tokio::time::sleep(wait) => {}
                _ = shutdown.changed() => return,
            }
        }
    }

    async fn sweep(&self) -> bool {
        let pending = match super::off_thread::list_pending(&self.engine).await {
            Ok(pending) => pending,
            Err(e) => {
                warn!("cannot read the webhook deliveries that wait; trying again soon: {e}");
                return false;
            }
        };
        let mut resumed = 0_usize;
        let mut complete = pending.every_realm_read;
        for seen in pending.rows {
            match self.resume(seen).await {
                Ok(true) => resumed += 1,
                Ok(false) => {}
                Err(e) => {
                    warn!("cannot resume a webhook delivery; trying again soon: {e}");
                    complete = false;
                }
            }
        }
        if resumed > 0 {
            info!(
                count = resumed,
                "resuming webhook deliveries that a restart or the loss of a node interrupted"
            );
        }
        complete
    }

    async fn resume(&self, seen: PendingDelivery) -> Result<bool, WebhookError> {
        let now = self.clock.now();
        let abandoned = seen.owner != self.node.id;
        if abandoned && !((self.node.leads)() && overdue_secs(&seen, now) > TAKE_OVER_AFTER_SECS) {
            return Ok(false);
        }
        let Some(in_flight) = self.take(&seen) else {
            return Ok(false);
        };
        let claimed = PendingDelivery {
            owner: self.node.id,
            due_at: if abandoned { now } else { seen.due_at },
            ..seen.clone()
        };
        if !super::off_thread::claim_pending(&self.engine, seen, claimed.clone()).await? {
            return Ok(false);
        }
        let (this, stored) = (self.clone(), Some(claimed.clone()));
        tokio::spawn(async move { this.deliver_with_retry(claimed, stored, in_flight).await });
        Ok(true)
    }

    async fn webhook_now(&self, pending: &PendingDelivery) -> WebhookNow {
        let realm_id = pending.event.realm_id.clone();
        match super::off_thread::get(&self.engine, realm_id, pending.webhook_id.clone()).await {
            Ok(sub) if sub.enabled => return WebhookNow::Enabled(sub),
            Ok(_) | Err(WebhookError::NotFound { .. }) => {}
            Err(e) => {
                error!(
                    webhook_id = %pending.webhook_id,
                    event_id = %pending.event.id,
                    "failed to read a webhook; its delivery is tried again later: {e}"
                );
                return WebhookNow::Unreadable;
            }
        }
        debug!(
            webhook_id = %pending.webhook_id,
            event_id = %pending.event.id,
            "webhook is gone or disabled; its pending delivery is dropped"
        );
        if let Err(e) = super::off_thread::drop_pending(&self.engine, pending.clone()).await {
            error!("failed to drop the delivery of a webhook that is gone: {e}");
        }
        WebhookNow::Gone
    }

    async fn place_and_webhook(
        &self,
        pending: &PendingDelivery,
        is_stored: bool,
    ) -> Option<(DeliveryPlace, WebhookSubscription)> {
        for _ in 0..TRIES {
            let place = delivery_place(&pending.event.realm_id).await;
            match self.webhook_now(pending).await {
                WebhookNow::Enabled(sub) => return Some((place, sub)),
                WebhookNow::Gone => return None,
                WebhookNow::Unreadable if is_stored => return None,
                WebhookNow::Unreadable => drop(place),
            }
            tokio::time::sleep(TRY_AGAIN_EVERY).await;
        }
        None
    }

    async fn still_owns(
        &self,
        pending: &mut PendingDelivery,
        stored: &mut Option<PendingDelivery>,
    ) -> bool {
        let now = self.clock.now();
        let Some(seen) = stored.clone() else {
            return true;
        };
        if self.node.id.is_none() || overdue_secs(&seen, now) <= RENEW_AFTER_SECS {
            return true;
        }
        let renewed = PendingDelivery {
            due_at: now,
            ..seen.clone()
        };
        match super::off_thread::claim_pending(&self.engine, seen, renewed.clone()).await {
            Ok(true) => {
                pending.due_at = now;
                *stored = Some(renewed);
                true
            }
            Ok(false) => false,
            Err(e) => {
                warn!("cannot renew a webhook delivery; trying again later: {e}");
                false
            }
        }
    }
}

enum WebhookNow {
    Enabled(WebhookSubscription),
    Gone,
    Unreadable,
}

fn overdue_secs(pending: &PendingDelivery, now: Timestamp) -> i64 {
    now.as_micros().saturating_sub(pending.due_at.as_micros()) / 1_000_000
}

fn wait_before_attempt(attempt: u32, due_at: Timestamp, now: Timestamp) -> Duration {
    let until_due = due_at.as_micros().saturating_sub(now.as_micros());
    Duration::from_micros(u64::try_from(until_due).unwrap_or(0)).min(backoff(attempt))
}

fn backoff(attempt: u32) -> Duration {
    let secs = BACKOFF_SECONDS.get(attempt as usize).copied();
    Duration::from_secs(secs.unwrap_or(0))
}

impl Dispatcher {
    async fn send(
        &self,
        event: &AuditEvent,
        body: &[u8],
        sub: &WebhookSubscription,
        place: DeliveryPlace,
    ) -> Result<u16, String> {
        let sent_at_secs = self.clock.now().as_micros() / 1_000_000;
        let signature = sign_body(&sub.secret, body);
        let timestamped = sign_body_with_timestamp(&sub.secret, sent_at_secs, body);
        let event_type = event.action.as_str().to_string();
        let delivery_id = WebhookDeliveryId::generate().to_string();
        let (url, body) = (sub.url.clone(), body.to_vec());
        let result = tokio::task::spawn_blocking(move || {
            deliver_once(
                &url,
                &body,
                &DeliveryHeaders {
                    signature: &signature,
                    timestamped_signature: &timestamped,
                    sent_at_secs,
                    event_type: &event_type,
                    delivery_id: &delivery_id,
                },
            )
        })
        .await;
        drop(place);
        result.unwrap_or_else(|e| Err(format!("spawn_blocking panic: {e}")))
    }

    async fn deliver_with_retry(
        self,
        mut pending: PendingDelivery,
        mut stored: Option<PendingDelivery>,
        _in_flight: InFlight,
    ) {
        let event = pending.event.clone();
        let body = match serde_json::to_vec(&event) {
            Ok(b) => b,
            Err(e) => {
                error!("failed to serialize audit event for webhook delivery: {e}");
                return;
            }
        };

        for attempt in pending.next_attempt..MAX_DELIVERY_ATTEMPTS {
            let delay = wait_before_attempt(attempt, pending.due_at, self.clock.now());
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let Some((place, sub)) = self.place_and_webhook(&pending, stored.is_some()).await
            else {
                return;
            };
            if !self.still_owns(&mut pending, &mut stored).await {
                return;
            }

            let outcome = self.send(&event, &body, &sub, place).await;
            let now = self.clock.now();
            pending.next_attempt = attempt + 1;
            pending.due_at = now.add_micros(
                i64::try_from(backoff(pending.next_attempt).as_micros()).unwrap_or(i64::MAX),
            );
            let (status, status_code, error) = match &outcome {
                Ok(code) => (DeliveryStatus::Success, Some(*code), None),
                Err(message) => (DeliveryStatus::Failed, None, Some(message.clone())),
            };
            let delivery = make_delivery(
                sub.id.clone(),
                sub.realm_id.clone(),
                event.id.clone(),
                attempt + 1,
                status,
                status_code,
                error,
                now,
            );
            let record = || {
                let (delivery, stored) = (delivery.clone(), stored.clone());
                super::off_thread::record_attempt(&self.engine, delivery, stored, pending.clone())
            };
            let recorded = until_ok("record a webhook delivery", record).await;

            match outcome {
                Ok(_) => {
                    debug!(
                        webhook_id = %sub.id,
                        event_id = %event.id,
                        attempt = attempt + 1,
                        "webhook delivered successfully"
                    );
                    return;
                }
                Err(err_msg) => {
                    if attempt + 1 == MAX_DELIVERY_ATTEMPTS {
                        warn!(
                            webhook_id = %sub.id,
                            event_id = %event.id,
                            "webhook delivery exhausted all {MAX_DELIVERY_ATTEMPTS} attempts: {err_msg}"
                        );
                    } else {
                        debug!(
                            webhook_id = %sub.id,
                            event_id = %event.id,
                            attempt = attempt + 1,
                            "webhook delivery attempt failed, will retry: {err_msg}"
                        );
                    }
                }
            }
            match recorded {
                Some(true) => stored = Some(pending.clone()),
                Some(false) => return,
                None => {}
            }
        }
    }
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

fn deliver_once(url: &str, body: &[u8], hdrs: &DeliveryHeaders<'_>) -> Result<u16, String> {
    let policy = super::OutboundPolicy::public_only();
    policy.check_url(url).map_err(|e| e.to_string())?;
    let agent = policy.agent(super::outbound::config(CONNECT_TIMEOUT, REQUEST_TIMEOUT));

    let response = agent
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-Hearth-Signature-256", hdrs.signature)
        .header("X-Hearth-Signature", hdrs.timestamped_signature)
        .header("X-Hearth-Timestamp", hdrs.sent_at_secs.to_string())
        .header("X-Hearth-Event", hdrs.event_type)
        .header("X-Hearth-Delivery", hdrs.delivery_id)
        .send(body)
        .map_err(|e| format!("HTTP error: {e}"))?;

    let status: u16 = response.status().into();
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("non-2xx response: {status}"))
    }
}

struct DeliveryHeaders<'a> {
    signature: &'a str,
    timestamped_signature: &'a str,
    sent_at_secs: i64,
    event_type: &'a str,
    delivery_id: &'a str,
}

pub(super) fn sign_body(secret: &str, body: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(body);
    let result = mac.finalize().into_bytes();
    format!("sha256={}", hex::encode(result))
}

pub(super) fn sign_body_with_timestamp(secret: &str, sent_at_secs: i64, body: &[u8]) -> String {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(sent_at_secs.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let result = mac.finalize().into_bytes();
    format!("t={sent_at_secs},v1={}", hex::encode(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_network_named_for_login_providers_stays_closed_to_deliveries() {
        crate::webhook::OutboundPolicy::new(&["10.0.0.0/8".to_string()], None)
            .expect("a private network")
            .install();
        let headers = DeliveryHeaders {
            signature: "s",
            timestamped_signature: "t",
            sent_at_secs: 1,
            event_type: "e",
            delivery_id: "d",
        };
        let refused = deliver_once("https://10.0.0.1/hook", b"{}", &headers).expect_err("refused");
        assert!(refused.starts_with("blocked destination"), "{refused}");
    }

    #[test]
    fn sign_body_format() {
        let sig = sign_body("my-secret", b"hello");
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
    }

    #[test]
    fn timestamped_signature_format() {
        let sig = sign_body_with_timestamp("my-secret", 1_700_000_000, b"hello");
        assert!(sig.starts_with("t=1700000000,v1="), "got: {sig}");
        let v1 = sig.split("v1=").nth(1).expect("v1 segment");
        assert_eq!(v1.len(), 64, "v1 must be 64 hex chars");
        assert!(v1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn timestamp_is_inside_the_mac() {
        let a = sign_body_with_timestamp("secret", 1_700_000_000, b"payload");
        let b = sign_body_with_timestamp("secret", 1_700_000_060, b"payload");
        assert_ne!(
            a.split("v1=").nth(1),
            b.split("v1=").nth(1),
            "v1 must cover the timestamp, or a replayer can rewrite t freely"
        );
        let body_only = sign_body("secret", b"payload");
        assert!(body_only.starts_with("sha256="));
        assert!(
            !a.contains(&body_only[7..]) && !b.contains(&body_only[7..]),
            "the timestamped MAC must not degenerate into the body-only one"
        );
    }

    #[test]
    fn timestamped_signature_binds_body_too() {
        let a = sign_body_with_timestamp("secret", 1, b"payload-a");
        let b = sign_body_with_timestamp("secret", 1, b"payload-b");
        assert_ne!(a, b);
    }

    #[test]
    fn documented_verification_recipe_reproduces_v1() {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        let secret = "operator-secret";
        let body = br#"{"id":"audit_1"}"#;
        let t: i64 = 1_700_000_123;
        let sent = sign_body_with_timestamp(secret, t, body);

        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()).expect("key");
        mac.update(format!("{t}.").as_bytes());
        mac.update(body);
        let expected = hex::encode(mac.finalize().into_bytes());

        assert_eq!(sent, format!("t={t},v1={expected}"));
    }

    #[test]
    fn replay_window_is_five_minutes() {
        assert_eq!(WEBHOOK_REPLAY_WINDOW_SECS, 300);
    }

    async fn every_place() -> (SemaphorePermit<'static>, SemaphorePermit<'static>) {
        let count = |n: usize| u32::try_from(n).expect("bound fits u32");
        let shared = SHARED_PERMITS
            .acquire_many(count(SHARED_DELIVERIES))
            .await
            .expect("the pool is never closed");
        let reserved = RESERVED_PERMITS
            .acquire_many(count(RESERVED_DELIVERIES))
            .await
            .expect("the pool is never closed");
        (shared, reserved)
    }

    async fn within_a_moment(realm: &RealmId) -> Option<DeliveryPlace> {
        tokio::time::timeout(Duration::from_millis(200), delivery_place(realm))
            .await
            .ok()
    }

    #[tokio::test]
    async fn delivery_places_are_a_finite_pool() {
        assert_eq!(SHARED_DELIVERIES + RESERVED_DELIVERIES, 64);
        let realm = RealmId::generate();
        let all = every_place().await;
        assert!(
            within_a_moment(&realm).await.is_none(),
            "a 65th concurrent delivery must not be admitted"
        );
        drop(all);
        assert!(within_a_moment(&realm).await.is_some());
    }

    #[tokio::test]
    async fn one_realm_cannot_take_the_places_of_the_others() {
        let busy = RealmId::generate();
        let mut held = Vec::new();
        while let Some(place) = within_a_moment(&busy).await {
            held.push(place);
            assert!(held.len() <= 64, "more deliveries at once than the bound");
        }
        assert_eq!(held.len(), SHARED_DELIVERIES + RESERVED_PER_REALM);
        let _queue: Vec<_> = (0..200)
            .map(|_| {
                let busy = busy.clone();
                tokio::spawn(async move { delivery_place(&busy).await })
            })
            .collect();
        tokio::task::yield_now().await;

        assert!(
            within_a_moment(&RealmId::generate()).await.is_some(),
            "a delivery of another realm waits behind the busy one"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_realm_with_a_slow_receiver_leaves_the_kept_places_to_the_others() {
        let realm = RealmId::generate();
        let deliver_for = async |time| {
            let place = within_a_moment(&realm).await.expect("a free place");
            tokio::time::advance(time).await;
            drop(place);
        };
        let only_kept_places_left = async || {
            let shared = SHARED_PERMITS
                .acquire_many(u32::try_from(SHARED_DELIVERIES).expect("bound fits u32"))
                .await
                .expect("the pool is never closed");
            let place = within_a_moment(&realm).await;
            drop(shared);
            place.is_some()
        };

        deliver_for(SLOW_DELIVERY).await;
        assert!(!only_kept_places_left().await, "the realm is slow");
        deliver_for(Duration::from_millis(100)).await;
        assert!(only_kept_places_left().await, "the realm answers again");
    }

    #[derive(Clone)]
    struct SignallingWebhookEngine {
        sub: WebhookSubscription,
        panics: bool,
        recorded: tokio::sync::mpsc::UnboundedSender<std::thread::ThreadId>,
    }

    impl WebhookEngine for SignallingWebhookEngine {
        fn create(
            &self,
            _req: &super::super::types::CreateWebhookRequest,
        ) -> Result<super::super::types::WebhookSubscription, super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn get(
            &self,
            _realm_id: &crate::core::RealmId,
            _id: &crate::core::WebhookId,
        ) -> Result<super::super::types::WebhookSubscription, super::super::WebhookError> {
            Ok(self.sub.clone())
        }
        fn update(
            &self,
            _realm_id: &crate::core::RealmId,
            _id: &crate::core::WebhookId,
            _req: &super::super::types::UpdateWebhookRequest,
        ) -> Result<super::super::types::WebhookSubscription, super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn delete(
            &self,
            _realm_id: &crate::core::RealmId,
            _id: &crate::core::WebhookId,
        ) -> Result<(), super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn list(
            &self,
            _query: &WebhookQuery,
        ) -> Result<Vec<super::super::types::WebhookSubscription>, super::super::WebhookError>
        {
            if self.panics {
                let _ = self.recorded.send(std::thread::current().id());
                panic!("simulated panic while the subscriptions are read");
            }
            Ok(vec![self.sub.clone()])
        }
        fn import(
            &self,
            _realm_id: &crate::core::RealmId,
            _sub: &super::super::types::WebhookSubscription,
            _overwrite: bool,
        ) -> Result<crate::core::ImportOutcome, super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn save_pending(
            &self,
            _pending: &PendingDelivery,
        ) -> Result<(), super::super::WebhookError> {
            let _ = self.recorded.send(std::thread::current().id());
            Ok(())
        }
        fn drop_pending(
            &self,
            _pending: &PendingDelivery,
        ) -> Result<(), super::super::WebhookError> {
            let _ = self.recorded.send(std::thread::current().id());
            Ok(())
        }
        fn list_pending(
            &self,
        ) -> Result<super::super::PendingDeliveries, super::super::WebhookError> {
            unimplemented!("not exercised by the permit test")
        }
        fn claim_pending(
            &self,
            _seen: &PendingDelivery,
            _claimed: &PendingDelivery,
        ) -> Result<bool, super::super::WebhookError> {
            Ok(true)
        }
        fn record_attempt(
            &self,
            _delivery: &super::super::types::WebhookDelivery,
            _stored: Option<&PendingDelivery>,
            _next: &PendingDelivery,
        ) -> Result<bool, super::super::WebhookError> {
            let _ = self.recorded.send(std::thread::current().id());
            Ok(true)
        }
        fn list_deliveries(
            &self,
            _query: &super::super::types::DeliveryQuery,
        ) -> Result<Vec<super::super::types::WebhookDelivery>, super::super::WebhookError> {
            Ok(Vec::new())
        }
    }

    fn only_dispatcher(engine: Arc<dyn WebhookEngine>, clock: Arc<dyn Clock>) -> Dispatcher {
        Dispatcher {
            engine,
            clock,
            node: DeliveringNode::only_node(),
            in_flight: Arc::default(),
        }
    }

    #[tokio::test]
    async fn a_panic_on_one_event_does_not_stop_the_dispatcher() {
        let (recorded, mut listed) = tokio::sync::mpsc::unbounded_channel();
        let (events, rx) = audit_event_channel();
        let (_shutdown, shutdown_rx) = tokio::sync::watch::channel(());
        let dispatcher = tokio::spawn(run_dispatcher(
            Arc::new(SignallingWebhookEngine {
                sub: permit_test_subscription(),
                panics: true,
                recorded,
            }),
            Arc::new(crate::core::SystemClock),
            DeliveringNode::only_node(),
            rx,
            shutdown_rx,
        ));
        for nth in ["first", "second"] {
            events.send(permit_test_event()).expect("dispatcher runs");
            tokio::time::timeout(Duration::from_secs(5), listed.recv())
                .await
                .expect("no dispatch within 5 s")
                .unwrap_or_else(|| panic!("the dispatcher stopped before the {nth} event"));
        }
        dispatcher.abort();
    }

    fn permit_test_subscription() -> super::super::types::WebhookSubscription {
        super::super::types::WebhookSubscription {
            id: crate::core::WebhookId::generate(),
            realm_id: crate::core::RealmId::new(uuid::Uuid::nil()),
            url: "http://127.0.0.1:9/hook".to_string(),
            secret: "permit-test-secret".to_string(),
            enabled: true,
            event_filters: Vec::new(),
            created_at: crate::core::Timestamp::from_micros(0),
            updated_at: crate::core::Timestamp::from_micros(0),
        }
    }

    fn permit_test_event() -> AuditEvent {
        AuditEvent {
            id: crate::core::AuditEventId::generate(),
            realm_id: crate::core::RealmId::new(uuid::Uuid::nil()),
            actor: "system".to_string(),
            action: crate::audit::AuditAction::UserCreated,
            resource_type: "user".to_string(),
            resource_id: "u1".to_string(),
            timestamp: crate::core::Timestamp::from_micros(0),
            metadata: None,
            integrity_hash: "genesis".to_string(),
        }
    }

    #[tokio::test]
    async fn delivery_takes_a_permit_before_the_http_attempt() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let sub = permit_test_subscription();
        let engine = Arc::new(SignallingWebhookEngine {
            sub: sub.clone(),
            panics: false,
            recorded: tx,
        });
        let clock = Arc::new(crate::core::SystemClock) as Arc<dyn Clock>;

        let hog = every_place().await;

        let pending = PendingDelivery {
            webhook_id: sub.id.clone(),
            event: permit_test_event(),
            next_attempt: 0,
            due_at: clock.now(),
            owner: None,
        };
        let dispatcher = only_dispatcher(engine, clock);
        let in_flight = dispatcher.take(&pending).expect("not in flight");
        let stored = Some(pending.clone());
        let task = tokio::spawn(dispatcher.deliver_with_retry(pending, stored, in_flight));

        let blocked = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
        assert!(
            blocked.is_err(),
            "an outbound webhook attempt was made and recorded with zero permits \
             available — the process-wide concurrency bound is not on the \
             delivery path"
        );
        assert!(
            !task.is_finished(),
            "the delivery task must still be waiting"
        );

        drop(hog);
        rx.recv()
            .await
            .expect("releasing a permit must let the delivery proceed");
        task.abort();
    }

    #[tokio::test]
    async fn storage_writes_do_not_run_on_the_async_thread() {
        let this_thread = std::thread::current().id();
        let clock = Arc::new(crate::core::SystemClock) as Arc<dyn Clock>;
        let (tx, mut writes) = tokio::sync::mpsc::unbounded_channel();
        let mut engine = SignallingWebhookEngine {
            sub: permit_test_subscription(),
            panics: false,
            recorded: tx,
        };
        let enabled = Arc::new(engine.clone()) as Arc<dyn WebhookEngine>;
        engine.sub.enabled = false;
        let disabled = Arc::new(engine) as Arc<dyn WebhookEngine>;

        only_dispatcher(enabled, Arc::clone(&clock)).dispatch(&permit_test_event());
        assert_ne!(writes.recv().await.expect("save"), this_thread, "save");
        assert_ne!(writes.recv().await.expect("record"), this_thread, "record");

        let pending = PendingDelivery {
            webhook_id: crate::core::WebhookId::generate(),
            event: permit_test_event(),
            next_attempt: 0,
            due_at: clock.now(),
            owner: None,
        };
        let dispatcher = only_dispatcher(disabled, clock);
        assert!(matches!(
            dispatcher.webhook_now(&pending).await,
            WebhookNow::Gone
        ));
        assert_ne!(writes.recv().await.expect("drop"), this_thread, "drop");
    }

    #[test]
    fn sign_body_deterministic() {
        let sig1 = sign_body("secret", b"payload");
        let sig2 = sign_body("secret", b"payload");
        assert_eq!(sig1, sig2);
    }

    #[test]
    fn sign_body_differs_by_key() {
        let sig1 = sign_body("key1", b"payload");
        let sig2 = sign_body("key2", b"payload");
        assert_ne!(sig1, sig2);
    }

    #[test]
    fn sign_body_differs_by_payload() {
        let sig1 = sign_body("key", b"payload1");
        let sig2 = sign_body("key", b"payload2");
        assert_ne!(sig1, sig2);
    }
}

#[cfg(test)]
mod ownership_tests;
#[cfg(test)]
mod restart_tests;
