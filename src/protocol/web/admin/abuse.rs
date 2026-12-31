use super::*;
use crate::audit::{AuditAction, AuditEngine, AuditError, AuditEvent, AuditQuery};
use crate::core::Timestamp;
use std::collections::HashMap;
use tokio_stream::StreamExt as _;

pub struct SecurityCounter {
    pub label: &'static str,
    pub count: usize,
    pub capped: bool,
    pub alert_class: &'static str,
}

pub struct FailingIpRow {
    pub ip: String,
    pub count: usize,
}

pub struct SecurityEventRow {
    pub timestamp_display: String,
    pub timestamp_iso: String,
    pub action_label: String,
    pub actor: String,
    pub ip: Option<String>,
    pub severity: &'static str,
}

#[derive(Template)]
#[template(path = "ui/admin/abuse/show.html")]
struct AbuseDashboardTemplate {
    realm_name: String,
    counters: Vec<SecurityCounter>,
    addresses_capped: bool,
    count_limit: usize,
    top_ips: Vec<FailingIpRow>,
    recent_events: Vec<SecurityEventRow>,
    window_hours: i64,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

const WINDOW_HOURS: i64 = 24;
const MAX_COUNTED: usize = 100_000;
const RECENT_EVENTS: usize = 50;
const TOP_IPS_LIMIT: usize = 10;

const SECURITY_ACTIONS: [(AuditAction, &str, &str); 5] = [
    (AuditAction::LoginFailed, "Login failures", ""),
    (
        AuditAction::LoginLocked,
        "Accounts locked",
        "text-danger-fg",
    ),
    (
        AuditAction::IpLoginLimitExceeded,
        "Rate limit hits",
        "text-warning-fg",
    ),
    (
        AuditAction::PasswordCompromisedRejected,
        "Compromised pwds",
        "text-warning-fg",
    ),
    (
        AuditAction::AbuseDetected,
        "Abuse detections",
        "text-danger-fg",
    ),
];

#[derive(Default)]
struct SecurityEvents {
    counters: Vec<SecurityCounter>,
    by_address: HashMap<String, usize>,
    newest: Vec<AuditEvent>,
    unread: bool,
}

impl SecurityEvents {
    async fn since(
        audit: &Arc<dyn AuditEngine>,
        realm_id: &RealmId,
        start: Timestamp,
        max_counted: usize,
    ) -> Self {
        let mut found = Self::default();
        for (action, label, alert_class) in SECURITY_ACTIONS {
            let query = AuditQuery {
                start_time: Some(start),
                action: Some(action),
                ..AuditQuery::for_realm(realm_id.clone())
            };
            let mut counter = SecurityCounter {
                label,
                count: 0,
                capped: false,
                alert_class,
            };
            if let Err(e) = found.add(audit, query, &mut counter, max_counted).await {
                tracing::warn!(error = %e, "the security events of a realm cannot be read");
                found.unread = true;
            }
            found.counters.push(counter);
        }
        found.newest.sort_by_key(|e| std::cmp::Reverse(e.timestamp));
        found.newest.truncate(RECENT_EVENTS);
        found
    }

    async fn add(
        &mut self,
        audit: &Arc<dyn AuditEngine>,
        mut query: AuditQuery,
        counter: &mut SecurityCounter,
        max_counted: usize,
    ) -> Result<(), AuditError> {
        query.limit = Some(RECENT_EVENTS);
        self.newest
            .extend(crate::audit::recent(audit, query.clone()).await?);
        query.limit = Some(max_counted + 1);
        let mut pages = crate::audit::off_thread::export(audit, query);
        while let Some(page) = pages.next().await {
            for event in page? {
                if counter.count == max_counted {
                    counter.capped = true;
                    break;
                }
                counter.count += 1;
                if let Some(ip) = extract_ip(event.metadata.as_ref()) {
                    *self.by_address.entry(ip).or_insert(0) += 1;
                }
            }
        }
        Ok(())
    }
}

pub async fn admin_abuse_dashboard(
    State(state): State<Arc<WebState>>,
    RequireAdmin(session): RequireAdmin,
    target: TargetRealm,
    AxumPath(_realm_name): AxumPath<String>,
) -> Response {
    let realm_name = target.0.name().to_string();
    let realm_id = target.id().clone();
    let window_start = state
        .clock
        .now()
        .sub_micros(WINDOW_HOURS * 3_600 * 1_000_000);
    let found = SecurityEvents::since(&state.audit, &realm_id, window_start, MAX_COUNTED).await;

    let mut top_ips: Vec<FailingIpRow> = found
        .by_address
        .into_iter()
        .map(|(ip, count)| FailingIpRow { ip, count })
        .collect();
    top_ips.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.ip.cmp(&b.ip)));
    top_ips.truncate(TOP_IPS_LIMIT);

    let recent_events: Vec<SecurityEventRow> = found
        .newest
        .into_iter()
        .map(|e| {
            let ip = extract_ip(e.metadata.as_ref());
            SecurityEventRow {
                timestamp_display: format_timestamp_display(e.timestamp),
                timestamp_iso: super::super::format_ts_iso(e.timestamp),
                action_label: security_action_label(&e.action),
                actor: e.actor.clone(),
                ip,
                severity: action_severity(&e.action),
            }
        })
        .collect();

    render(&AbuseDashboardTemplate {
        realm_name,
        addresses_capped: found.counters.iter().any(|c| c.capped),
        count_limit: MAX_COUNTED,
        counters: found.counters,
        top_ips,
        recent_events,
        window_hours: WINDOW_HOURS,
        chrome: true,
        active: "abuse",
        user_email: Some(session.user_email.clone()),
        is_admin: true,
        flash: found.unread.then(|| {
            Flash::error(
                "The audit log could not be read. The numbers on this page are not complete.",
            )
        }),
        csrf: session.csrf.clone(),
        narrow: false,
        product_name: state.product_name_for(target.id()),
        logo_url: state.logo_url.clone(),
        realm_theme_url: state.realm_theme_url(),
        inline_theme_css: state.inline_theme_css(),
    })
}

fn extract_ip(metadata: Option<&serde_json::Value>) -> Option<String> {
    metadata?
        .as_object()?
        .get("ip")?
        .as_str()
        .map(ToString::to_string)
}

fn security_action_label(action: &AuditAction) -> String {
    match action {
        AuditAction::LoginFailed => "Login failed".to_string(),
        AuditAction::LoginLocked => "Account locked".to_string(),
        AuditAction::IpLoginLimitExceeded => "Rate limit exceeded".to_string(),
        AuditAction::PasswordCompromisedRejected => "Compromised password".to_string(),
        AuditAction::AbuseDetected => "Abuse detected".to_string(),
        other => other.as_str().replace('_', " "),
    }
}

fn action_severity(action: &AuditAction) -> &'static str {
    match action {
        AuditAction::LoginLocked | AuditAction::AbuseDetected => "critical",
        AuditAction::PasswordCompromisedRejected | AuditAction::IpLoginLimitExceeded => "high",
        AuditAction::LoginFailed => "medium",
        _ => "low",
    }
}

fn format_timestamp_display(ts: Timestamp) -> String {
    let micros = ts.as_micros();
    let secs = micros / 1_000_000;
    let mins = (secs / 60) % 60;
    let hours = (secs / 3600) % 24;
    let days = secs / 86400;
    let jdn = days + 2_440_588;
    let (year, month, day) = jdn_to_ymd(jdn);
    format!("{year:04}-{month:02}-{day:02} {hours:02}:{mins:02}Z")
}

fn jdn_to_ymd(jdn: i64) -> (i64, i64, i64) {
    let f = jdn + 1401 + (((4 * jdn + 274_277) / 146_097) * 3) / 4 - 38;
    let e = 4 * f + 3;
    let g = (e % 1461) / 4;
    let h = 5 * g + 2;
    let day = (h % 153) / 5 + 1;
    let month = (h / 153 + 2) % 12 + 1;
    let year = e / 1461 - 4716 + (14 - month) / 12;
    (year, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{AuditMetadata, CreateAuditEvent, EmbeddedAuditEngine};
    use crate::storage::{EmbeddedStorageEngine, StorageConfig};

    #[tokio::test]
    async fn the_count_ends_at_its_limit_and_says_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()));
        let clock = Arc::new(crate::core::SystemClock);
        let audit = EmbeddedAuditEngine::new(Arc::new(storage.expect("storage")), clock);
        let audit: Arc<dyn AuditEngine> = Arc::new(audit);
        let realm = RealmId::generate();
        for (action, times) in [(AuditAction::LoginFailed, 4), (AuditAction::LoginLocked, 3)] {
            for n in 0..times {
                let event = CreateAuditEvent {
                    realm_id: realm.clone(),
                    actor: n.to_string(),
                    action: action.clone(),
                    resource_type: "user".to_string(),
                    resource_id: "u".to_string(),
                    metadata: Some(AuditMetadata::of(&serde_json::json!({ "ip": "192.0.2.1" }))),
                };
                crate::protocol::audit_log::record(audit.as_ref(), &event);
            }
        }
        let found = SecurityEvents::since(&audit, &realm, Timestamp::from_micros(0), 3).await;
        assert!(!found.unread);
        let counted: Vec<_> = found.counters.iter().map(|c| (c.count, c.capped)).collect();
        assert_eq!(
            counted,
            [(3, true), (3, false), (0, false), (0, false), (0, false)]
        );
        assert_eq!(found.by_address["192.0.2.1"], 6);
        assert_eq!(found.newest.len(), 7);
    }
}
