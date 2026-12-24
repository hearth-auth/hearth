use std::cell::RefCell;

use super::{Actor, AuditContext, AuditMetadata, CreateAuditEvent};

thread_local! {
    static ACTING: RefCell<Option<AuditContext>> = const { RefCell::new(None) };
}

struct Restore(Option<AuditContext>);

impl Drop for Restore {
    fn drop(&mut self) {
        ACTING.set(self.0.take());
    }
}

pub fn acting_as<T>(who: Option<AuditContext>, call: impl FnOnce() -> T) -> T {
    let _restore = Restore(ACTING.replace(who));
    call()
}

pub(super) fn attribute(mut event: CreateAuditEvent) -> CreateAuditEvent {
    ACTING.with_borrow(|acting| {
        let Some(acting) = acting else {
            return;
        };
        let replaced = std::mem::replace(&mut event.actor, acting.actor.label());
        let mut metadata = acting.metadata.clone();
        let nobody = [Actor::System, Actor::Anonymous].map(|a| a.label());
        if replaced != event.actor && !nobody.contains(&replaced) {
            let subject = Subject { subject: &replaced };
            metadata = Some(match metadata {
                Some(m) => m.with(&subject),
                None => AuditMetadata::of(&subject),
            });
        }
        event.metadata = match (metadata, event.metadata.take()) {
            (Some(outer), Some(own)) => Some(outer.with(&own.into_json())),
            (outer, own) => own.or(outer),
        };
    });
    event
}

#[derive(serde::Serialize)]
struct Subject<'a> {
    subject: &'a str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::AuditAction;
    use crate::core::{RealmId, UserId};

    #[derive(serde::Serialize)]
    struct Fields {
        via: &'static str,
    }

    fn event(actor: &Actor, metadata: Option<AuditMetadata>) -> CreateAuditEvent {
        CreateAuditEvent {
            realm_id: RealmId::generate(),
            actor: actor.label(),
            action: AuditAction::MfaDisabled,
            resource_type: "user".to_string(),
            resource_id: "u".to_string(),
            metadata,
        }
    }

    fn admin(id: &UserId) -> AuditContext {
        AuditContext {
            actor: Actor::User(id.clone()),
            metadata: Some(AuditMetadata::of(&Fields { via: "admin_api" })),
        }
    }

    fn json(event: CreateAuditEvent) -> String {
        event
            .metadata
            .map_or_else(String::new, |m| m.into_json().to_string())
    }

    #[test]
    fn an_event_outside_a_scope_is_unchanged() {
        let user = Actor::User(UserId::generate());
        let written = attribute(event(&user, None));
        assert_eq!(written.actor, user.label());
        assert_eq!(json(written), "");
    }

    #[test]
    fn a_system_event_takes_the_acting_person_and_their_metadata() {
        let id = UserId::generate();
        let written = acting_as(Some(admin(&id)), || attribute(event(&Actor::System, None)));
        assert_eq!(written.actor, id.as_uuid().to_string());
        assert_eq!(json(written), r#"{"via":"admin_api"}"#);
    }

    #[test]
    fn a_replaced_user_stays_in_the_event_as_its_subject() {
        let id = UserId::generate();
        let owner = Actor::User(UserId::generate());
        let written = acting_as(Some(admin(&id)), || attribute(event(&owner, None)));
        assert_eq!(written.actor, id.as_uuid().to_string());
        assert_eq!(
            json(written),
            format!(r#"{{"subject":"{}","via":"admin_api"}}"#, owner.label())
        );
    }

    #[test]
    fn a_replaced_actor_without_an_account_stays_as_the_subject() {
        let id = UserId::generate();
        let command = CreateAuditEvent {
            actor: "cli".to_string(),
            ..event(&Actor::System, None)
        };
        let written = acting_as(Some(admin(&id)), || attribute(command));
        assert_eq!(written.actor, id.as_uuid().to_string());
        assert_eq!(json(written), r#"{"subject":"cli","via":"admin_api"}"#);
    }

    #[test]
    fn a_field_of_the_event_itself_wins() {
        let id = UserId::generate();
        let own = AuditMetadata::of(&Fields { via: "engine" });
        let written = acting_as(Some(admin(&id)), || {
            attribute(event(&Actor::System, Some(own)))
        });
        assert_eq!(json(written), r#"{"via":"engine"}"#);
    }

    #[test]
    fn a_scope_ends_when_its_call_panics() {
        let id = UserId::generate();
        let panicked =
            std::panic::catch_unwind(|| acting_as(Some(admin(&id)), || panic!("engine bug")));
        assert!(panicked.is_err(), "the call panics");
        let after = attribute(event(&Actor::System, None));
        assert_eq!(after.actor, "system");
    }
}
