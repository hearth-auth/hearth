use crate::audit::{
    Actor, AuditAction, AuditContext, AuditEngine, AuditMetadata, CreateAuditEvent,
};
use crate::core::RealmId;

pub(crate) use crate::audit::record::record;

pub(crate) fn record_change(
    audit: &dyn AuditEngine,
    who: AuditContext,
    realm_id: &RealmId,
    action: AuditAction,
    (resource_type, resource_id): (&str, &uuid::Uuid),
    fields: &impl serde::Serialize,
) {
    record(
        audit,
        &CreateAuditEvent {
            realm_id: realm_id.clone(),
            actor: who.actor.label(),
            action,
            resource_type: resource_type.to_string(),
            resource_id: resource_id.to_string(),
            metadata: who.metadata.map(|m| m.with(fields)),
        },
    );
}

pub(crate) fn actor_named(
    identity: &crate::identity::IdentityFacade,
    realms: &[&RealmId],
    name: &str,
) -> Result<String, String> {
    let mut ids = Vec::new();
    for realm in realms.iter().filter(|_| name.contains('@')) {
        if let Some(user) = identity
            .get_user_by_email(realm, name)
            .map_err(|e| e.to_string())?
        {
            ids.push(Actor::User(user.id().clone()).label());
        }
    }
    ids.sort_unstable();
    ids.dedup();
    match &ids[..] {
        [] => Ok(name.strip_prefix("user_").unwrap_or(name).to_string()),
        [id] => Ok(id.clone()),
        several => Err(format!(
            "more than one account has the address {name}; search with one of the user IDs: {}",
            several.join(", ")
        )),
    }
}

pub(crate) fn agent_filter(value: Option<&str>) -> Result<Option<String>, String> {
    let value = value.map(str::trim).filter(|v| !v.is_empty());
    let read = |asked: &str| {
        let bare = asked.strip_prefix("client_").unwrap_or(asked);
        let id = bare.parse::<crate::core::AgentId>();
        id.map(|id| id.to_string())
            .map_err(|_| format!("agent_id must be the ID of an agent, not '{asked}'"))
    };
    value.map(read).transpose()
}

pub(crate) fn tool_filter(value: Option<&str>) -> Option<String> {
    let value = value.map(str::trim).filter(|v| !v.is_empty());
    value.map(str::to_owned)
}

#[derive(serde::Serialize)]
struct ClientAddress<'a> {
    ip: &'a str,
}

pub(crate) fn signing_in(actor: Actor, ip: Option<&str>) -> AuditContext {
    AuditContext {
        actor,
        metadata: ip.map(|ip| AuditMetadata::of(&ClientAddress { ip })),
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n == "generated") {
                    continue;
                }
                rust_sources(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn every_protocol_audit_write_goes_through_record() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/protocol");
        let mut files = Vec::new();
        rust_sources(&root, &mut files);
        assert!(
            files.len() > 20,
            "the scan found only {} files under {}: the walk is broken, not the code",
            files.len(),
            root.display()
        );

        let call = concat!("audit", ".append(");
        let mut offenders = Vec::new();
        for file in &files {
            let text = std::fs::read_to_string(file).expect("read source");
            let joined: String = text.split_whitespace().collect();
            if joined.contains(call) {
                offenders.push(file.display().to_string());
            }
        }

        assert_eq!(
            offenders,
            Vec::<String>::new(),
            "these files append audit events themselves; call `crate::protocol::audit_log::record`"
        );
    }
}
