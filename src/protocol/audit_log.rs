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
    fn no_protocol_audit_write_discards_its_result() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/protocol");
        let mut files = Vec::new();
        rust_sources(&root, &mut files);
        assert!(
            files.len() > 20,
            "the scan found only {} files under {} — the walk is broken, not the code",
            files.len(),
            root.display()
        );

        let discard = concat!("let ", "_ = ");
        let mut offenders = Vec::new();
        for file in &files {
            let Ok(text) = std::fs::read_to_string(file) else {
                continue;
            };
            for (i, line) in text.lines().enumerate() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("//") {
                    continue;
                }
                if trimmed.starts_with(discard) && trimmed.contains("audit.append(") {
                    offenders.push(format!("{}:{}", file.display(), i + 1));
                }
            }
        }

        assert!(
            offenders.is_empty(),
            "{} protocol-layer audit write(s) discard their Result with no log line. \
             Route them through `crate::protocol::audit_log::record` instead:\n  {}",
            offenders.len(),
            offenders.join("\n  ")
        );
    }
}
