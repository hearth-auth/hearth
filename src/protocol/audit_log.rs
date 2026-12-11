use crate::audit::{AuditAction, AuditEngine, AuditFailurePolicy, CreateAuditEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LossSeverity {
    Error,
    Warn,
}

pub(crate) fn loss_severity(action: &AuditAction) -> LossSeverity {
    match action.failure_policy() {
        AuditFailurePolicy::FailOperation => LossSeverity::Error,
        AuditFailurePolicy::LogOnly => LossSeverity::Warn,
    }
}

pub(crate) fn record(audit: &dyn AuditEngine, event: &CreateAuditEvent) {
    let Err(e) = audit.append(event) else {
        return;
    };
    if matches!(e, crate::audit::AuditError::UnknownRealm) {
        tracing::debug!(
            realm_id = %event.realm_id,
            action = %event.action,
            "audit event for an unknown realm not recorded"
        );
        return;
    }
    match loss_severity(&event.action) {
        LossSeverity::Error => tracing::error!(
            realm_id = %event.realm_id,
            action = %event.action,
            resource_type = %event.resource_type,
            resource_id = %event.resource_id,
            error = %e,
            "audit append failed for a security-sensitive action; the operation \
             completed but no audit record exists for it"
        ),
        LossSeverity::Warn => tracing::warn!(
            realm_id = %event.realm_id,
            action = %event.action,
            resource_type = %event.resource_type,
            resource_id = %event.resource_id,
            error = %e,
            "audit append failed; the operation completed but no audit record \
             exists for it"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    #[test]
    fn loss_severity_follows_the_actions_own_failure_policy() {
        assert_eq!(
            loss_severity(&AuditAction::UserDeleted),
            LossSeverity::Error,
            "a destructive action's lost trail must log at error"
        );
        assert_eq!(loss_severity(&AuditAction::UserUpdated), LossSeverity::Warn);
    }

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
