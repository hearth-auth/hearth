use super::AuditEvent;
use crate::core::Timestamp;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditImportOutcome {
    pub imported: u64,
    pub duplicates: u64,
    pub restamped: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditImportPlan {
    last: Option<Timestamp>,
    newest: Option<Timestamp>,
    descending: bool,
}

impl AuditImportPlan {
    pub fn of(events: &[AuditEvent]) -> Self {
        let mut plan = Self::default();
        for event in events {
            plan.observe(event);
        }
        plan
    }

    pub fn observe(&mut self, event: &AuditEvent) {
        if self.last.is_some_and(|last| event.timestamp < last) {
            self.descending = true;
        }
        self.last = Some(event.timestamp);
        self.newest = self.newest.max(Some(event.timestamp));
    }

    pub fn ascending(&self) -> bool {
        !self.descending
    }

    pub fn newest(&self) -> Option<Timestamp> {
        self.newest
    }
}
