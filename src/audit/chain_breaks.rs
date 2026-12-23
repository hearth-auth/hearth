use super::{AuditEvent, ChainVerifier};

const LISTED: usize = 100;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChainBreaks {
    events: u64,
    count: u64,
    listed: Vec<String>,
}

impl ChainBreaks {
    pub fn observe(&mut self, verifier: &mut ChainVerifier, event: &AuditEvent) {
        self.events += 1;
        if verifier.check(event) {
            return;
        }
        verifier.go_on_after(event);
        self.count += 1;
        if self.listed.len() < LISTED {
            self.listed
                .push(format!("event {} ({})", self.events, event.id.as_uuid()));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn listed(&self) -> &[String] {
        &self.listed
    }
}

impl std::fmt::Display for ChainBreaks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.listed.join(", "))?;
        let more = self.count - self.listed.len() as u64;
        if more > 0 {
            write!(f, " and {more} more")?;
        }
        Ok(())
    }
}
