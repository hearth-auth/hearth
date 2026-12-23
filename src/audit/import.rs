#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AuditImportOutcome {
    pub imported: u64,
    pub duplicates: u64,
    pub restamped: bool,
}
