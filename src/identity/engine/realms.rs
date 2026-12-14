#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredSlugReservation {
    pub(super) slug: String,
    pub(super) expires_at_micros: i64,
}
