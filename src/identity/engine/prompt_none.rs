pub(super) const PROMPT_NONE_WINDOW_MICROS: i64 = 60 * 60 * 1_000_000;

pub(super) const PROMPT_NONE_MAX_PROBES: u32 = 50;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(super) struct StoredPromptNoneTracker {
    pub(super) count: u32,
    pub(super) window_start_micros: i64,
}
