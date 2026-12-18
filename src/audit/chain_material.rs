#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct AuditChainMaterial {
    pub chain_key_b64: String,
    pub anchor: String,
}

impl std::fmt::Debug for AuditChainMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditChainMaterial")
            .field("chain_key_b64", &"[REDACTED]")
            .field("anchor", &self.anchor)
            .finish()
    }
}
