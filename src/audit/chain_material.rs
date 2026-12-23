use base64::Engine as _;
use zeroize::Zeroizing;

use super::{AuditError, ChainVerifier};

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

impl AuditChainMaterial {
    pub fn verifier(&self) -> Result<ChainVerifier, AuditError> {
        let key = base64::engine::general_purpose::STANDARD
            .decode(&self.chain_key_b64)
            .map(Zeroizing::new)
            .map_err(|e| AuditError::Serialization {
                reason: format!("the audit chain key is not base64: {e}"),
            })?;
        Ok(ChainVerifier::new(&key, &self.anchor))
    }
}
