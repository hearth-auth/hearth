use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;

use super::{control, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(in crate::identity) fn block_dpop_jkt_inner(
        &self,
        realm_id: &RealmId,
        jkt: &str,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_blocked_dpop_jkt(jkt);
        self.storage
            .put(realm_id, &key, b"")
            .map_err(Self::storage_err)?;
        self.publish_control(Some(control::ControlOp::BlockJkt(jkt.to_string())));
        Ok(())
    }

    pub(in crate::identity) fn unblock_dpop_jkt_inner(
        &self,
        realm_id: &RealmId,
        jkt: &str,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_blocked_dpop_jkt(jkt);
        self.storage
            .delete(realm_id, &key)
            .map_err(Self::storage_err)?;
        self.publish_control(Some(control::ControlOp::UnblockJkt(jkt.to_string())));
        Ok(())
    }
}
