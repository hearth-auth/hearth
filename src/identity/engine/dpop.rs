use crate::core::RealmId;
use crate::identity::error::IdentityError;
use crate::identity::keys;

use super::{control, EmbeddedIdentityEngine};

impl EmbeddedIdentityEngine {
    pub(in crate::identity) fn add_blocked_dpop_jkt(
        &self,
        realm_id: &RealmId,
        jkt: &str,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        let key = keys::encode_blocked_dpop_jkt(jkt);
        self.storage
            .put(realm_id, &key, b"")
            .map_err(Self::storage_err)?;
        self.publish_control(Some(control::ControlOp::BlockJkt(jkt.to_string())));
        Ok(())
    }

    pub(in crate::identity) fn remove_blocked_dpop_jkt(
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
