use crate::audit::{AuditAction, AuditContext, AuditEngine};
use crate::core::{ClientId, RealmId};
use crate::identity::{IdentityError, IdentityFacade, OAuthClient, RegisterClientRequest};
use crate::protocol::proto::identity::v1 as pb;

pub(crate) fn created_client_record(
    client: &OAuthClient,
    request: &RegisterClientRequest,
) -> pb::OAuthClient {
    let mut record = pb::OAuthClient::from(client);
    record.client_secret = request
        .generated_client_secret
        .as_ref()
        .map(|g| g.expose().to_string());
    record
}

pub(crate) async fn regenerate_client_secret(
    identity: &IdentityFacade,
    audit: &dyn AuditEngine,
    realm_id: &RealmId,
    who: AuditContext,
    client_id: &ClientId,
) -> Result<pb::OAuthClient, IdentityError> {
    let secret = identity
        .regenerate_client_secret(realm_id, client_id)
        .await?;
    let client = identity
        .get_client(realm_id, client_id)
        .await?
        .ok_or(IdentityError::ClientNotFound)?;
    crate::protocol::audit_log::record_change(
        audit,
        who,
        realm_id,
        AuditAction::ClientUpdated,
        ("client", client_id.as_uuid()),
        &serde_json::json!({ "change": "client_secret_regenerated" }),
    );
    let mut record = pb::OAuthClient::from(&client);
    record.client_secret = Some(secret);
    Ok(record)
}
