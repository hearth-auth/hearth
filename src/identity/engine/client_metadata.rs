use crate::core::{RealmId, UserId};
use crate::identity::client_metadata::{self, client_id_of_url, refused, FRESH_MICROS};
use crate::identity::error::IdentityError;
use crate::identity::federation::FederationHttpTransport;
use crate::identity::keys;
use crate::identity::oidc::{
    default_grant_types, ClientTrustLevel, MetadataDocument, OAuthClient, RegisterClientRequest,
    UpdateClientRequest,
};
use crate::identity::prelude::*;

use super::prompt_none::StoredPromptNoneTracker;
use super::EmbeddedIdentityEngine;

const READS_WINDOW_MICROS: i64 = 10 * 60 * 1_000_000;
const MAX_READS_PER_USER: u32 = 10;
pub(super) const MAX_CONCURRENT_READS: usize = 16;
static READ_PERMITS: tokio::sync::Semaphore =
    tokio::sync::Semaphore::const_new(MAX_CONCURRENT_READS);

impl EmbeddedIdentityEngine {
    pub(super) fn read_metadata_client(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        url: &str,
        http: &dyn FederationHttpTransport,
    ) -> Result<OAuthClient, IdentityError> {
        let client_id =
            client_id_of_url(url).ok_or_else(|| refused("its address is not allowed"))?;
        if !self.accepts_metadata_documents(realm_id)? {
            return Err(refused("this realm does not accept them"));
        }
        let now = self.clock.now();
        let known = self.get_client(realm_id, &client_id)?;
        let fresh = known
            .as_ref()
            .and_then(OAuthClient::metadata_document)
            .is_some_and(|d| now.as_micros() < d.read_at.as_micros().saturating_add(FRESH_MICROS));
        if let Some(client) = known.as_ref().filter(|_| fresh) {
            return Ok(client.clone());
        }
        let _permit = READ_PERMITS
            .try_acquire()
            .map_err(|_| refused("the server is reading too many of them; try again"))?;
        self.count_metadata_read(realm_id, user_id)?;
        let metadata = client_metadata::fetch(http, url)?;
        let document = MetadataDocument {
            url: url.to_string(),
            read_at: now,
        };
        let cors_origins = client_metadata::web_origins(&metadata.redirect_uris);
        if known.is_some() {
            let changes = UpdateClientRequest {
                cors_origins: Some(cors_origins),
                client_name: Some(metadata.name),
                redirect_uris: Some(metadata.redirect_uris),
                ..UpdateClientRequest::default()
            };
            return self.rewrite_client(realm_id, &client_id, &changes, None, Some(document));
        }
        let request = RegisterClientRequest {
            cors_origins,
            client_name: metadata.name,
            redirect_uris: metadata.redirect_uris,
            grant_types: default_grant_types(),
            require_consent: true,
            slug: Some(client_id.as_uuid().to_string()),
            trust_level: ClientTrustLevel::ThirdParty,
            ..RegisterClientRequest::default()
        };
        self.store_client_as(realm_id, &client_id, &request, Some(document))
    }

    pub(super) fn refuse_unaccepted_metadata_client(
        &self,
        realm_id: &RealmId,
        client: &OAuthClient,
    ) -> Result<(), IdentityError> {
        if client.metadata_document().is_some() && !self.accepts_metadata_documents(realm_id)? {
            return Err(IdentityError::InvalidClient);
        }
        Ok(())
    }

    fn accepts_metadata_documents(&self, realm_id: &RealmId) -> Result<bool, IdentityError> {
        self.require_active_realm(realm_id)?;
        Ok(self
            .get_realm(realm_id)?
            .is_some_and(|realm| realm.config().client_id_metadata_documents))
    }

    fn count_metadata_read(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let key = keys::encode_client_metadata_reads(user_id);
        let lock = self.token_redemption_lock(&format!("client-metadata:{}", user_id.as_uuid()));
        let _guard = lock.lock().expect("client metadata lock");
        let now = self.clock.now().as_micros();
        let mut reads = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .and_then(|bytes| serde_json::from_slice::<StoredPromptNoneTracker>(&bytes).ok())
            .filter(|reads| now - reads.window_start_micros < READS_WINDOW_MICROS)
            .unwrap_or(StoredPromptNoneTracker {
                count: 0,
                window_start_micros: now,
            });
        if reads.count >= MAX_READS_PER_USER {
            return Err(IdentityError::RateLimited);
        }
        reads.count += 1;
        let bytes = serde_json::to_vec(&reads).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        self.storage
            .put(realm_id, &key, &bytes)
            .map_err(Self::storage_err)
    }
}
