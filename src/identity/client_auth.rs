use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use crate::core::{ClientId, LockUnpoisoned, RealmId};
use crate::identity::oidc::{ClientCredentialsRequest, ClientCredentialsResponse};
use crate::identity::prelude::*;
use crate::identity::{IdentityError, IdentityFacade};

pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

pub fn presented_client_assertion<'a>(
    assertion_type: Option<&'a str>,
    assertion: Option<&'a str>,
) -> Result<Option<&'a str>, IdentityError> {
    let present = |field: Option<&'a str>| field.filter(|v| !v.trim().is_empty());
    match (present(assertion_type), present(assertion)) {
        (None, None) => Ok(None),
        (Some(CLIENT_ASSERTION_TYPE_JWT_BEARER), Some(jwt)) => Ok(Some(jwt)),
        _ => Err(IdentityError::InvalidClientAssertion {
            reason: format!(
                "client authentication by assertion requires client_assertion_type \
                 {CLIENT_ASSERTION_TYPE_JWT_BEARER} and a client_assertion"
            ),
        }),
    }
}

#[must_use]
pub fn assertion_named_client(
    assertion_type: Option<&str>,
    assertion: Option<&str>,
) -> Option<ClientId> {
    use base64::Engine as _;

    #[derive(serde::Deserialize)]
    struct Named {
        iss: String,
        sub: String,
    }

    let jwt = presented_client_assertion(assertion_type, assertion).ok()??;
    let mut parts = jwt.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let named: Named = serde_json::from_slice(&bytes).ok()?;
    if named.iss != named.sub {
        return None;
    }
    crate::identity::tokens::parse_issued_client_id(&named.sub)
}

const MAX_SECRET_DISPATCHES: usize = 3;

struct PreVerified {
    hash: String,
    secret_digest: [u8; 32],
    matched: bool,
}

struct SecretScope {
    preverified: Option<PreVerified>,
    unverified_hash: Option<String>,
}

thread_local! {
    static SCOPE: std::cell::RefCell<Option<SecretScope>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) enum ScopedArgon2 {
    NotScoped,
    Verified(bool),
    Redispatch,
}

pub(crate) fn scoped_argon2_verification(hash: &str, presented: &[u8]) -> ScopedArgon2 {
    SCOPE.with_borrow_mut(|scope| {
        let Some(scope) = scope.as_mut() else {
            return ScopedArgon2::NotScoped;
        };
        if let Some(pre) = &scope.preverified {
            let digest = sha256(presented);
            if pre.hash == hash
                && bool::from(subtle::ConstantTimeEq::ct_eq(
                    &pre.secret_digest[..],
                    &digest[..],
                ))
            {
                return ScopedArgon2::Verified(pre.matched);
            }
        }
        scope.unverified_hash = Some(hash.to_string());
        ScopedArgon2::Redispatch
    })
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

fn run_scoped<T>(
    preverified: Option<PreVerified>,
    call: impl FnOnce() -> Result<T, IdentityError>,
) -> (Result<T, IdentityError>, Option<String>) {
    struct Restore(Option<SecretScope>);
    impl Drop for Restore {
        fn drop(&mut self) {
            SCOPE.set(self.0.take());
        }
    }
    let _restore = Restore(SCOPE.replace(Some(SecretScope {
        preverified,
        unverified_hash: None,
    })));
    let result = call();
    let unverified = SCOPE.with_borrow_mut(|scope| scope.as_mut()?.unverified_hash.take());
    (result, unverified)
}

struct Remembered {
    hash: String,
    secret_mac: [u8; 32],
}

struct SecretMemory {
    key: zeroize::Zeroizing<[u8; 64]>,
    clients: Mutex<HashMap<(RealmId, ClientId), Remembered>>,
}

static SECRET_MEMORY: LazyLock<SecretMemory> = LazyLock::new(|| {
    use rand_core::RngCore as _;
    let mut key = zeroize::Zeroizing::new([0u8; 64]);
    rand_core::OsRng.fill_bytes(&mut key[..]);
    SecretMemory {
        key,
        clients: Mutex::new(HashMap::new()),
    }
});

impl SecretMemory {
    fn clients(&self) -> MutexGuard<'_, HashMap<(RealmId, ClientId), Remembered>> {
        self.clients.lock_unpoisoned()
    }

    fn mac(&self, secret: &[u8]) -> [u8; 32] {
        use hmac::Mac;
        let mut mac = <hmac::Hmac<sha2::Sha256> as Mac>::new((&*self.key).into());
        mac.update(secret);
        mac.finalize().into_bytes().into()
    }

    fn knows(&self, client: &(RealmId, ClientId), hash: &str, secret_mac: &[u8; 32]) -> bool {
        self.clients().get(client).is_some_and(|known| {
            known.hash == hash
                && bool::from(subtle::ConstantTimeEq::ct_eq(
                    &known.secret_mac[..],
                    &secret_mac[..],
                ))
        })
    }
}

pub(crate) fn forget_client_secret(realm_id: &RealmId, client_id: &ClientId) {
    SECRET_MEMORY
        .clients()
        .remove(&(realm_id.clone(), client_id.clone()));
}

async fn preverify(
    client: &(RealmId, ClientId),
    secret: &zeroize::Zeroizing<Vec<u8>>,
    hash: String,
) -> Result<PreVerified, IdentityError> {
    let secret_mac = SECRET_MEMORY.mac(secret);
    if SECRET_MEMORY.knows(client, &hash, &secret_mac) {
        return Ok(PreVerified {
            hash,
            secret_digest: sha256(secret),
            matched: true,
        });
    }
    let (for_gate, hash_for_gate) = (secret.clone(), hash.clone());
    let matched = crate::identity::gate()
        .run(move || crate::identity::credentials::verify_raw_secret(&for_gate, &hash_for_gate))
        .await??;
    if matched {
        SECRET_MEMORY.clients().insert(
            client.clone(),
            Remembered {
                hash: hash.clone(),
                secret_mac,
            },
        );
    }
    Ok(PreVerified {
        hash,
        secret_digest: sha256(secret),
        matched,
    })
}

pub async fn with_client_secret_gate<T, F>(
    engine: &Arc<dyn IdentityEngine>,
    realm_id: &RealmId,
    client_id: &ClientId,
    secret: Option<&str>,
    call: F,
) -> Result<T, IdentityError>
where
    F: Fn(&dyn IdentityEngine) -> Result<T, IdentityError>,
{
    let Some(secret) = secret else {
        return call(engine.as_ref());
    };
    let secret = zeroize::Zeroizing::new(secret.as_bytes().to_vec());
    let client = (realm_id.clone(), client_id.clone());
    let stored_argon2 = engine
        .get_client(realm_id, client_id)?
        .and_then(|client| client.client_secret_hash().map(str::to_string))
        .filter(|hash| !crate::identity::credentials::is_fast_client_secret_hash(hash));
    let mut preverified = None;
    if let Some(hash) = stored_argon2 {
        preverified = Some(preverify(&client, &secret, hash).await?);
    } else {
        forget_client_secret(realm_id, client_id);
    }
    for _ in 0..MAX_SECRET_DISPATCHES {
        let (result, unverified) = run_scoped(preverified.take(), || call(engine.as_ref()));
        match unverified {
            None => return result,
            Some(hash) => preverified = Some(preverify(&client, &secret, hash).await?),
        }
    }
    Err(IdentityError::KdfOverloaded {
        retry_after: std::time::Duration::from_secs(1),
    })
}

pub async fn authenticate_client(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    client_id: &ClientId,
    client_secret: Option<&str>,
) -> Result<(), IdentityError> {
    with_client_secret_gate(&identity.engine, realm_id, client_id, client_secret, |e| {
        e.authenticate_client(realm_id, client_id, client_secret)
    })
    .await
}

pub async fn authenticate_confidential_client(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    client_id: &ClientId,
    client_secret: Option<&str>,
) -> Result<(), IdentityError> {
    with_client_secret_gate(&identity.engine, realm_id, client_id, client_secret, |e| {
        e.authenticate_confidential_client(realm_id, client_id, client_secret)
    })
    .await
}

pub async fn client_credentials_token(
    identity: &IdentityFacade,
    realm_id: &RealmId,
    request: ClientCredentialsRequest,
) -> Result<ClientCredentialsResponse, IdentityError> {
    let assertion_attempted = !matches!(
        presented_client_assertion(
            request.client_assertion_type.as_deref(),
            request.client_assertion.as_deref(),
        ),
        Ok(None)
    );
    let secret = request
        .client_secret
        .as_deref()
        .filter(|_| !assertion_attempted);
    with_client_secret_gate(
        &identity.engine,
        realm_id,
        &request.client_id,
        secret,
        |e| e.client_credentials_token(realm_id, &request),
    )
    .await
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::audit::{AuditEngine, EmbeddedAuditEngine};
    use crate::core::{Clock, FakeClock, Timestamp};
    use crate::identity::credentials::{hash_verification_count, CredentialConfig};
    use crate::identity::{
        ClientTrustLevel, CreateRealmRequest, EmbeddedIdentityEngine, IdentityConfig,
        ImportClientRequest, RegisterClientRequest,
    };
    use crate::storage::{EmbeddedStorageEngine, StorageConfig, StorageEngine};

    const SECRET: &str = "caller-chosen-client-secret-1!";

    fn engine() -> (tempfile::TempDir, Arc<dyn IdentityEngine>, RealmId) {
        let dir = tempfile::tempdir().unwrap();
        let storage = Arc::new(
            EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf())).unwrap(),
        ) as Arc<dyn StorageEngine>;
        let clock = Arc::new(FakeClock::new(Timestamp::from_micros(1_000_000))) as Arc<dyn Clock>;
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&storage),
            Arc::clone(&clock),
        )) as Arc<dyn AuditEngine>;
        let engine = EmbeddedIdentityEngine::new(
            storage,
            clock,
            IdentityConfig {
                credential: CredentialConfig::fast_for_testing(),
                ..IdentityConfig::default()
            },
            audit,
        )
        .unwrap();
        let realm = engine
            .create_realm(&CreateRealmRequest {
                name: format!("client-auth-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .unwrap()
            .id()
            .clone();
        (dir, Arc::new(engine), realm)
    }

    fn argon2_client(engine: &Arc<dyn IdentityEngine>, realm: &RealmId) -> ClientId {
        engine
            .register_client(
                realm,
                &RegisterClientRequest {
                    client_name: "argon2".to_string(),
                    redirect_uris: vec!["https://app.example.com/cb".to_string()],
                    client_secret: Some(SECRET.to_string()),
                    grant_types: vec!["client_credentials".to_string()],
                    trust_level: ClientTrustLevel::FirstParty,
                    ..Default::default()
                },
            )
            .unwrap()
            .client_id()
            .clone()
    }

    #[tokio::test]
    async fn the_engine_call_runs_without_holding_a_kdf_permit() {
        let (_dir, engine, realm) = engine();
        let client = argon2_client(&engine, &realm);
        let (r, c) = (realm.clone(), client.clone());
        let permit_free_during_call =
            with_client_secret_gate(&engine, &realm, &client, Some(SECRET), move |e| {
                let free = crate::identity::gate().available_permits()
                    == crate::identity::gate().permits();
                e.authenticate_client(&r, &c, Some(SECRET))?;
                Ok(free)
            })
            .await
            .expect("the Argon2id client authenticates");
        assert!(
            permit_free_during_call,
            "the engine call must not hold a KDF permit; only the Argon2id verification may"
        );
    }

    #[tokio::test]
    async fn a_secret_rotated_to_argon2id_mid_call_is_not_verified_inline() {
        let (_dir, engine, realm) = engine();
        let client = ClientId::generate();
        let (r, c) = (realm.clone(), client.clone());
        let outcome = with_client_secret_gate(&engine, &realm, &client, Some(SECRET), move |e| {
            let _ = e.import_client(
                &r,
                &ImportClientRequest {
                    id: Some(c.clone()),
                    client_name: "rotated".to_string(),
                    redirect_uris: vec!["https://app.example.com/cb".to_string()],
                    client_secret: Some(SECRET.to_string()),
                    grant_types: vec!["client_credentials".to_string()],
                    slug: None,
                    trust_level: ClientTrustLevel::FirstParty,
                    declared_scopes: vec![],
                    consent_spans_orgs: false,
                    id_token_signed_response_alg: None,
                    ..Default::default()
                },
            );
            let before = hash_verification_count();
            let result = e.authenticate_client(&r, &c, Some(SECRET));
            Ok((result, hash_verification_count() - before))
        })
        .await
        .unwrap();
        let (result, inline_argon2) = outcome;
        result.expect("the rotated client authenticates once re-dispatched");
        assert_eq!(
            inline_argon2, 0,
            "Argon2id must never run inline on the calling (worker) thread"
        );
    }

    async fn argon2_runs(
        engine: &Arc<dyn IdentityEngine>,
        realm: &RealmId,
        client: &ClientId,
        secret: &str,
    ) -> (bool, u64) {
        let before = hash_verification_count();
        let accepted = with_client_secret_gate(engine, realm, client, Some(secret), |e| {
            e.authenticate_confidential_client(realm, client, Some(secret))
        })
        .await
        .is_ok();
        (accepted, hash_verification_count() - before)
    }

    fn declare_secret(
        engine: &Arc<dyn IdentityEngine>,
        realm: &RealmId,
        client: &ClientId,
        secret: &str,
    ) -> Result<(), IdentityError> {
        let declared = crate::identity::DeclaredClient {
            settings: crate::identity::UpdateClientRequest {
                grant_types: Some(vec!["client_credentials".to_string()]),
                ..Default::default()
            },
            client_secret: Some(secret.to_string()),
        };
        engine
            .update_client_from_config(realm, client, &declared)
            .map(drop)
    }

    #[tokio::test]
    async fn a_shed_check_of_the_declared_secret_changes_no_secret() {
        assert!(crate::identity::init_gate(crate::identity::KdfGateConfig {
            max_in_flight: 1,
            ..Default::default()
        }));
        let (_dir, engine, realm) = engine();
        let client = argon2_client(&engine, &realm);
        assert!(argon2_runs(&engine, &realm, &client, SECRET).await.0);

        let flood = crate::identity::gate().admit().await.unwrap();
        let shed = declare_secret(&engine, &realm, &client, SECRET);
        assert!(
            matches!(shed, Err(IdentityError::KdfOverloaded { .. })),
            "{shed:?}"
        );
        drop(flood);
        assert_eq!(
            argon2_runs(&engine, &realm, &client, SECRET).await,
            (true, 0),
            "the stored hash is still the remembered one"
        );
    }

    #[tokio::test]
    async fn a_verified_secret_costs_argon2id_once_until_the_stored_hash_changes() {
        let (_dir, engine, realm) = engine();
        let client = argon2_client(&engine, &realm);
        assert_eq!(
            argon2_runs(&engine, &realm, &client, SECRET).await,
            (true, 1)
        );
        assert_eq!(
            argon2_runs(&engine, &realm, &client, SECRET).await,
            (true, 0)
        );
        assert_eq!(
            argon2_runs(&engine, &realm, &client, "wrong").await,
            (false, 1),
            "a wrong secret takes the slow path"
        );
        assert_eq!(
            argon2_runs(&engine, &realm, &client, SECRET).await,
            (true, 0)
        );

        declare_secret(&engine, &realm, &client, "another-secret-of-the-file").unwrap();
        assert_eq!(
            argon2_runs(&engine, &realm, &client, SECRET).await,
            (false, 1),
            "the old secret is refused at once"
        );
        assert_eq!(
            argon2_runs(&engine, &realm, &client, "another-secret-of-the-file").await,
            (true, 1)
        );
    }

    #[tokio::test]
    async fn a_client_that_is_switched_off_does_not_pass_on_a_remembered_secret() {
        let (_dir, engine, realm) = engine();
        let client = argon2_client(&engine, &realm);
        assert!(argon2_runs(&engine, &realm, &client, SECRET).await.0);
        let archive = crate::identity::DeclaredClient {
            settings: crate::identity::UpdateClientRequest {
                status: Some(crate::identity::ApplicationStatus::Archived),
                ..Default::default()
            },
            client_secret: None,
        };
        engine
            .update_client_from_config(&realm, &client, &archive)
            .unwrap();
        assert!(!argon2_runs(&engine, &realm, &client, SECRET).await.0);
    }

    #[tokio::test]
    async fn two_realms_do_not_share_a_remembered_secret() {
        let (_dir, engine, realm) = engine();
        let client = argon2_client(&engine, &realm);
        let other = engine
            .create_realm(&CreateRealmRequest {
                name: format!("client-auth-{}", uuid::Uuid::new_v4()),
                config: None,
            })
            .unwrap()
            .id()
            .clone();
        engine
            .import_client(
                &other,
                &ImportClientRequest {
                    id: Some(client.clone()),
                    client_name: "argon2".to_string(),
                    client_secret: Some("secret-of-the-other-realm".to_string()),
                    grant_types: vec!["client_credentials".to_string()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(argon2_runs(&engine, &realm, &client, SECRET).await.0);
        assert_eq!(
            argon2_runs(&engine, &other, &client, SECRET).await,
            (false, 1)
        );
        assert_eq!(
            argon2_runs(&engine, &realm, &client, SECRET).await,
            (true, 0)
        );
    }

    fn jwt_with(payload: &serde_json::Value) -> String {
        use base64::Engine as _;
        let enc = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        format!(
            "{}.{}.{}",
            enc(r#"{"alg":"EdDSA"}"#),
            enc(&payload.to_string()),
            enc("sig")
        )
    }

    #[test]
    fn assertion_named_client_reads_sub_when_it_equals_iss() {
        let client = ClientId::generate();
        let id = client.as_uuid().to_string();
        let other = ClientId::generate().as_uuid().to_string();
        let jwt = jwt_with(&serde_json::json!({"iss": id, "sub": id}));
        let bearer = Some(CLIENT_ASSERTION_TYPE_JWT_BEARER);

        assert_eq!(assertion_named_client(bearer, Some(&jwt)), Some(client));

        let cases = [
            (
                bearer,
                jwt_with(&serde_json::json!({"iss": other, "sub": id})),
            ),
            (bearer, jwt_with(&serde_json::json!({"sub": id}))),
            (
                bearer,
                jwt_with(
                    &serde_json::json!({"iss": format!("client_{id}"), "sub": format!("client_{id}")}),
                ),
            ),
            (
                bearer,
                jwt_with(&serde_json::json!({"iss": "x", "sub": "x"})),
            ),
            (bearer, "a.b.c".to_string()),
            (bearer, format!("{jwt}.extra")),
            (Some("urn:x"), jwt.clone()),
            (None, jwt.clone()),
        ];
        for (i, (kind, assertion)) in cases.iter().enumerate() {
            assert_eq!(
                assertion_named_client(*kind, Some(assertion)),
                None,
                "case {i} must name no client"
            );
        }
        assert_eq!(assertion_named_client(bearer, None), None);
    }
}
