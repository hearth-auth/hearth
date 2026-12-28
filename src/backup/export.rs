use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::ops::ControlFlow;
use std::sync::Arc;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::rand::{generate, SecureRandom, SystemRandom};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use tracing::instrument;
use zeroize::{Zeroize, Zeroizing};

use crate::audit::{AuditEngine, ChainBreaks};
use crate::core::{ExportVisitor, RealmId};
use crate::identity::prelude::*;
use crate::identity::{CredentialExport, Realm, User};
use crate::rbac::RbacEngine;
use crate::webhook::{WebhookEngine, WebhookQuery};

use super::stream::EncryptWriter;
use super::synced_writer::SyncedWriter;
use super::types::{ORGANIZATION_ROLES_MEMBER, USER_PERMISSIONS_MEMBER};
use super::{ArchiveWriter, BackupError, DekWrappingParams, RealmManifest, RecordCounts};

const DEK_WRAP_M_COST: u32 = 65_536;
const DEK_WRAP_T_COST: u32 = 3;
const DEK_WRAP_P_COST: u32 = 4;
const DEK_WRAP_COST_LIMITS: (u32, u32, u32) = (1024 * 1024, 32, 16);

#[derive(Clone, Debug, Default)]
pub struct ExportOptions {
    pub include_audit: bool,
    pub realm_filter: Option<Vec<RealmId>>,
}

pub struct BackupExporter {
    identity: Arc<dyn IdentityEngine>,
    audit: Arc<dyn AuditEngine>,
    rbac: Arc<dyn RbacEngine>,
    webhooks: Arc<dyn WebhookEngine>,
}

pub struct SnapshotExporter(BackupExporter);

impl SnapshotExporter {
    pub fn export_realm(
        &self,
        realm_id: &RealmId,
        writer: &mut ArchiveWriter,
        opts: &ExportOptions,
        dek: &[u8; 32],
    ) -> Result<RealmManifest, BackupError> {
        self.0.export_realm(realm_id, writer, opts, dek)
    }
}

impl BackupExporter {
    pub fn new(
        identity: Arc<dyn IdentityEngine>,
        audit: Arc<dyn AuditEngine>,
        rbac: Arc<dyn RbacEngine>,
        webhooks: Arc<dyn WebhookEngine>,
    ) -> Self {
        Self {
            identity,
            audit,
            rbac,
            webhooks,
        }
    }

    pub fn generate_dek() -> Result<[u8; 32], BackupError> {
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| BackupError::Crypto("DEK generation failed".into()))?;
        Ok(bytes)
    }

    pub fn wrap_dek(
        dek: &[u8; 32],
        passphrase: &SecretString,
    ) -> Result<(String, DekWrappingParams), BackupError> {
        Self::wrap_dek_at_cost(
            dek,
            passphrase,
            (DEK_WRAP_M_COST, DEK_WRAP_T_COST, DEK_WRAP_P_COST),
        )
    }

    pub(crate) fn wrap_dek_at_cost(
        dek: &[u8; 32],
        passphrase: &SecretString,
        (m_cost, t_cost, p_cost): (u32, u32, u32),
    ) -> Result<(String, DekWrappingParams), BackupError> {
        let rng = SystemRandom::new();
        let salt = generate::<[u8; 16]>(&rng)
            .map_err(|_| BackupError::Crypto("salt generation failed".into()))?
            .expose();
        let nonce_bytes = generate::<[u8; 12]>(&rng)
            .map_err(|_| BackupError::Crypto("nonce generation failed".into()))?
            .expose();
        let mut wk = derive_dek_wrapping_key_with_params(
            passphrase.expose_secret().as_bytes(),
            &salt,
            m_cost,
            t_cost,
            p_cost,
        )?;
        let unbound = UnboundKey::new(&AES_256_GCM, &wk)
            .map_err(|_| BackupError::Crypto("AES key init failed".into()))?;
        wk.zeroize();
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let mut blob = dek.to_vec();
        key.seal_in_place_append_tag(nonce, Aad::empty(), &mut blob)
            .map_err(|_| BackupError::Crypto("DEK wrap failed".into()))?;
        let mut full = Vec::with_capacity(12 + blob.len());
        full.extend_from_slice(&nonce_bytes);
        full.extend_from_slice(&blob);
        Ok((
            BASE64.encode(full),
            DekWrappingParams {
                salt_b64: BASE64.encode(salt),
                m_cost,
                t_cost,
                p_cost,
            },
        ))
    }

    pub fn unwrap_dek(
        wrapped_b64: &str,
        params: &DekWrappingParams,
        passphrase: &SecretString,
    ) -> Result<Zeroizing<[u8; 32]>, BackupError> {
        let (m_limit, t_limit, p_limit) = DEK_WRAP_COST_LIMITS;
        if params.m_cost > m_limit || params.t_cost > t_limit || params.p_cost > p_limit {
            return Err(BackupError::Crypto(format!(
                "the key derivation costs in the manifest are above the limits (m_cost {} of \
                 {m_limit}, t_cost {} of {t_limit}, p_cost {} of {p_limit}); Hearth never writes \
                 such an archive",
                params.m_cost, params.t_cost, params.p_cost
            )));
        }
        let blob = BASE64
            .decode(wrapped_b64)
            .map_err(|e| BackupError::Crypto(format!("wrapped DEK decode: {e}")))?;
        if blob.len() < 60 {
            return Err(BackupError::Crypto("wrapped DEK blob too short".into()));
        }
        let (nonce_bytes, ciphertext_tag) = blob.split_at(12);
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(nonce_bytes);
        let salt_bytes = BASE64
            .decode(&params.salt_b64)
            .map_err(|e| BackupError::Crypto(format!("salt decode: {e}")))?;
        let salt: [u8; 16] = salt_bytes
            .try_into()
            .map_err(|_| BackupError::Crypto("salt must be 16 bytes".into()))?;
        let mut wk = derive_dek_wrapping_key_with_params(
            passphrase.expose_secret().as_bytes(),
            &salt,
            params.m_cost,
            params.t_cost,
            params.p_cost,
        )?;
        let unbound = UnboundKey::new(&AES_256_GCM, &wk)
            .map_err(|_| BackupError::Crypto("AES key init failed".into()))?;
        wk.zeroize();
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key(nonce_arr);
        let mut buf = ciphertext_tag.to_vec();
        let plaintext = key
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map_err(|_| {
                BackupError::Crypto(
                    "DEK unwrap failed — wrong passphrase or corrupted archive".into(),
                )
            })?;
        if plaintext.len() != 32 {
            return Err(BackupError::Crypto(format!(
                "DEK must be 32 bytes, got {}",
                plaintext.len()
            )));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(plaintext);
        Ok(Zeroizing::new(dek))
    }

    pub fn snapshot(&self) -> Result<SnapshotExporter, BackupError> {
        let Some(storage) = self
            .identity
            .read_snapshot()
            .map_err(|e| BackupError::Engine(e.to_string()))?
        else {
            tracing::warn!("storage makes no snapshot; the export reads the live engines");
            return Ok(SnapshotExporter(Self {
                identity: Arc::clone(&self.identity),
                audit: Arc::clone(&self.audit),
                rbac: Arc::clone(&self.rbac),
                webhooks: Arc::clone(&self.webhooks),
            }));
        };
        let unsupported = |engine: &str| {
            BackupError::Engine(format!("the {engine} engine cannot read a snapshot"))
        };
        let rbac = self
            .rbac
            .read_view(Arc::clone(&storage))
            .ok_or_else(|| unsupported("RBAC"))?;
        let audit = self
            .audit
            .read_view(Arc::clone(&storage))
            .ok_or_else(|| unsupported("audit"))?;
        let webhooks = self
            .webhooks
            .read_view(Arc::clone(&storage))
            .ok_or_else(|| unsupported("webhook"))?;
        let identity = self
            .identity
            .read_view(storage, Arc::clone(&rbac), Arc::clone(&audit))
            .map_err(|e| BackupError::Engine(e.to_string()))?
            .ok_or_else(|| unsupported("identity"))?;
        Ok(SnapshotExporter(Self {
            identity,
            audit,
            rbac,
            webhooks,
        }))
    }

    #[instrument(skip(self, writer, opts, dek), fields(realm = %realm_id))]
    fn export_realm(
        &self,
        realm_id: &RealmId,
        writer: &mut ArchiveWriter,
        opts: &ExportOptions,
        dek: &[u8; 32],
    ) -> Result<RealmManifest, BackupError> {
        let realm = self
            .identity
            .get_realm(realm_id)
            .map_err(|e| engine_error(&e))?;
        let slug = realm
            .as_ref()
            .map_or_else(String::new, |r| slugify(r.name()));
        let slug = if slug.is_empty() {
            realm_id.as_uuid().to_string()
        } else if writer.holds_realm(&slug) {
            format!("{slug}-{}", realm_id.as_uuid())
        } else {
            slug
        };
        let prefix = format!("realms/{slug}");
        let mut counts = RecordCounts::default();
        let mut out = MemberOutput {
            writer,
            dek,
            prefix: &prefix,
        };

        self.export_realm_keys(realm_id, realm.as_ref(), &mut out)?;
        let audit_chain_included = self.export_audit(realm_id, opts, &mut out, &mut counts)?;
        self.export_principals(realm_id, &mut out, &mut counts)?;
        self.export_access_model(realm_id, &mut out, &mut counts)?;
        self.export_integrations(realm_id, &mut out, &mut counts)?;
        self.export_lifecycle_records(realm_id, &mut out, &mut counts)?;

        Ok(RealmManifest {
            realm_id: realm_id.as_uuid().to_string(),
            slug,
            record_counts: counts,
            audit_chain_included,
            direct_grants_included: true,
        })
    }

    fn export_realm_keys(
        &self,
        realm_id: &RealmId,
        realm: Option<&Realm>,
        out: &mut MemberOutput<'_>,
    ) -> Result<(), BackupError> {
        if let Some(r) = realm {
            out.bytes(
                "realm.json",
                &Zeroizing::new(serde_json::to_vec_pretty(
                    &r.clone().without_restore_state(),
                )?),
            )?;
        }

        let pkcs8 = Zeroizing::new(
            self.identity
                .export_realm_signing_key_pkcs8(realm_id)
                .map_err(|e| engine_error(&e))?,
        );
        out.bytes("signing_key.json", &pkcs8)?;

        if let Some(rsa_pkcs8) = self
            .identity
            .export_realm_id_token_rsa_key(realm_id)
            .map_err(|e| engine_error(&e))?
        {
            out.bytes("id_token_signing_key.json", &rsa_pkcs8)?;
        }
        Ok(())
    }

    fn export_audit(
        &self,
        realm_id: &RealmId,
        opts: &ExportOptions,
        out: &mut MemberOutput<'_>,
        counts: &mut RecordCounts,
    ) -> Result<bool, BackupError> {
        let mut audit_chain_included = false;
        if opts.include_audit {
            let material = self
                .audit
                .export_chain_material(realm_id)
                .map_err(|e| engine_error(&e))?;
            let mut verifier = material
                .as_ref()
                .map(crate::audit::AuditChainMaterial::verifier)
                .transpose()
                .map_err(|e| engine_error(&e))?;
            let mut breaks = ChainBreaks::default();
            let (events, spooled) = out.ndjson_spooled("audit.ndjson", |visit| {
                self.audit.export_events(realm_id, &mut |event| {
                    if let Some(verifier) = &mut verifier {
                        breaks.observe(verifier, &event);
                    }
                    visit(event)
                })
            })?;
            counts.audit_events = events;
            if !breaks.is_empty() {
                tracing::warn!(
                    realm_id = %realm_id.as_uuid(),
                    breaks = breaks.count(),
                    "the audit log of this realm does not match its own hashes: its chain breaks \
                     at {breaks}. A restore refuses this archive unless `hearth backup restore` \
                     runs with --accept-broken-audit-chain"
                );
            }
            if let Some(member) = spooled {
                let material = material.ok_or_else(|| {
                    BackupError::Engine(
                        "realm has audit events but no chain material; refusing to write an \
                         archive whose audit log cannot be verified on restore"
                            .to_string(),
                    )
                })?;
                out.bytes(
                    "audit_chain.json",
                    &Zeroizing::new(serde_json::to_vec(&material)?),
                )?;
                member.finish_into(out.writer)?;
                audit_chain_included = true;
            }
        }
        Ok(audit_chain_included)
    }

    fn export_principals(
        &self,
        realm_id: &RealmId,
        out: &mut MemberOutput<'_>,
        counts: &mut RecordCounts,
    ) -> Result<(), BackupError> {
        let mut credentials = 0;
        counts.users = out.ndjson("users.ndjson", |visit| {
            visit_users_with_credentials(self.identity.as_ref(), realm_id, visit, &mut credentials)
        })?;
        counts.credentials = credentials;

        counts.mfa_factors = out.ndjson("mfa_factors.ndjson", |visit| {
            self.identity.export_all_mfa_factors(realm_id, visit)
        })?;

        counts.clients = out.ndjson("clients.ndjson", |visit| {
            visit_offset_pages(visit, |page| {
                self.identity
                    .list_clients(realm_id, &page)
                    .map_err(|e| engine_error(&e))
            })
        })?;
        Ok(())
    }

    fn export_access_model(
        &self,
        realm_id: &RealmId,
        out: &mut MemberOutput<'_>,
        counts: &mut RecordCounts,
    ) -> Result<(), BackupError> {
        counts.permissions = out.ndjson("permissions.ndjson", |visit| {
            visit_vec(visit, self.rbac.export_all_permissions(realm_id))
        })?;

        counts.roles = out.ndjson("roles.ndjson", |visit| {
            visit_cursor_pages(visit, |cursor| {
                self.rbac
                    .list_roles(realm_id, cursor, 500)
                    .map(|p| (p.items, p.next_cursor))
                    .map_err(|e| engine_error(&e))
            })
        })?;

        counts.groups = out.ndjson("groups.ndjson", |visit| {
            visit_offset_pages(visit, |page| {
                self.rbac
                    .list_groups(realm_id, &page)
                    .map_err(|e| engine_error(&e))
            })
        })?;

        counts.organizations = out.ndjson("organizations.ndjson", |visit| {
            visit_offset_pages(visit, |page| {
                self.identity
                    .list_organizations(realm_id, &page)
                    .map_err(|e| engine_error(&e))
            })
        })?;

        counts.assignments = out.ndjson("assignments.ndjson", |visit| {
            self.rbac.visit_all_assignments(realm_id, visit)
        })?;

        counts.group_memberships = out.ndjson("group_memberships.ndjson", |visit| {
            self.rbac.export_all_group_memberships(realm_id, visit)
        })?;

        counts.organization_memberships =
            out.ndjson("organization_memberships.ndjson", |visit| {
                self.identity
                    .export_all_organization_memberships(realm_id, visit)
            })?;

        counts.user_permissions = out.ndjson(USER_PERMISSIONS_MEMBER, |visit| {
            self.rbac.export_all_user_permissions(realm_id, visit)
        })?;

        counts.organization_roles = out.ndjson(ORGANIZATION_ROLES_MEMBER, |visit| {
            self.rbac.export_all_organization_roles(realm_id, visit)
        })?;
        Ok(())
    }

    fn export_integrations(
        &self,
        realm_id: &RealmId,
        out: &mut MemberOutput<'_>,
        counts: &mut RecordCounts,
    ) -> Result<(), BackupError> {
        counts.consents = out.ndjson("consents.ndjson", |visit| {
            self.identity.export_all_consents(realm_id, visit)
        })?;

        counts.agents = out.ndjson("agents.ndjson", |visit| {
            visit_vec(visit, self.identity.export_all_agents(realm_id))
        })?;

        counts.identity_providers = out.ndjson("identity_providers.ndjson", |visit| {
            visit_vec(visit, self.identity.export_all_identity_providers(realm_id))
        })?;

        counts.federation_links = out.ndjson("federation_links.ndjson", |visit| {
            self.identity.export_all_federation_links(realm_id, visit)
        })?;

        counts.webhook_subscriptions = out.ndjson("webhook_subscriptions.ndjson", |visit| {
            visit_vec(
                visit,
                self.webhooks.list(&WebhookQuery {
                    realm_id: realm_id.clone(),
                    enabled_only: false,
                }),
            )
        })?;

        if let Some(saml_key) = self
            .identity
            .export_realm_saml_key(realm_id)
            .map_err(|e| engine_error(&e))?
        {
            out.bytes("saml_signing_key.json", &saml_key)?;
        }

        counts.scim_mappings = out.ndjson("scim_mappings.ndjson", |visit| {
            self.identity.export_all_scim_mappings(realm_id, visit)
        })?;
        Ok(())
    }

    fn export_lifecycle_records(
        &self,
        realm_id: &RealmId,
        out: &mut MemberOutput<'_>,
        counts: &mut RecordCounts,
    ) -> Result<(), BackupError> {
        counts.invitations = out.ndjson("invitations.ndjson", |visit| {
            self.identity.export_all_invitations(realm_id, visit)
        })?;

        counts.revocations = out.ndjson("revocations.ndjson", |visit| {
            self.identity.export_revocations(realm_id, visit)
        })?;

        counts.retiring_signing_keys = out.ndjson("retiring_signing_keys.json", |visit| {
            visit_vec(visit, self.identity.export_retiring_signing_keys(realm_id))
        })?;

        counts.retiring_id_token_signing_keys =
            out.ndjson("retiring_id_token_signing_keys.json", |visit| {
                visit_vec(
                    visit,
                    self.identity.export_retiring_id_token_rsa_keys(realm_id),
                )
            })?;

        counts.scopes = out.ndjson("scopes.ndjson", |visit| {
            visit_vec(visit, self.rbac.export_all_scopes(realm_id))
        })?;
        Ok(())
    }
}

fn engine_error(e: &dyn std::fmt::Display) -> BackupError {
    BackupError::Engine(e.to_string())
}

struct MemberOutput<'a> {
    writer: &'a mut ArchiveWriter,
    dek: &'a [u8; 32],
    prefix: &'a str,
}

impl MemberOutput<'_> {
    fn bytes(&mut self, name: &str, data: &[u8]) -> Result<(), BackupError> {
        let mut member = MemberWriter::new(
            format!("{}/{name}", self.prefix),
            self.dek,
            self.writer.keep_room,
        )?;
        member.out.write_all(data)?;
        member.finish_into(self.writer)
    }

    fn ndjson<T, E, F>(&mut self, name: &str, walk: F) -> Result<u64, BackupError>
    where
        T: Serialize,
        E: std::fmt::Display,
        F: FnOnce(&mut ExportVisitor<'_, T>) -> Result<(), E>,
    {
        let (records, member) = self.ndjson_spooled(name, walk)?;
        if let Some(member) = member {
            member.finish_into(self.writer)?;
        }
        Ok(records)
    }

    fn ndjson_spooled<T, E, F>(
        &mut self,
        name: &str,
        walk: F,
    ) -> Result<(u64, Option<MemberWriter>), BackupError>
    where
        T: Serialize,
        E: std::fmt::Display,
        F: FnOnce(&mut ExportVisitor<'_, T>) -> Result<(), E>,
    {
        let mut member = MemberWriter::new(
            format!("{}/{name}", self.prefix),
            self.dek,
            self.writer.keep_room,
        )?;
        let mut failure = None;
        walk(&mut |record: T| match member.record(&record) {
            Ok(()) => ControlFlow::Continue(()),
            Err(e) => {
                failure = Some(e);
                ControlFlow::Break(())
            }
        })
        .map_err(|e| BackupError::Engine(e.to_string()))?;
        if let Some(e) = failure {
            return Err(e);
        }
        let records = member.records;
        Ok((records, (records > 0).then_some(member)))
    }
}

#[derive(Serialize)]
struct UserLine {
    #[serde(flatten)]
    user: User,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<CredentialExport>,
}

const CREDENTIAL_QUEUE: usize = 256;

fn visit_users_with_credentials(
    identity: &dyn IdentityEngine,
    realm_id: &RealmId,
    visit: &mut ExportVisitor<'_, UserLine>,
    credentials: &mut u64,
) -> Result<(), BackupError> {
    let engine = |e: &dyn std::fmt::Display| BackupError::Engine(e.to_string());
    let (tx, rx) = std::sync::mpsc::sync_channel::<CredentialExport>(CREDENTIAL_QUEUE);
    std::thread::scope(|scope| {
        let credential_walk = scope.spawn(move || {
            identity.export_all_credentials(realm_id, &mut |credential| {
                if tx.send(credential).is_ok() {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            })
        });
        let mut join = CredentialJoin {
            rx,
            pending: None,
            last: None,
        };
        let mut last_user: Option<uuid::Uuid> = None;
        let mut failure = None;
        let walked = identity.export_all_users(realm_id, &mut |user| {
            let id = *user.id().as_uuid();
            if last_user.is_some_and(|prev| prev >= id) {
                failure = Some(BackupError::Engine(
                    "the user walk is not in the order of the user ID".to_string(),
                ));
                return ControlFlow::Break(());
            }
            last_user = Some(id);
            let credential = match join.take_for(id) {
                Ok(credential) => credential,
                Err(e) => {
                    failure = Some(e);
                    return ControlFlow::Break(());
                }
            };
            if credential.is_some() {
                *credentials += 1;
            }
            visit(UserLine { user, credential })
        });
        drop(join);
        let credential_walk = credential_walk
            .join()
            .map_err(|_| BackupError::Engine("the credential walk panicked".to_string()))?;
        walked.map_err(|e| engine(&e))?;
        if let Some(e) = failure {
            return Err(e);
        }
        credential_walk.map_err(|e| engine(&e))
    })
}

struct CredentialJoin {
    rx: std::sync::mpsc::Receiver<CredentialExport>,
    pending: Option<CredentialExport>,
    last: Option<uuid::Uuid>,
}

impl CredentialJoin {
    fn take_for(&mut self, id: uuid::Uuid) -> Result<Option<CredentialExport>, BackupError> {
        loop {
            let next = if let Some(credential) = self.pending.take() {
                credential
            } else {
                let Ok(credential) = self.rx.recv() else {
                    return Ok(None);
                };
                let owner = *credential.user_id.as_uuid();
                if self.last.is_some_and(|last| last >= owner) {
                    return Err(BackupError::Engine(
                        "the credential walk is not in the order of the user ID".to_string(),
                    ));
                }
                self.last = Some(owner);
                credential
            };
            match next.user_id.as_uuid().cmp(&id) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => return Ok(Some(next)),
                std::cmp::Ordering::Greater => {
                    self.pending = Some(next);
                    return Ok(None);
                }
            }
        }
    }
}

const SPOOL_BUFFER_LEN: usize = 64 * 1024;

struct MemberWriter {
    path: String,
    out: EncryptWriter<BufWriter<SyncedWriter<std::fs::File>>>,
    records: u64,
}

impl MemberWriter {
    fn new(path: String, dek: &[u8; 32], keep_room: bool) -> Result<Self, BackupError> {
        let spool = SyncedWriter::for_file(tempfile::tempfile()?, keep_room)?;
        let spool = BufWriter::with_capacity(SPOOL_BUFFER_LEN, spool);
        let out = EncryptWriter::new(spool, dek, &path)?;
        Ok(Self {
            path,
            out,
            records: 0,
        })
    }

    fn record<T: Serialize>(&mut self, record: &T) -> Result<(), BackupError> {
        serde_json::to_writer(&mut self.out, record)?;
        self.out.write_all(b"\n")?;
        self.records += 1;
        Ok(())
    }

    fn finish_into(self, writer: &mut ArchiveWriter) -> Result<(), BackupError> {
        let mut spool = self
            .out
            .finish()?
            .into_inner()
            .map_err(|e| BackupError::Io(e.into_error()))?
            .into_inner();
        let len = spool.stream_position()?;
        spool.seek(SeekFrom::Start(0))?;
        writer.add_reader(&self.path, len, spool)
    }
}

fn visit_vec<T, E: std::fmt::Display>(
    visit: &mut ExportVisitor<'_, T>,
    items: Result<Vec<T>, E>,
) -> Result<(), BackupError> {
    let items = items.map_err(|e| BackupError::Engine(e.to_string()))?;
    for item in items {
        if visit(item).is_break() {
            break;
        }
    }
    Ok(())
}

fn visit_cursor_pages<T, F>(visit: &mut ExportVisitor<'_, T>, fetch: F) -> Result<(), BackupError>
where
    F: Fn(Option<&str>) -> Result<(Vec<T>, Option<String>), BackupError>,
{
    let mut cursor: Option<String> = None;
    loop {
        let (items, next_cursor) = fetch(cursor.as_deref())?;
        for item in items {
            if visit(item).is_break() {
                return Ok(());
            }
        }
        match next_cursor {
            None => return Ok(()),
            Some(c) => cursor = Some(c),
        }
    }
}

fn visit_offset_pages<T, F>(visit: &mut ExportVisitor<'_, T>, fetch: F) -> Result<(), BackupError>
where
    F: Fn(crate::core::PageRequest) -> Result<crate::core::PagedResult<T>, BackupError>,
{
    let batch = crate::core::MAX_PAGE_LIMIT;
    let mut offset = 0u64;
    loop {
        let result = fetch(crate::core::PageRequest::new(offset, batch))?;
        let n = result.items.len() as u64;
        let total = result.total;
        for item in result.items {
            if visit(item).is_break() {
                return Ok(());
            }
        }
        if n == 0 || offset + n >= total {
            return Ok(());
        }
        offset += n;
    }
}

fn slugify(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    let mut prev_hyphen = false;
    for c in name.chars() {
        if c.is_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
            prev_hyphen = false;
        } else if !prev_hyphen && !slug.is_empty() {
            slug.push('-');
            prev_hyphen = true;
        }
    }
    slug.trim_end_matches('-').to_string()
}

fn derive_dek_wrapping_key_with_params(
    password: &[u8],
    salt: &[u8; 16],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32], BackupError> {
    let params = argon2::Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| BackupError::Crypto(format!("argon2 params: {e}")))?;
    let argon2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|e| BackupError::Crypto(format!("argon2 derivation: {e}")))?;
    Ok(key)
}

pub fn wrap_dek(
    dek: &[u8; 32],
    passphrase: &SecretString,
) -> Result<(String, DekWrappingParams), BackupError> {
    BackupExporter::wrap_dek(dek, passphrase)
}

pub fn unwrap_dek(
    wrapped_b64: &str,
    params: &DekWrappingParams,
    passphrase: &SecretString,
) -> Result<Zeroizing<[u8; 32]>, BackupError> {
    BackupExporter::unwrap_dek(wrapped_b64, params, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        EmbeddedStorageEngine, EntryVisitor, ScanEntry, StorageEngine, StorageError,
    };
    use std::collections::BTreeMap;

    #[test]
    fn generate_dek_produces_distinct_keys() {
        let a = BackupExporter::generate_dek().expect("dek a");
        let b = BackupExporter::generate_dek().expect("dek b");
        assert_ne!(a, b, "each generated DEK must be unique");
    }

    #[test]
    fn wrap_unwrap_dek_roundtrip() {
        let dek = BackupExporter::generate_dek().expect("generate DEK");
        let passphrase = secrecy::SecretString::new("test-passphrase-12345".into());
        let (wrapped_b64, params) = BackupExporter::wrap_dek(&dek, &passphrase).expect("wrap DEK");
        let recovered =
            BackupExporter::unwrap_dek(&wrapped_b64, &params, &passphrase).expect("unwrap DEK");
        assert_eq!(*recovered, dek, "unwrapped DEK must equal the original DEK");
    }

    #[test]
    fn unwrap_dek_with_wrong_passphrase_fails() {
        let dek = BackupExporter::generate_dek().expect("generate DEK");
        let correct = secrecy::SecretString::new("correct-passphrase".into());
        let wrong = secrecy::SecretString::new("wrong-passphrase".into());
        let (wrapped_b64, params) = BackupExporter::wrap_dek(&dek, &correct).expect("wrap DEK");
        let result = BackupExporter::unwrap_dek(&wrapped_b64, &params, &wrong);
        result.expect_err("unwrap with wrong passphrase must fail");
    }

    #[test]
    fn unwrap_dek_with_truncated_blob_fails() {
        let passphrase = secrecy::SecretString::new("passphrase".into());
        let params = DekWrappingParams {
            salt_b64: base64::engine::general_purpose::STANDARD.encode([0u8; 16]),
            m_cost: 8,
            t_cost: 1,
            p_cost: 1,
        };
        let short_blob = base64::engine::general_purpose::STANDARD.encode([0u8; 10]);
        let result = BackupExporter::unwrap_dek(&short_blob, &params, &passphrase);
        result.expect_err("truncated blob must be rejected");
    }

    #[test]
    fn wrap_dek_produces_distinct_outputs() {
        let dek = BackupExporter::generate_dek().expect("generate DEK");
        let passphrase = secrecy::SecretString::new("same-passphrase".into());
        let (b1, _) = BackupExporter::wrap_dek(&dek, &passphrase).expect("wrap 1");
        let (b2, _) = BackupExporter::wrap_dek(&dek, &passphrase).expect("wrap 2");
        assert_ne!(
            b1, b2,
            "each wrap must produce a distinct ciphertext (random nonce+salt)"
        );
    }

    #[test]
    fn a_member_spool_is_synced_as_it_is_written() {
        use super::super::synced_writer::SYNC_WINDOW;
        let dek = [7u8; 32];
        let mut member =
            MemberWriter::new("realms/r/users.ndjson".to_string(), &dek, false).expect("member");
        let line = "x".repeat(1_000);
        let mut most = 0;
        for _ in 0..(3 * SYNC_WINDOW / 1_000) {
            member.record(&line).expect("record");
            most = most.max(member.out.get_ref().get_ref().unsynced());
        }
        assert!(
            most < SYNC_WINDOW,
            "the spool had {most} unsynced bytes; the window is {SYNC_WINDOW}"
        );
    }

    struct UserReadCountingStorage {
        inner: Arc<EmbeddedStorageEngine>,
        user_reads: std::sync::atomic::AtomicUsize,
    }

    impl UserReadCountingStorage {
        fn count(&self, key: &[u8]) {
            if key.starts_with(&crate::identity::keys::user_id_scan_prefix()) {
                self.user_reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }

        fn take(&self) -> usize {
            self.user_reads.swap(0, std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl StorageEngine for UserReadCountingStorage {
        fn write_window(&self) -> std::time::Duration {
            self.inner.write_window()
        }

        fn get(&self, realm_id: &RealmId, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
            self.inner.get(realm_id, key)
        }

        fn put(&self, realm_id: &RealmId, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
            self.inner.put(realm_id, key, value)
        }

        fn delete(&self, realm_id: &RealmId, key: &[u8]) -> Result<(), StorageError> {
            self.inner.delete(realm_id, key)
        }

        fn scan(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<ScanEntry>, StorageError> {
            let entries = self.inner.scan(realm_id, start, end)?;
            for entry in &entries {
                self.count(&entry.key);
            }
            Ok(entries)
        }

        fn scan_keys(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
        ) -> Result<Vec<Vec<u8>>, StorageError> {
            let keys = self.inner.scan_keys(realm_id, start, end)?;
            for key in &keys {
                self.count(key);
            }
            Ok(keys)
        }

        fn visit_keys(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
            visit: &mut dyn FnMut(&[u8]) -> std::ops::ControlFlow<()>,
        ) -> Result<(), StorageError> {
            self.inner.visit_keys(realm_id, start, end, &mut |key| {
                self.count(key);
                visit(key)
            })
        }

        fn visit_entries(
            &self,
            realm_id: &RealmId,
            start: &[u8],
            end: &[u8],
            visit: &mut EntryVisitor<'_>,
        ) -> Result<(), StorageError> {
            self.inner
                .visit_entries(realm_id, start, end, &mut |key, value| {
                    self.count(key);
                    visit(key, value)
                })
        }

        fn list_realms(&self) -> Result<Vec<RealmId>, StorageError> {
            self.inner.list_realms()
        }

        fn begin_snapshot_restore(&self, snapshot_id: &str) -> Result<(), StorageError> {
            self.inner.begin_snapshot_restore(snapshot_id)
        }

        fn complete_snapshot_restore(&self) -> Result<(), StorageError> {
            self.inner.complete_snapshot_restore()
        }
    }

    #[test]
    fn export_reads_each_user_record_a_bounded_number_of_times() {
        use crate::audit::EmbeddedAuditEngine;
        use crate::core::{Clock, SystemClock};
        use crate::identity::{
            CreateRealmRequest, CreateUserRequest, CredentialConfig, EmbeddedIdentityEngine,
            IdentityConfig,
        };
        use crate::rbac::EmbeddedRbacEngine;
        use crate::storage::StorageConfig;
        use crate::webhook::EmbeddedWebhookEngine;

        let dir = tempfile::tempdir().expect("tempdir");
        let storage = Arc::new(UserReadCountingStorage {
            inner: Arc::new(
                EmbeddedStorageEngine::open(StorageConfig::dev(dir.path().to_path_buf()))
                    .expect("open storage"),
            ),
            user_reads: std::sync::atomic::AtomicUsize::new(0),
        });
        let shared = Arc::clone(&storage) as Arc<dyn StorageEngine>;
        let clock = Arc::new(SystemClock) as Arc<dyn Clock>;
        let rbac = Arc::new(EmbeddedRbacEngine::new(
            Arc::clone(&shared),
            Arc::clone(&clock),
        ));
        let audit = Arc::new(EmbeddedAuditEngine::new(
            Arc::clone(&shared),
            Arc::clone(&clock),
        ));
        let identity = Arc::new(
            EmbeddedIdentityEngine::with_rbac(
                Arc::clone(&shared),
                Arc::clone(&clock),
                IdentityConfig {
                    credential: CredentialConfig::fast_for_testing(),
                    ..IdentityConfig::default()
                },
                Arc::clone(&rbac) as Arc<dyn RbacEngine>,
                Arc::clone(&audit) as Arc<dyn AuditEngine>,
            )
            .expect("identity engine"),
        );
        let webhooks = Arc::new(EmbeddedWebhookEngine::new(
            Arc::clone(&shared),
            Arc::clone(&clock),
        ));

        let realm = identity
            .create_realm(&CreateRealmRequest {
                name: "user-read-count".into(),
                config: None,
            })
            .expect("create realm")
            .id()
            .clone();
        let users = 3 * crate::core::MAX_PAGE_LIMIT as usize + 1;
        for i in 0..users {
            identity
                .create_user(
                    &realm,
                    &CreateUserRequest {
                        email: format!("user-{i}@user-read-count.example"),
                        display_name: format!("User {i}"),
                        first_name: "User".into(),
                        last_name: "Count".into(),
                        attributes: BTreeMap::new(),
                    },
                )
                .expect("create user");
        }

        let exporter = BackupExporter::new(identity, audit, rbac, webhooks)
            .snapshot()
            .expect("snapshot");
        let archive = tempfile::NamedTempFile::new().expect("tempfile");
        let mut writer = crate::backup::BackupArchive::create(archive.path()).expect("archive");
        let dek = BackupExporter::generate_dek().expect("generate DEK");
        storage.take();
        let manifest = exporter
            .export_realm(&realm, &mut writer, &ExportOptions::default(), &dek)
            .expect("export realm");

        let reads = storage.take();
        assert_eq!(
            manifest.record_counts.users, users as u64,
            "every user is in the archive"
        );
        assert!(
            reads <= 2 * users,
            "the export read {reads} user records for {users} users"
        );
    }
}
