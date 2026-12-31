use crate::audit::AuditContext;
use crate::core::{ImportOutcome, RealmId, UserId};
use crate::identity::migration::cross_realm::{
    CrossRealmMigrateOptions, CrossRealmMigrationReport,
};
use crate::identity::migration::MigrationHistoryRecord;
use crate::identity::{
    AgentExport, ConsentExport, CredentialExport, FederationLinkExport, IdentityError,
    ImportClientRequest, ImportRecords, ImportUserRequest, MfaFactorExport, OAuthClient,
    Organization, OrganizationInvitation, OrganizationMembership, RetiringSigningKeyExport,
    RevocationExport, ScimMappingExport, User, Webhook,
};

pub trait RecordEngine: Send + Sync {
    fn password_pepper_versions(&self) -> Vec<u32>;

    fn import_organization(
        &self,
        realm_id: &RealmId,
        org: &Organization,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn check_importable_hash(
        &self,
        realm_id: &RealmId,
        phc_string: &str,
    ) -> Result<(), IdentityError>;

    fn import_user(
        &self,
        realm_id: &RealmId,
        request: &ImportUserRequest,
    ) -> Result<User, IdentityError>;

    fn import_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
        audit_ctx: &AuditContext,
    ) -> Vec<Result<User, IdentityError>>;

    fn restore_users(
        &self,
        realm_id: &RealmId,
        requests: &[ImportUserRequest],
    ) -> Vec<Result<User, IdentityError>>;

    fn import_admin_user(&self, request: &ImportUserRequest) -> Result<User, IdentityError>;

    fn import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<OAuthClient, IdentityError>;

    fn validate_import_client(
        &self,
        realm_id: &RealmId,
        request: &ImportClientRequest,
    ) -> Result<(), IdentityError>;

    fn export_all_users(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, User>,
    ) -> Result<(), IdentityError>;

    fn export_all_credentials(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, CredentialExport>,
    ) -> Result<(), IdentityError>;

    fn export_all_mfa_factors(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, MfaFactorExport>,
    ) -> Result<(), IdentityError>;

    fn export_totp_factor(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<MfaFactorExport>, IdentityError>;

    fn move_realm_users(
        &self,
        source: &RealmId,
        destination: &RealmId,
        opts: &CrossRealmMigrateOptions,
    ) -> Result<CrossRealmMigrationReport, IdentityError>;

    fn realm_move_history(&self) -> Result<Vec<MigrationHistoryRecord>, IdentityError>;

    fn check_room_for_user(&self, realm_id: &RealmId) -> Result<(), IdentityError>;

    fn remove_moved_user(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError>;

    fn remove_unfinished_copy(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError>;

    fn import_mfa_factor(
        &self,
        realm_id: &RealmId,
        factor: &MfaFactorExport,
        overwrite: bool,
    ) -> Result<crate::core::ImportOutcome, IdentityError>;

    fn preview_records(
        &self,
        realm_id: &RealmId,
        records: ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>>;

    fn import_records(
        &self,
        realm_id: &RealmId,
        records: ImportRecords<'_>,
        overwrite: bool,
    ) -> Vec<Result<ImportOutcome, IdentityError>>;

    fn export_all_organization_memberships(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationMembership>,
    ) -> Result<(), IdentityError>;

    fn import_organization_membership(
        &self,
        realm_id: &RealmId,
        membership: &OrganizationMembership,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_consents(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ConsentExport>,
    ) -> Result<(), IdentityError>;

    fn import_consent(
        &self,
        realm_id: &RealmId,
        consent: &ConsentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_agents(&self, realm_id: &RealmId) -> Result<Vec<AgentExport>, IdentityError>;

    fn import_agent(
        &self,
        realm_id: &RealmId,
        export: &AgentExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_identity_providers(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<crate::identity::federation::IdpConfig>, IdentityError>;

    fn import_identity_provider(
        &self,
        realm_id: &RealmId,
        idp: &crate::identity::federation::IdpConfig,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_federation_links(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, FederationLinkExport>,
    ) -> Result<(), IdentityError>;

    fn import_federation_link(
        &self,
        realm_id: &RealmId,
        link: &FederationLinkExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_webhooks(&self, realm_id: &RealmId) -> Result<Vec<Webhook>, IdentityError>;

    fn import_webhook(
        &self,
        realm_id: &RealmId,
        webhook: &Webhook,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_realm_saml_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, IdentityError>;

    fn import_realm_saml_key(
        &self,
        realm_id: &RealmId,
        plaintext_json: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_scim_mappings(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, ScimMappingExport>,
    ) -> Result<(), IdentityError>;

    fn import_scim_mapping(
        &self,
        realm_id: &RealmId,
        mapping: &ScimMappingExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_all_invitations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, OrganizationInvitation>,
    ) -> Result<(), IdentityError>;

    fn import_invitation(
        &self,
        realm_id: &RealmId,
        invitation: &OrganizationInvitation,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_retiring_signing_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError>;

    fn import_retiring_signing_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_revocations(
        &self,
        realm_id: &RealmId,
        visit: &mut crate::core::ExportVisitor<'_, RevocationExport>,
    ) -> Result<(), IdentityError>;

    fn import_revocation(
        &self,
        realm_id: &RealmId,
        revocation: &RevocationExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_realm_signing_key_pkcs8(&self, realm_id: &RealmId) -> Result<Vec<u8>, IdentityError>;

    fn export_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, IdentityError>;

    fn import_realm_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        pkcs8: &[u8],
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;

    fn export_retiring_id_token_rsa_keys(
        &self,
        realm_id: &RealmId,
    ) -> Result<Vec<RetiringSigningKeyExport>, IdentityError>;

    fn import_retiring_id_token_rsa_key(
        &self,
        realm_id: &RealmId,
        key: &RetiringSigningKeyExport,
        overwrite: bool,
    ) -> Result<ImportOutcome, IdentityError>;
}
