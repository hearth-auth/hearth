use std::collections::BTreeMap;

use crate::audit::{Actor, AuditAction, AuditContext};
use crate::core::{RealmId, SessionId, UserId};
use crate::identity::credentials::{self, CleartextPassword};
use crate::identity::error::IdentityError;
use crate::identity::federation::{ExternalIdentity, FederatedAddress};
use crate::identity::prelude::*;
use crate::identity::types::{
    AgentOwner, BeforeUserWrite, BulkResult, CreateScimUserRequest, CreateUserRequest,
    DeclaredUser, DemoSeedOutcome, DemoSeedSpec, ExternalIdChange, OrganizationMembership,
    RequiredAction, ScimUserChange, UpdateScimUserRequest, UpdateUserRequest, User, UserStatus,
};
use crate::identity::{keys, validation};
use crate::rbac::OperatorTurn;

use super::access_cut::{Made, RowChange};
use super::profile::{ask_for_missing_details, keep_asked_details, stop_asking_when_complete};
use super::scim_ids::ScimSubject;
use super::user_write::{AddressOfRemoved, Row};
use super::{user_search, EmbeddedIdentityEngine};

pub(super) struct NewUser<'a> {
    pub(super) status: UserStatus,
    pub(super) email_verified: bool,
    pub(super) reuse_reserved_email: bool,
    pub(super) external_id: ExternalIdChange,
    pub(super) password: Option<&'a CleartextPassword>,
    pub(super) no_required_actions: bool,
    pub(super) before_write: Option<&'a BeforeUserWrite<'a>>,
    pub(super) link: Option<&'a ExternalIdentity>,
}

impl NewUser<'_> {
    pub(super) fn with_status(status: UserStatus) -> Self {
        Self {
            status,
            email_verified: false,
            reuse_reserved_email: false,
            external_id: ExternalIdChange::Keep,
            password: None,
            no_required_actions: false,
            before_write: None,
            link: None,
        }
    }
}

fn ending_access_with(status: Option<UserStatus>) -> Option<crate::storage::EndingAccess> {
    status
        .filter(|status| *status != UserStatus::Active)
        .map(|_| crate::storage::ending_access())
}

impl EmbeddedIdentityEngine {
    pub(super) fn check_user_creation(
        &self,
        realm_id: &RealmId,
        operation: &'static str,
    ) -> Result<(), IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected { operation });
        }
        self.require_active_realm(realm_id)
    }

    pub(super) fn check_user_quota(&self, realm_id: &RealmId) -> Result<(), IdentityError> {
        let quotas = self
            .get_realm(realm_id)?
            .and_then(|r| r.config().quotas.clone());
        match quotas.and_then(|q| q.max_users) {
            Some(max) => {
                let prefix = keys::user_id_scan_prefix();
                self.check_resource_quota(realm_id, "users", &prefix, max)
            }
            None => Ok(()),
        }
    }

    pub(super) fn display_name_or_full_name(
        display_name: &str,
        first_name: &str,
        last_name: &str,
    ) -> Result<String, IdentityError> {
        if !display_name.trim().is_empty() {
            return validation::validate_display_name(display_name);
        }
        let full_name = format!("{first_name} {last_name}").trim().to_string();
        if full_name.is_empty() {
            return Err(IdentityError::InvalidInput {
                reason: "Display name or first/last name is required".to_string(),
            });
        }
        validation::validate_display_name(&full_name)
    }

    pub(super) fn create_user_with_status(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        status: UserStatus,
        audit_ctx: Option<&AuditContext>,
    ) -> Result<User, IdentityError> {
        self.create_user_record(realm_id, request, &NewUser::with_status(status), audit_ctx)
    }

    pub(super) fn create_user_record(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        new: &NewUser<'_>,
        audit_ctx: Option<&AuditContext>,
    ) -> Result<User, IdentityError> {
        let user = self.new_user(realm_id, request, new)?;
        let user_id = user.id().clone();
        let password = self.password_row(realm_id, &user_id, new.password)?;
        if let Some(before_write) = new.before_write {
            before_write(&user_id)?;
        }
        self.insert_user(realm_id, &user, new.reuse_reserved_email, || {
            let subject = ScimSubject::User(&user_id);
            let mut rows = self.external_id_rows(realm_id, subject, &new.external_id)?;
            rows.puts.extend(password.clone());
            if let Some(ext) = new.link {
                let link =
                    self.link_write(realm_id, &user, &ext.idp_id, &ext.issuer, &ext.external_sub)?;
                rows.conditions.extend(link.conditions);
                rows.puts.extend(link.puts);
                rows.deletes.extend(link.deletes);
            }
            Ok(rows)
        })?;

        self.record_audit(
            realm_id,
            audit_ctx,
            AuditAction::UserCreated,
            "user",
            &user_id.as_uuid().to_string(),
        )?;

        Ok(user)
    }

    pub(super) fn new_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        new: &NewUser<'_>,
    ) -> Result<User, IdentityError> {
        let email = validation::validate_email(&request.email)?;
        let first_name = validation::validate_name_part(&request.first_name, "First name")?;
        let last_name = validation::validate_name_part(&request.last_name, "Last name")?;
        let display_name =
            Self::display_name_or_full_name(&request.display_name, &first_name, &last_name)?;

        let now = self.clock.now();

        let realm_config = self
            .get_realm(realm_id)?
            .map(|r| r.config().clone())
            .unwrap_or_default();

        let required_actions = if new.no_required_actions {
            Vec::new()
        } else {
            realm_config.default_required_actions.clone()
        };

        let mut user = User::new(
            UserId::generate(),
            email,
            display_name,
            first_name,
            last_name,
            new.status,
            required_actions,
            now,
            now,
        );

        let user_attr_defs = realm_config
            .attribute_definitions
            .as_ref()
            .map(|d| d.users.as_slice());
        validation::validate_attributes(&request.attributes, user_attr_defs)?;
        if !request.attributes.is_empty() {
            user.set_attributes(request.attributes.clone());
        }
        if new.email_verified {
            user.set_email_verified(true);
        }
        ask_for_missing_details(&mut user, realm_config.attribute_definitions.as_ref());
        Ok(user)
    }

    pub(super) fn password_row(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        password: Option<&CleartextPassword>,
    ) -> Result<Option<Row>, IdentityError> {
        let Some(password) = password else {
            return Ok(None);
        };
        let config = self.credential_config_for_realm(realm_id)?;
        let now = self.clock.now().as_micros();
        let credential = credentials::hash_password(password, &config, now)?;
        Ok(Some((
            keys::encode_credential_key(user_id),
            Self::serialize_credential(&credential)?,
        )))
    }

    pub(super) fn validate_user_attributes(
        attributes: &BTreeMap<String, String>,
    ) -> Result<(), IdentityError> {
        const MAX_TOTAL: usize = 16 * 1024;
        const MAX_VALUE: usize = 1024;
        const MAX_KEY_LEN: usize = 64;
        let mut total = 0usize;
        for (k, v) in attributes {
            if k.is_empty() {
                return Err(IdentityError::InvalidAttribute {
                    reason: "attribute key must not be empty".to_string(),
                });
            }
            if k.len() > MAX_KEY_LEN {
                return Err(IdentityError::InvalidAttribute {
                    reason: format!("attribute key '{k}' exceeds {MAX_KEY_LEN} chars"),
                });
            }
            if !k
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
            {
                return Err(IdentityError::InvalidAttribute {
                    reason: format!("attribute key '{k}' contains invalid characters"),
                });
            }
            if v.len() > MAX_VALUE {
                return Err(IdentityError::InvalidAttribute {
                    reason: format!("attribute value for '{k}' exceeds {MAX_VALUE} bytes"),
                });
            }
            total += k.len() + v.len();
            if total > MAX_TOTAL {
                return Err(IdentityError::InvalidAttribute {
                    reason: "total attributes size exceeds 16 KiB".to_string(),
                });
            }
        }
        Ok(())
    }

    pub(super) fn serialize_user(user: &User) -> Result<Vec<u8>, IdentityError> {
        crate::codec::encode(&user.to_storage_record())
            .map_err(|reason| IdentityError::Serialization { reason })
    }

    pub(super) fn deserialize_user(bytes: &[u8]) -> Result<User, IdentityError> {
        crate::identity::types::user::decode_user_record(bytes)
            .map(User::from_storage_record)
            .map_err(|reason| IdentityError::Serialization { reason })
    }

    pub(super) fn sorted_user_page(
        &self,
        realm_id: &RealmId,
        field: crate::identity::search::UserSortField,
        dir: crate::identity::search::SortDir,
        page: &crate::core::PageRequest,
    ) -> Result<Vec<User>, IdentityError> {
        use crate::identity::user_index;

        let limit = page.limit.clamp(1, crate::core::MAX_PAGE_LIMIT);
        let prefix = user_index::index_prefix(field, dir);
        let mut items: Vec<User> = Vec::new();
        let mut position = page.offset;
        while (items.len() as u64) < u64::from(limit) {
            let want = limit - u32::try_from(items.len()).unwrap_or(limit);
            let walk_cap = position.saturating_add(u64::from(want));
            let (entries, _) = self
                .storage
                .scan_prefix_paged(realm_id, &prefix, position, want, walk_cap)
                .map_err(Self::storage_err)?;
            for entry in &entries {
                let Some(user_id) = user_index::entry_user_id(field, dir, &entry.key, &entry.value)
                else {
                    continue;
                };
                let Some(bytes) = self
                    .storage
                    .get(realm_id, &keys::encode_user_id(&user_id))
                    .map_err(Self::storage_err)?
                else {
                    continue;
                };
                let user = Self::deserialize_user(&bytes)?;
                if user_index::index_key(&user, field, dir) == entry.key {
                    items.push(user);
                }
            }
            if entries.len() < want as usize {
                break;
            }
            position = position.saturating_add(entries.len() as u64);
        }
        Ok(items)
    }

    pub(super) fn update_user_impl(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: Option<&AuditContext>,
        turn: Option<&OperatorTurn>,
    ) -> Result<Made<User>, IdentityError> {
        let _ending = ending_access_with(request.status);
        let change = |user: &mut User| self.apply_user_update(realm_id, user, request);
        let link = || self.rows_of_the_turn(realm_id, turn);
        let updated = self.update_user_and(realm_id, user_id, change, link, audit_ctx)?;
        Ok(updated.map(|(_, user)| user))
    }

    pub(super) fn update_user_and(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        change: impl Fn(&mut User) -> Result<(), IdentityError>,
        linked: impl Fn() -> Result<RowChange, IdentityError>,
        audit_ctx: Option<&AuditContext>,
    ) -> Result<Made<(User, User)>, IdentityError> {
        self.require_active_or_importing_realm(realm_id)?;

        let actor = audit_ctx.map_or(Actor::System, |ctx| ctx.actor.clone());
        let mut updated = self
            .modify_user_and(realm_id, user_id, change, |before, after| {
                let mut rows = linked()?;
                let waiting = self.waiting_change_rows(realm_id, before, after, actor.clone())?;
                rows.conditions.extend(waiting.conditions);
                rows.puts.extend(waiting.puts);
                rows.deletes.extend(waiting.deletes);
                rows.ends_access |= waiting.ends_access;
                Ok(rows)
            })?
            .ok_or(IdentityError::UserNotFound)?;

        updated = updated
            .and(self.record_audit(
                realm_id,
                audit_ctx,
                AuditAction::UserUpdated,
                "user",
                &user_id.as_uuid().to_string(),
            ))
            .and(self.record_removed_sign_in(realm_id, user_id));

        if updated.change.1.status() == UserStatus::Disabled {
            let owner = AgentOwner::User(user_id.clone());
            updated = updated.and(self.cut_off_owned_agents(realm_id, &owner));
        }

        Ok(updated)
    }

    fn apply_user_update(
        &self,
        realm_id: &RealmId,
        user: &mut User,
        request: &UpdateUserRequest,
    ) -> Result<(), IdentityError> {
        if let Some(ref new_email) = request.email {
            let normalized = validation::validate_email(new_email)?;
            if normalized != user.email() {
                user.set_email(normalized);
                user.set_email_verified(false);
            }
        }

        if let Some(ref new_name) = request.display_name {
            let normalized = validation::validate_display_name(new_name)?;
            user.set_display_name(normalized);
        }

        if let Some(ref new_first) = request.first_name {
            let normalized = validation::validate_name_part(new_first, "First name")?;
            user.set_first_name(normalized);
        }

        if let Some(ref new_last) = request.last_name {
            let normalized = validation::validate_name_part(new_last, "Last name")?;
            user.set_last_name(normalized);
        }

        if let Some(new_status) = request.status {
            user.set_status(new_status);
        }

        if let Some(attributes) = &request.attributes {
            let definitions = self.attribute_definitions(realm_id)?;
            let user_attr_defs = definitions.as_ref().map(|d| d.users.as_slice());
            validation::validate_attributes(attributes, user_attr_defs)?;
            keep_asked_details(user, attributes, definitions.as_ref())?;
            user.set_attributes(attributes.clone());
            stop_asking_when_complete(user, definitions.as_ref());
        }

        let mut actions = user.required_actions().to_vec();
        for action in &request.add_required_actions {
            if !actions.contains(action) {
                actions.push(*action);
            }
        }
        actions.retain(|action| !request.remove_required_actions.contains(action));
        user.set_required_actions(actions);

        if request
            .add_required_actions
            .contains(&RequiredAction::EnrollEmailOtp)
        {
            user.set_email_codes_off(false);
        }
        if let Some(enabled) = request.email_otp_enabled {
            user.set_email_otp_enabled(enabled);
            user.set_email_codes_off(!enabled);
        }

        user.set_updated_at(self.clock.now());
        Ok(())
    }

    pub(super) fn delete_user_impl(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        address: AddressOfRemoved,
        audit_ctx: Option<&AuditContext>,
    ) -> Result<Made<()>, IdentityError> {
        let _ending = crate::storage::ending_access();
        let Some(removed) = self.remove_user(realm_id, user_id, address)? else {
            let cascaded = self.cascade_user_rows(realm_id, user_id)?;
            let mut found_any = cascaded.change;
            found_any |= self.delete_second_factors(realm_id, user_id)?;
            found_any |= self.delete_ra_generation(realm_id, user_id)?;
            if found_any {
                self.sweep_orphaned_email_index(realm_id, user_id)?;
            }
            cascaded.finish()?;
            return Err(IdentityError::UserNotFound);
        };

        let audited = self.record_audit(
            realm_id,
            audit_ctx,
            AuditAction::UserDeleted,
            "user",
            &user_id.as_uuid().to_string(),
        );
        Ok(removed.and(audited))
    }

    pub(super) fn cascade_user_rows(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Made<bool>, IdentityError> {
        let mut found_any = self.cascade_user_credentials(realm_id, user_id)?;
        found_any |= self.cascade_user_sessions_and_memberships(realm_id, user_id)?;
        let links = self.cascade_user_links(realm_id, user_id)?;
        Ok(links.map(|found| found || found_any))
    }

    pub(super) fn cascade_user_credentials(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        self.clear_attempts(realm_id, user_id);

        let mut doomed = Vec::new();
        for key in keys::rows_of_user(user_id) {
            if self
                .storage
                .get(realm_id, &key)
                .map_err(Self::storage_err)?
                .is_some()
            {
                doomed.push(key);
            }
        }
        let delegations = keys::delegation_grant_user_prefix(&user_id.to_string());
        for index in self
            .storage
            .scan(realm_id, &delegations, &keys::prefix_end(&delegations))
            .map_err(Self::storage_err)?
        {
            let id = String::from_utf8_lossy(&index.key[delegations.len()..]);
            doomed.push(keys::encode_delegation_grant(&id));
            doomed.push(index.key);
        }
        let revoked_actors = keys::revoked_actor_user_prefix(&user_id.to_string());
        let markers = self
            .storage
            .scan(
                realm_id,
                &revoked_actors,
                &keys::prefix_end(&revoked_actors),
            )
            .map_err(Self::storage_err)?;
        doomed.extend(markers.into_iter().map(|row| row.key));
        if doomed.is_empty() {
            return Ok(false);
        }
        self.storage
            .write_batch(realm_id, &[], &doomed)
            .map_err(Self::storage_err)?;
        Ok(true)
    }

    pub(super) fn cascade_user_sessions_and_memberships(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<bool, IdentityError> {
        let mut found_any = false;

        let session_prefix = keys::encode_user_sessions_prefix(user_id);
        let session_end = keys::prefix_end(&session_prefix);
        let session_entries = self
            .storage
            .scan(realm_id, &session_prefix, &session_end)
            .map_err(Self::storage_err)?;

        found_any |= !session_entries.is_empty();
        for entry in &session_entries {
            let key_str =
                std::str::from_utf8(&entry.key).map_err(|e| IdentityError::Serialization {
                    reason: e.to_string(),
                })?;
            if let Some(session_uuid_str) = key_str.rsplit(':').next() {
                if let Ok(uuid) = uuid::Uuid::parse_str(session_uuid_str) {
                    let session_id = SessionId::new(uuid);
                    let mut doomed = vec![
                        keys::encode_session_id(&session_id),
                        keys::encode_live_session(&session_id),
                    ];
                    if let Some(session) = self.load_session_raw(realm_id, &session_id)? {
                        if session.is_valid(self.clock.now()) {
                            self.tell_clients_of_logout(realm_id, &session_id, user_id);
                        }
                        doomed.push(keys::encode_session_child(session.browser(), &session_id));
                        doomed.extend(keys::session_created_keys(
                            &session_id,
                            session.created_at(),
                        ));
                    }
                    for family_id in self.families_of_session(realm_id, &session_id)? {
                        doomed.extend([
                            keys::encode_grant_family(&family_id),
                            keys::encode_grant_family_revoked(&family_id),
                            keys::encode_session_grant_family(&session_id, &family_id),
                        ]);
                    }
                    self.storage
                        .write_batch(realm_id, &[], &doomed)
                        .map_err(Self::storage_err)?;
                    self.session_cache_invalidate(realm_id, &session_id);
                }
            }

            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }
        if !session_entries.is_empty() {
            self.bump_control_epoch();
        }

        let org_membership_prefix = keys::membership_by_user_prefix(user_id);
        let org_membership_end = keys::prefix_end(&org_membership_prefix);
        let org_memberships = self
            .storage
            .scan(realm_id, &org_membership_prefix, &org_membership_end)
            .map_err(Self::storage_err)?;

        found_any |= !org_memberships.is_empty();
        for entry in &org_memberships {
            if let Ok(membership) = serde_json::from_slice::<OrganizationMembership>(&entry.value) {
                let fwd_key = keys::encode_membership_by_org(membership.org_id(), user_id);
                self.storage
                    .delete(realm_id, &fwd_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let consent_prefix = keys::encode_consent_prefix_for_user(user_id);
        let consent_end = keys::prefix_end(&consent_prefix);
        let consent_entries = self
            .storage
            .scan(realm_id, &consent_prefix, &consent_end)
            .map_err(Self::storage_err)?;
        found_any |= !consent_entries.is_empty();
        for entry in &consent_entries {
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        Ok(found_any)
    }

    pub(super) fn cascade_user_links(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Made<bool>, IdentityError> {
        let mut found_any = false;

        let fed_fwd_prefix = keys::encode_federation_ext_fwd_prefix_for_user(user_id);
        let fed_fwd_end = keys::prefix_end(&fed_fwd_prefix);
        let fed_fwd_entries = self
            .storage
            .scan(realm_id, &fed_fwd_prefix, &fed_fwd_end)
            .map_err(Self::storage_err)?;
        found_any |= !fed_fwd_entries.is_empty();
        for entry in &fed_fwd_entries {
            let key_str = std::str::from_utf8(&entry.key).unwrap_or("");
            if let Some(idp_uuid_str) = key_str.rsplit(':').next() {
                if let Ok(idp_uuid) = uuid::Uuid::parse_str(idp_uuid_str) {
                    let idp_id = crate::core::IdpId::new(idp_uuid);
                    let external_sub = std::str::from_utf8(&entry.value).unwrap_or("");
                    if !external_sub.is_empty() {
                        let reverse_key = keys::encode_federation_ext_key(&idp_id, external_sub);
                        self.storage
                            .delete(realm_id, &reverse_key)
                            .map_err(Self::storage_err)?;
                    }
                }
            }
            self.storage
                .delete(realm_id, &entry.key)
                .map_err(Self::storage_err)?;
        }

        let scim_fwd_key = keys::encode_scim_ext_user_fwd_key(user_id);
        if let Some(ext_bytes) = self
            .storage
            .get(realm_id, &scim_fwd_key)
            .map_err(Self::storage_err)?
        {
            found_any = true;
            if let Ok(ext_str) = std::str::from_utf8(&ext_bytes) {
                let reverse_key = keys::encode_scim_ext_user_key(ext_str);
                self.storage
                    .delete(realm_id, &reverse_key)
                    .map_err(Self::storage_err)?;
            }
            self.storage
                .delete(realm_id, &scim_fwd_key)
                .map_err(Self::storage_err)?;
        }

        self.rbac
            .purge_user_from_realm(realm_id, user_id)
            .map_err(|e| IdentityError::Internal {
                reason: format!("rbac cascade failed during delete_user: {e}"),
            })?;

        let agents = self.delete_owned_agents(realm_id, &AgentOwner::User(user_id.clone()))?;
        Ok(agents.map(|found| found || found_any))
    }

    pub(super) fn sweep_orphaned_email_index(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<(), IdentityError> {
        let prefix = keys::user_email_scan_prefix();
        let end = keys::prefix_end(&prefix);
        let entries = self
            .storage
            .scan(realm_id, &prefix, &end)
            .map_err(Self::storage_err)?;
        let raw = keys::encode_user_id_value(user_id);
        let legacy = user_id.as_uuid().to_string();
        for entry in &entries {
            let matches =
                entry.value == raw || std::str::from_utf8(&entry.value).is_ok_and(|v| v == legacy);
            if matches {
                self.storage
                    .delete(realm_id, &entry.key)
                    .map_err(Self::storage_err)?;
            }
        }
        Ok(())
    }
}

impl UserEngine for EmbeddedIdentityEngine {
    fn create_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
    ) -> Result<User, IdentityError> {
        self.check_user_creation(realm_id, "create_user")?;
        self.create_user_with_status(realm_id, request, self.config.default_status, None)
    }

    fn create_user_with_password(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        password: &CleartextPassword,
        status: UserStatus,
    ) -> Result<User, IdentityError> {
        self.require_active_realm(realm_id)?;
        let new = NewUser {
            password: Some(password),
            ..NewUser::with_status(status)
        };
        self.vet_first_password(realm_id, &self.new_user(realm_id, request, &new)?, password)?;
        let user = self.create_user_record(realm_id, request, &new, None)?;
        self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialSet,
            "credential",
            &user.id().as_uuid().to_string(),
        )?;
        Ok(user)
    }

    fn provision_federated_user(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        identity: &ExternalIdentity,
        address: FederatedAddress,
    ) -> Result<User, IdentityError> {
        self.check_user_creation(realm_id, "provision_federated_user")?;
        let connector = self
            .get_idp(realm_id, &identity.idp_id)?
            .ok_or(IdentityError::FederationUnknownConnector)?;
        if !connector.allow_new_users {
            self.require_jit_registration_allowed(realm_id, &request.email)?;
        }
        let status = match address {
            FederatedAddress::Verified | FederatedAddress::Placeholder => {
                self.config.default_status
            }
            FederatedAddress::Unverified => UserStatus::PendingVerification,
        };
        let new = NewUser {
            email_verified: address == FederatedAddress::Verified,
            link: Some(identity),
            ..NewUser::with_status(status)
        };
        let user = self.create_user_record(realm_id, request, &new, None)?;
        self.record_link_made(realm_id, &identity.idp_id)?;
        Ok(user)
    }

    fn create_admin_user(&self, request: &CreateUserRequest) -> Result<User, IdentityError> {
        let realm_id = keys::system_realm_id();
        self.create_user_with_status(&realm_id, request, self.config.default_status, None)
    }

    fn get_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Option<User>, IdentityError> {
        let _span = tracing::enabled!(tracing::Level::DEBUG).then(|| {
            tracing::debug_span!(
                "hearth.auth.user_lookup",
                "enduser.id" = %user_id,
                "hearth.realm_id" = %realm_id,
            )
            .entered()
        });

        let key = keys::encode_user_id(user_id);
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?;

        match bytes {
            Some(data) => Ok(Some(Self::deserialize_user(&data)?)),
            None => Ok(None),
        }
    }

    fn get_user_by_email(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IdentityError> {
        let normalized = validation::validate_email(email)?;
        let email_key = keys::encode_user_email(&normalized);

        let id_bytes = self
            .storage
            .get(realm_id, &email_key)
            .map_err(Self::storage_err)?;

        let Some(id_bytes) = id_bytes else {
            return Ok(None);
        };

        let user_id =
            keys::decode_user_id_value(&id_bytes).ok_or_else(|| IdentityError::Serialization {
                reason: "email index holds a malformed user id".to_string(),
            })?;

        self.get_user(realm_id, &user_id)
    }

    fn update_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
    ) -> Result<User, IdentityError> {
        self.require_active_or_importing_realm(realm_id)?;
        self.update_user_impl(realm_id, user_id, request, None, None)?
            .answer()
    }

    fn get_user_by_former_email(
        &self,
        realm_id: &RealmId,
        email: &str,
    ) -> Result<Option<User>, IdentityError> {
        self.user_by_former_email(realm_id, email)
    }

    fn sign_in_methods(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<&'static str>, IdentityError> {
        self.sign_in_kinds(realm_id, user_id)
    }

    fn awaits_first_proof(&self, realm_id: &RealmId, user: &User) -> Result<bool, IdentityError> {
        self.is_unproven(realm_id, user)
    }

    fn unproven_sign_in_methods(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
    ) -> Result<Vec<&'static str>, IdentityError> {
        let user = self
            .get_user(realm_id, user_id)?
            .ok_or(IdentityError::UserNotFound)?;
        Ok(if self.is_unproven(realm_id, &user)? {
            self.sign_in_kinds(realm_id, user_id)?
        } else {
            Vec::new()
        })
    }

    fn create_scim_user(
        &self,
        realm_id: &RealmId,
        request: &CreateScimUserRequest,
    ) -> Result<User, IdentityError> {
        self.check_user_creation(realm_id, "create_scim_user")?;
        let new = NewUser {
            reuse_reserved_email: request.reuse_reserved_email,
            external_id: request
                .external_id
                .clone()
                .map_or(ExternalIdChange::Keep, ExternalIdChange::Set),
            ..NewUser::with_status(request.status)
        };
        self.create_user_record(realm_id, &request.user, &new, request.audit.as_ref())
    }

    fn create_declared_user(
        &self,
        realm_id: &RealmId,
        declared: &DeclaredUser<'_>,
        before_write: &BeforeUserWrite<'_>,
    ) -> Result<User, IdentityError> {
        self.check_user_creation(realm_id, "create_declared_user")?;
        let user = &declared.user;
        let named = (user.display_name.as_str(), user.email.as_str());
        self.check_password_policy(realm_id, declared.password, named)?;
        self.refuse_breached_password(realm_id, declared.password, "declared user", &user.email)?;
        let new = NewUser {
            password: Some(declared.password),
            no_required_actions: declared.email_verified,
            before_write: Some(before_write),
            ..NewUser::with_status(if declared.email_verified {
                UserStatus::Active
            } else {
                UserStatus::PendingVerification
            })
        };
        let created = self.create_user_record(realm_id, user, &new, None)?;
        self.record_audit(
            realm_id,
            None,
            AuditAction::CredentialSet,
            "credential",
            &created.id().as_uuid().to_string(),
        )?;
        Ok(created)
    }

    fn update_scim_user(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateScimUserRequest,
        turn: Option<&OperatorTurn>,
    ) -> Result<ScimUserChange, IdentityError> {
        let _ending = ending_access_with(request.user.status);
        let external_id_changed = std::cell::Cell::new(false);
        self.update_user_and(
            realm_id,
            user_id,
            |user| {
                if request
                    .expected_updated_at
                    .is_some_and(|expected| expected != user.updated_at())
                {
                    return Err(IdentityError::VersionMismatch);
                }
                self.apply_user_update(realm_id, user, &request.user)
            },
            || {
                let subject = ScimSubject::User(user_id);
                let mut rows = self.external_id_rows(realm_id, subject, &request.external_id)?;
                external_id_changed.set(!rows.changes_nothing());
                let taken = self.rows_of_the_turn(realm_id, turn)?;
                rows.conditions.extend(taken.conditions);
                rows.puts.extend(taken.puts);
                Ok(rows)
            },
            request.audit.as_ref(),
        )?
        .map(|(before, after)| ScimUserChange {
            before,
            after,
            external_id_changed: external_id_changed.get(),
        })
        .answer()
    }

    fn delete_user(&self, realm_id: &RealmId, user_id: &UserId) -> Result<(), IdentityError> {
        self.require_active_or_restoring_realm(realm_id)?;
        self.delete_user_impl(realm_id, user_id, AddressOfRemoved::Reserved, None)?
            .finish()
    }

    fn update_user_in_turn(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: Option<&AuditContext>,
        turn: Option<&OperatorTurn>,
    ) -> Result<User, IdentityError> {
        let updated = self.update_user_impl(realm_id, user_id, request, audit_ctx, turn)?;
        if audit_ctx.is_some() && request.status == Some(UserStatus::Active) {
            self.clear_attempts(realm_id, user_id);
            self.forget_mfa_guesses(realm_id, user_id);
        }
        updated.answer()
    }

    fn delete_user_in_turn(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        audit_ctx: Option<&AuditContext>,
        turn: Option<&OperatorTurn>,
    ) -> Result<(), IdentityError> {
        let _ending = crate::storage::ending_access();
        self.require_active_realm(realm_id)?;
        let mut disabled = None;
        if turn.is_some() {
            disabled = self.modify_user_and(
                realm_id,
                user_id,
                |user| {
                    user.set_status(UserStatus::Disabled);
                    Ok(())
                },
                |_, _| self.rows_of_the_turn(realm_id, turn),
            )?;
        }
        let deleted =
            self.delete_user_impl(realm_id, user_id, AddressOfRemoved::Reserved, audit_ctx)?;
        match disabled {
            Some(disabled) => disabled.and(deleted.finish()).finish().map(drop),
            None => deleted.finish(),
        }
    }

    fn create_user_attributed(
        &self,
        realm_id: &RealmId,
        request: &CreateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError> {
        self.check_user_creation(realm_id, "create_user_attributed")?;
        self.create_user_with_status(
            realm_id,
            request,
            self.config.default_status,
            Some(audit_ctx),
        )
    }

    fn update_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        request: &UpdateUserRequest,
        audit_ctx: &AuditContext,
    ) -> Result<User, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.update_user_in_turn(realm_id, user_id, request, Some(audit_ctx), None)
    }

    fn complete_profile(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        answers: &BTreeMap<String, String>,
    ) -> Result<bool, IdentityError> {
        self.complete_profile_impl(realm_id, user_id, answers)
    }

    fn delete_user_attributed(
        &self,
        realm_id: &RealmId,
        user_id: &UserId,
        audit_ctx: &AuditContext,
    ) -> Result<(), IdentityError> {
        self.require_active_realm(realm_id)?;
        self.delete_user_impl(
            realm_id,
            user_id,
            AddressOfRemoved::Reserved,
            Some(audit_ctx),
        )?
        .finish()
    }

    fn list_users(
        &self,
        realm_id: &RealmId,
        page: &crate::core::PageRequest,
    ) -> Result<crate::core::PagedResult<User>, IdentityError> {
        let prefix = keys::user_id_scan_prefix();
        let walk_cap = page.offset.saturating_add(u64::from(page.limit)).max(1);
        let (entries, _) = self
            .storage
            .scan_prefix_paged(realm_id, &prefix, page.offset, page.limit, walk_cap)
            .map_err(Self::storage_err)?;
        let total = self
            .storage
            .count_prefix(realm_id, &prefix, 0)
            .map_err(Self::storage_err)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in &entries {
            let user: User = Self::deserialize_user(&entry.value)?;
            items.push(user);
        }

        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn list_users_at_position(
        &self,
        realm_id: &RealmId,
        position: u64,
        limit: u32,
    ) -> Result<crate::core::PagedResult<User>, IdentityError> {
        self.user_position_page(realm_id, position, limit)
    }

    fn walk_users(
        &self,
        realm_id: &RealmId,
        walk: crate::identity::search::UserWalk,
        after: Option<&UserId>,
        limit: u32,
    ) -> Result<crate::identity::search::UserWalkPage, IdentityError> {
        self.user_walk_page(realm_id, walk, after, limit)
    }

    fn user_page_by_cursor(
        &self,
        realm_id: &RealmId,
        field: crate::identity::search::UserSortField,
        dir: crate::identity::search::SortDir,
        cursor: &crate::identity::search::UserPageCursor,
        limit: u32,
    ) -> Result<crate::identity::search::UserCursorPage, IdentityError> {
        self.user_cursor_page(realm_id, field, dir, cursor, limit)
    }

    fn search_users(
        &self,
        realm_id: &RealmId,
        query: &str,
        page: &crate::core::PageRequest,
        sort_field: Option<crate::identity::search::UserSortField>,
        sort_dir: crate::identity::search::SortDir,
    ) -> Result<crate::core::PagedResult<User>, IdentityError> {
        use crate::identity::search::{SortDir, UserSortField};

        let (field, dir) = match sort_field {
            Some(field) => (field, sort_dir),
            None => (UserSortField::Email, SortDir::Asc),
        };
        if let Some(found) = self.search_users_indexed(
            realm_id,
            query,
            page,
            field,
            dir,
            user_search::IN_MEMORY_SORT_MAX,
        )? {
            return Ok(found);
        }

        let items = self.sorted_user_page(realm_id, field, dir, page)?;
        let total = self
            .storage
            .count_prefix(realm_id, &keys::user_id_scan_prefix(), 0)
            .map_err(Self::storage_err)?;
        Ok(crate::core::PagedResult::new(
            items,
            total,
            page.offset,
            page.limit,
        ))
    }

    fn bulk_create_users(
        &self,
        realm_id: &RealmId,
        requests: &[CreateUserRequest],
    ) -> Result<Vec<BulkResult<User>>, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.create_user_batch(realm_id, requests)
    }

    fn bulk_disable_users(
        &self,
        realm_id: &RealmId,
        user_ids: &[UserId],
    ) -> Result<Vec<BulkResult<()>>, IdentityError> {
        self.require_active_realm(realm_id)?;
        self.disable_user_batch(realm_id, user_ids)
    }

    fn seed_demo_users(
        &self,
        realm_id: &RealmId,
        password: &CleartextPassword,
        spec: &DemoSeedSpec,
    ) -> Result<DemoSeedOutcome, IdentityError> {
        if keys::is_system_realm(realm_id) {
            return Err(IdentityError::SystemRealmProtected {
                operation: "seed_demo_users",
            });
        }

        const CHUNK: u64 = 2_000;

        let count_key = keys::encode_demo_seed_count();
        let current: u64 = match self
            .storage
            .get(realm_id, &count_key)
            .map_err(Self::storage_err)?
        {
            Some(bytes) => std::str::from_utf8(&bytes)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
            None => 0,
        };

        if current >= spec.target_count {
            return Ok(DemoSeedOutcome {
                created: 0,
                total: current,
                skipped: true,
            });
        }

        let now = self.clock.now();
        let cred_config = self.credential_config_for_realm(realm_id)?;
        let stored = credentials::hash_password(password, &cred_config, now.as_micros())?;
        let cred_bytes = Self::serialize_credential(&stored)?;

        const PROGRESS_EVERY: u64 = 100_000;
        let mut next_progress = current.saturating_add(PROGRESS_EVERY);

        let mut next = current + 1;
        while next <= spec.target_count {
            let chunk_end = next.saturating_add(CHUNK - 1).min(spec.target_count);
            let cap = usize::try_from((chunk_end - next + 1) * 3 + 1).unwrap_or(0);
            let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(cap);

            for idx in next..=chunk_end {
                let user_id = UserId::generate();
                let email = format!("user{idx:07}@{}", spec.email_domain);
                let display_name = format!("{} {idx}", spec.display_name_prefix);
                let mut user = User::new(
                    user_id.clone(),
                    email.clone(),
                    display_name,
                    String::new(),
                    String::new(),
                    UserStatus::Active,
                    Vec::new(),
                    now,
                    now,
                );
                user.set_email_verified(spec.email_verified);

                let user_bytes = Self::serialize_user(&user)?;
                let id_bytes = keys::encode_user_id_value(&user_id);
                entries.push((keys::encode_user_email(&email), id_bytes));
                entries.push((keys::encode_user_id(&user_id), user_bytes));
                entries.push((keys::encode_credential_key(&user_id), cred_bytes.clone()));
                entries.extend(crate::identity::user_index::index_writes(None, Some(&user)).0);
            }

            entries.push((count_key.clone(), chunk_end.to_string().into_bytes()));
            self.storage
                .put_batch(realm_id, &entries)
                .map_err(Self::storage_err)?;

            if chunk_end >= next_progress {
                tracing::info!(
                    realm = %realm_id.as_uuid(),
                    seeded = chunk_end,
                    target = spec.target_count,
                    "demo seeding progress"
                );
                next_progress = chunk_end.saturating_add(PROGRESS_EVERY);
            }

            next = chunk_end + 1;
        }

        self.record_audit(
            realm_id,
            None,
            AuditAction::UserCreated,
            "demo_seed",
            &spec.target_count.to_string(),
        )?;

        Ok(DemoSeedOutcome {
            created: spec.target_count - current,
            total: spec.target_count,
            skipped: false,
        })
    }
}
