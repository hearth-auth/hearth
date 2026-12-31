use crate::audit::{Actor, AuditAction, AuditContext, AuditMetadata};
use crate::core::{InvitationId, RealmId};
use crate::identity::error::IdentityError;
use crate::identity::keys;
use crate::identity::magic_link::MagicLinkPurpose;
use crate::identity::prelude::*;
use crate::identity::types::{
    CreateUserRequest, InvitationAcceptor, InvitationDetails, InvitationStatus,
    OrganizationInvitation, OrganizationMembership, User, UserStatus,
};
use crate::identity::user_index::index_writes;
use crate::storage::Precondition;

use super::access_cut::{Made, RowChange};
use super::single_use::single_use_marker;
use super::user_write::Row;
use super::users::NewUser;
use super::{audit_metadata, EmbeddedIdentityEngine};

const INVITATION_ACCEPTED: &str = "invitation_accepted";

struct OpenInvitation {
    invitation: OrganizationInvitation,
    unchanged: Precondition,
}

enum Account {
    Existing,
    New,
    TakenOver(User),
}

struct Joining {
    user: User,
    account: Account,
    password: Option<Row>,
}

impl EmbeddedIdentityEngine {
    fn open_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<OpenInvitation, IdentityError> {
        let token_key = keys::encode_invitation_token(&Self::sha256_hex(token.as_bytes()));
        let id = self
            .storage
            .get(realm_id, &token_key)
            .map_err(Self::storage_err)?
            .and_then(|bytes| uuid::Uuid::from_slice(&bytes).ok())
            .ok_or(IdentityError::InvitationInvalid)?;
        let key = keys::encode_invitation_id(&InvitationId::new(id));
        let bytes = self
            .storage
            .get(realm_id, &key)
            .map_err(Self::storage_err)?
            .ok_or(IdentityError::InvitationInvalid)?;
        let invitation: OrganizationInvitation =
            serde_json::from_slice(&bytes).map_err(|e| IdentityError::Serialization {
                reason: e.to_string(),
            })?;
        if invitation.status() != InvitationStatus::Pending
            || self.clock.now() >= invitation.expires_at()
        {
            return Err(IdentityError::InvitationInvalid);
        }
        Ok(OpenInvitation {
            invitation,
            unchanged: Precondition::unchanged(key, bytes),
        })
    }

    pub(super) fn invitation_details(
        &self,
        realm_id: &RealmId,
        token: &str,
    ) -> Result<InvitationDetails, IdentityError> {
        self.require_active_realm(realm_id)?;
        let invitation = self.open_invitation(realm_id, token)?.invitation;
        let org = self
            .get_organization(realm_id, invitation.org_id())?
            .ok_or(IdentityError::OrganizationNotFound)?;
        Self::require_active_organization(&mut org.clone())?;
        let has_account = match self.get_user_by_email(realm_id, invitation.email())? {
            Some(user) => !self.is_unproven(realm_id, &user)?,
            None => false,
        };
        Ok(InvitationDetails {
            org_name: org.name().to_string(),
            email: invitation.email().to_string(),
            has_account,
        })
    }

    pub(super) fn redeem_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
        acceptor: &InvitationAcceptor,
    ) -> Result<OrganizationMembership, IdentityError> {
        self.require_active_realm(realm_id)?;
        let invitation = self.open_invitation(realm_id, token)?.invitation;
        let joining = self.joining_user(realm_id, invitation.email(), acceptor)?;
        let membership = OrganizationMembership::new(
            invitation.org_id().clone(),
            joining.user.id().clone(),
            invitation.role(),
            self.clock.now(),
            None,
        );

        self.modify_organization(
            realm_id,
            invitation.org_id(),
            Self::require_active_organization,
            |org| {
                let mut rows = self.account_rows(realm_id, &joining)?;
                rows.puts.extend(joining.password.clone());
                self.push_new_member(realm_id, org, &membership, &mut rows)?;
                self.push_spent_invitation(realm_id, token, &mut rows)?;
                Ok(rows)
            },
        )?;
        self.record_joining(realm_id, &invitation, &joining)?;
        Ok(membership)
    }

    fn joining_user(
        &self,
        realm_id: &RealmId,
        email: &str,
        acceptor: &InvitationAcceptor,
    ) -> Result<Joining, IdentityError> {
        let existing = self.get_user_by_email(realm_id, email)?;
        let new = match (acceptor, &existing) {
            (InvitationAcceptor::SignedIn(user_id), Some(user)) if user.id() == user_id => {
                return Ok(Joining {
                    user: user.clone(),
                    account: Account::Existing,
                    password: None,
                });
            }
            (InvitationAcceptor::SignedIn(_), _) => {
                return Err(IdentityError::InvitationRequiresSignIn);
            }
            (InvitationAcceptor::NewMember(new), _) => new,
        };
        let request = CreateUserRequest {
            email: email.to_string(),
            display_name: new.display_name.clone(),
            first_name: new.first_name.clone(),
            last_name: new.last_name.clone(),
            ..Default::default()
        };
        let proven = NewUser {
            email_verified: true,
            ..NewUser::with_status(UserStatus::Active)
        };
        let fresh = self.new_user(realm_id, &request, &proven)?;
        match &new.password {
            Some(password) => self.vet_first_password(realm_id, &fresh, password)?,
            None if self.realm_admits_magic_link(realm_id, MagicLinkPurpose::FirstSignIn)? => {}
            None => {
                return Err(IdentityError::InvalidInput {
                    reason: "a password is required".to_string(),
                })
            }
        }
        let (user, account) = match existing {
            None => {
                self.check_user_creation(realm_id, "accept_invitation")?;
                (fresh, Account::New)
            }
            Some(user) if self.is_unproven(realm_id, &user)? => (user, Account::TakenOver(fresh)),
            Some(_) => return Err(IdentityError::InvitationRequiresSignIn),
        };
        let password = self.password_row(realm_id, user.id(), new.password.as_ref())?;
        Ok(Joining {
            user,
            account,
            password,
        })
    }

    fn account_rows(
        &self,
        realm_id: &RealmId,
        joining: &Joining,
    ) -> Result<RowChange, IdentityError> {
        if matches!(joining.account, Account::New) {
            let rows = self.new_user_rows(realm_id, &joining.user, true)?;
            if self
                .user_by_former_email(realm_id, joining.user.email())?
                .is_some()
            {
                return Err(IdentityError::EmailReserved);
            }
            return Ok(rows);
        }
        let (current, unchanged) = self
            .load_user_row(realm_id, joining.user.id())?
            .ok_or(IdentityError::UserNotFound)?;
        if current.email() != joining.user.email() {
            return Err(IdentityError::InvitationRequiresSignIn);
        }
        let mut rows = match &joining.account {
            Account::TakenOver(fresh) => {
                self.taken_over_rows(realm_id, &current, fresh, joining.password.is_some())?
            }
            Account::Existing | Account::New => RowChange::default(),
        };
        rows.conditions.push(unchanged);
        Ok(rows)
    }

    fn taken_over_rows(
        &self,
        realm_id: &RealmId,
        before: &User,
        fresh: &User,
        new_password: bool,
    ) -> Result<RowChange, IdentityError> {
        if !self.is_unproven(realm_id, before)? {
            return Err(IdentityError::InvitationRequiresSignIn);
        }
        let mut after = before.clone();
        after.set_status(UserStatus::Active);
        after.set_email_verified(true);
        after.set_first_name(fresh.first_name().to_string());
        after.set_last_name(fresh.last_name().to_string());
        after.set_display_name(fresh.display_name().to_string());
        after.set_updated_at(self.clock.now());

        let user_id = before.id();
        let actor = Actor::User(user_id.clone());
        let mut rows =
            self.sign_in_removal_rows(realm_id, user_id, None, INVITATION_ACCEPTED, actor)?;
        if new_password {
            let password_key = keys::encode_credential_key(user_id);
            rows.deletes.retain(|key| *key != password_key);
        }
        let (puts, deletes) = index_writes(Some(before), Some(&after));
        rows.puts.extend(puts);
        rows.deletes.extend(deletes);
        rows.puts.extend([
            (keys::encode_user_id(user_id), Self::serialize_user(&after)?),
            (keys::encode_left_waiting(user_id), Vec::new()),
            Self::new_link_mark(user_id),
        ]);
        Ok(rows)
    }

    fn push_spent_invitation(
        &self,
        realm_id: &RealmId,
        token: &str,
        rows: &mut RowChange,
    ) -> Result<(), IdentityError> {
        let OpenInvitation {
            mut invitation,
            unchanged,
        } = self.open_invitation(realm_id, token)?;
        let spent_key = keys::encode_consumed_invitation(invitation.id());
        let spent = self.row_as_seen(realm_id, spent_key.clone())?;
        if spent.expected.is_some() {
            return Err(IdentityError::InvitationInvalid);
        }
        invitation.set_accepted();
        let bytes = serde_json::to_vec(&invitation).map_err(|e| IdentityError::Serialization {
            reason: e.to_string(),
        })?;
        rows.puts.extend([
            (unchanged.key.clone(), bytes),
            (
                spent_key,
                single_use_marker(invitation.expires_at()).to_vec(),
            ),
        ]);
        rows.conditions.extend([unchanged, spent]);
        rows.deletes.push(keys::encode_invitation_org_email(
            invitation.org_id(),
            invitation.email(),
        ));
        Ok(())
    }

    fn record_joining(
        &self,
        realm_id: &RealmId,
        invitation: &OrganizationInvitation,
        joining: &Joining,
    ) -> Result<(), IdentityError> {
        let user_id = joining.user.id();
        let user = user_id.as_uuid().to_string();
        let user_created = matches!(joining.account, Account::New);
        let by_the_user = |metadata| AuditContext {
            actor: Actor::User(user_id.clone()),
            metadata,
        };
        let mut recorded = Made::new(()).and(self.record_removed_sign_in(realm_id, user_id));
        if user_created {
            let ctx = by_the_user(None);
            recorded = recorded.and(self.record_audit(
                realm_id,
                Some(&ctx),
                AuditAction::UserCreated,
                "user",
                &user,
            ));
        }
        if joining.password.is_some() {
            let ctx = by_the_user(None);
            let action = AuditAction::CredentialSet;
            let audited = self.record_audit(realm_id, Some(&ctx), action, "credential", &user);
            recorded = recorded.and(audited);
        }
        recorded = recorded.and(self.record_audit(
            realm_id,
            Some(&super::memberships::of_organization(
                invitation.org_id(),
                None,
            )),
            AuditAction::GroupMemberAdded,
            "org_membership",
            &user,
        ));
        let ctx = by_the_user(Some(AuditMetadata::of(
            &audit_metadata::InvitationAccepted {
                org_id: invitation.org_id().as_uuid().to_string(),
                role: format!("{:?}", invitation.role()),
                user_id: user.clone(),
                user_created,
            },
        )));
        let audited = self.record_audit(
            realm_id,
            Some(&ctx),
            AuditAction::InvitationAccepted,
            "org_invitation",
            &invitation.id().as_uuid().to_string(),
        );
        recorded.and(audited).finish()
    }
}
