use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::core::{InvitationId, OrganizationId, Timestamp, UserId};
use crate::identity::CleartextPassword;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum OrganizationStatus {
    Active,
    Suspended,
    Archived,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationConfig {
    pub max_members: Option<u32>,
    #[serde(default)]
    pub mfa_required: crate::identity::OrgMfaSetting,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    id: OrganizationId,
    name: String,
    slug: String,
    description: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    attributes: BTreeMap<String, String>,
    status: OrganizationStatus,
    config: OrganizationConfig,
    created_at: Timestamp,
    updated_at: Timestamp,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    scim_provisioned: bool,
}

impl Organization {
    pub(crate) fn new(
        id: OrganizationId,
        name: String,
        slug: String,
        description: String,
        status: OrganizationStatus,
        config: OrganizationConfig,
        created_at: Timestamp,
        updated_at: Timestamp,
    ) -> Self {
        Self {
            id,
            name,
            slug,
            description,
            attributes: BTreeMap::new(),
            status,
            config,
            created_at,
            updated_at,
            scim_provisioned: false,
        }
    }

    #[must_use]
    pub fn scim_provisioned(&self) -> bool {
        self.scim_provisioned
    }

    pub(crate) fn mark_scim_provisioned(&mut self) {
        self.scim_provisioned = true;
    }

    pub fn id(&self) -> &OrganizationId {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn slug(&self) -> &str {
        &self.slug
    }

    pub fn description(&self) -> &str {
        &self.description
    }

    pub fn attributes(&self) -> &BTreeMap<String, String> {
        &self.attributes
    }

    pub fn status(&self) -> OrganizationStatus {
        self.status
    }

    pub fn config(&self) -> &OrganizationConfig {
        &self.config
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub fn updated_at(&self) -> Timestamp {
        self.updated_at
    }

    pub(crate) fn set_name(&mut self, name: String) {
        self.name = name;
    }

    pub(crate) fn set_description(&mut self, description: String) {
        self.description = description;
    }

    pub(crate) fn set_attributes(&mut self, attributes: BTreeMap<String, String>) {
        self.attributes = attributes;
    }

    pub(crate) fn set_status(&mut self, status: OrganizationStatus) {
        self.status = status;
    }

    pub(crate) fn set_config(&mut self, config: OrganizationConfig) {
        self.config = config;
    }

    pub(crate) fn set_updated_at(&mut self, ts: Timestamp) {
        self.updated_at = ts;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrganizationRole {
    Owner,
    Admin,
    Member,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationMembership {
    org_id: OrganizationId,
    user_id: UserId,
    role: OrganizationRole,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    additional_roles: Vec<String>,
    joined_at: Timestamp,
    invited_by: Option<UserId>,
}

impl OrganizationMembership {
    pub(crate) fn new(
        org_id: OrganizationId,
        user_id: UserId,
        role: OrganizationRole,
        joined_at: Timestamp,
        invited_by: Option<UserId>,
    ) -> Self {
        Self {
            org_id,
            user_id,
            role,
            additional_roles: Vec::new(),
            joined_at,
            invited_by,
        }
    }

    pub fn org_id(&self) -> &OrganizationId {
        &self.org_id
    }

    pub fn user_id(&self) -> &UserId {
        &self.user_id
    }

    pub fn role(&self) -> OrganizationRole {
        self.role
    }

    pub fn additional_roles(&self) -> &[String] {
        &self.additional_roles
    }

    pub fn joined_at(&self) -> Timestamp {
        self.joined_at
    }

    pub fn invited_by(&self) -> Option<&UserId> {
        self.invited_by.as_ref()
    }

    pub(crate) fn set_role(&mut self, role: OrganizationRole) {
        self.role = role;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvitationStatus {
    Pending,
    Accepted,
    Revoked,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationInvitation {
    id: InvitationId,
    org_id: OrganizationId,
    email: String,
    role: OrganizationRole,
    token_hash: String,
    status: InvitationStatus,
    expires_at: Timestamp,
    invited_by: UserId,
    created_at: Timestamp,
}

impl OrganizationInvitation {
    pub(crate) fn new(
        id: InvitationId,
        org_id: OrganizationId,
        email: String,
        role: OrganizationRole,
        token_hash: String,
        status: InvitationStatus,
        expires_at: Timestamp,
        invited_by: UserId,
        created_at: Timestamp,
    ) -> Self {
        Self {
            id,
            org_id,
            email,
            role,
            token_hash,
            status,
            expires_at,
            invited_by,
            created_at,
        }
    }

    pub fn id(&self) -> &InvitationId {
        &self.id
    }

    pub fn org_id(&self) -> &OrganizationId {
        &self.org_id
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    pub fn role(&self) -> OrganizationRole {
        self.role
    }

    pub(crate) fn token_hash(&self) -> &str {
        &self.token_hash
    }

    pub fn status(&self) -> InvitationStatus {
        self.status
    }

    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    pub fn invited_by(&self) -> &UserId {
        &self.invited_by
    }

    pub fn created_at(&self) -> Timestamp {
        self.created_at
    }

    pub(crate) fn set_accepted(&mut self) {
        self.status = InvitationStatus::Accepted;
    }

    pub(crate) fn set_revoked(&mut self) {
        self.status = InvitationStatus::Revoked;
    }
}

#[derive(Clone, Debug, Default)]
pub struct CreateOrganizationRequest {
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub config: Option<OrganizationConfig>,
    pub attributes: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub struct UpdateOrganizationRequest {
    pub name: Option<String>,
    pub description: Option<String>,
    pub status: Option<OrganizationStatus>,
    pub config: Option<OrganizationConfig>,
    pub attributes: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug)]
pub struct CreateInvitationRequest {
    pub org_id: OrganizationId,
    pub email: String,
    pub role: OrganizationRole,
    pub invited_by: UserId,
}

pub enum InvitationAcceptor {
    SignedIn(UserId),
    NewMember(NewMember),
}

pub struct NewMember {
    pub display_name: String,
    pub first_name: String,
    pub last_name: String,
    pub password: Option<CleartextPassword>,
}

#[derive(Clone, Debug)]
pub struct InvitationDetails {
    pub org_name: String,
    pub email: String,
    pub has_account: bool,
}
