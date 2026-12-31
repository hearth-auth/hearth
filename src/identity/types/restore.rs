use super::{
    AgentExport, ConsentExport, FederationLinkExport, MfaFactorExport, Organization,
    OrganizationInvitation, OrganizationMembership, RetiringSigningKeyExport, RevocationExport,
    ScimMappingExport,
};
use crate::identity::federation::IdpConfig;

#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum ImportRecords<'a> {
    Organizations(&'a [Organization]),
    MfaFactors(&'a [MfaFactorExport]),
    OrganizationMemberships(&'a [OrganizationMembership]),
    Consents(&'a [ConsentExport]),
    Agents(&'a [AgentExport]),
    FederationLinks(&'a [FederationLinkExport]),
    ScimMappings(&'a [ScimMappingExport]),
    Invitations(&'a [OrganizationInvitation]),
    Revocations(&'a [RevocationExport]),
    IdentityProviders(&'a [IdpConfig]),
    RetiringSigningKeys(&'a [RetiringSigningKeyExport]),
    RetiringIdTokenKeys(&'a [RetiringSigningKeyExport]),
}
