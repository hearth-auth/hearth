pub mod authn_request;
pub mod binding;
pub mod c14n;
pub mod error;
pub mod metadata;
pub mod response;
pub mod signature;
pub mod sp;
pub mod types;
pub mod xml;

pub use authn_request::{build_authn_request_xml, BuildAuthnRequestParams};
pub use binding::{build_redirect_url, parse_post_form_saml};
pub use error::SamlError;
pub use metadata::{build_sp_metadata, parse_idp_metadata, ParsedIdpMetadata, SpMetadataParams};
pub use response::{
    build_response_xml, extract_and_validate_assertion, parse_response, Assertion,
    BearerConfirmation, ResponseBuilder, SamlResponse,
};
pub use signature::{
    certificate_expiry_notices, sign_element, split_pem_certificates,
    validate_idp_certificate_bundle, validate_signing_cert_pem, verify_signed_element,
    verify_signed_element_with_any, SignedElement,
};
pub use sp::{SamlSpOutcome, SamlSpService};
pub use types::{
    AttributeMap, SamlIdpConfig, SamlNameIdFormat, SamlStateBag, SAML_ASSERTION_SENTINEL_SKEW_SECS,
    SAML_STATE_MAX_PER_REALM, SAML_STATE_TTL_SECS,
};
