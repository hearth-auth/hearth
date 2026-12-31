pub mod apple;
pub mod connector;
pub mod fresh;
pub mod github;
pub mod http;
pub mod jws;
pub mod oidc;
pub mod placeholder;
pub mod presets;
pub mod saml;
pub mod service;
pub mod state;
pub mod types;

pub use apple::AppleConnector;
pub use connector::{AuthorizeUrl, IdpConnector};
pub use fresh::FreshSignIn;
pub use github::GithubConnector;
pub use http::{
    FedHttpRequest, FedHttpResponse, FederationHttpTransport, StubFederationTransport,
    StubResponse, UreqFederationTransport,
};
pub use jws::verify_jws;
pub use oidc::{
    fuzz_parse_id_token_claims, verify_id_token_claims, verify_iss_param, AudienceEntry,
    DiscoveryDocument, GenericOidcConnector, IdTokenClaims, IdpAudience, Jwk, JwksDoc,
};
pub use placeholder::{is_placeholder_address, placeholder_address};
pub use presets::{lookup as preset_lookup, Preset};
pub use service::{connector_callback_url, FederationOutcome, FederationService};
pub use state::{
    compute_confirm_ticket_mac, compute_federation_state_mac, generate_nonce,
    generate_pkce_verifier, generate_state_token, pkce_s256_challenge, verify_confirm_ticket_mac,
    verify_federation_state_mac,
};
pub use types::{
    AppleConfig, ConfirmLinkTicket, ExternalIdentity, FederatedAddress, FederationSecret,
    IdpConfig, IdpKind, LinkMode, StateBag,
};
