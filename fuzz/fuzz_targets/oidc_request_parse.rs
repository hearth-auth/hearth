#![no_main]

use libfuzzer_sys::fuzz_target;

use hearth::identity::{
    IntrospectionResponse, JarClaims, Jwk, JwksDocument, OidcDiscoveryDocument, TokenClaims,
};

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<OidcDiscoveryDocument>(data);
    let _ = serde_json::from_slice::<JwksDocument>(data);
    let _ = serde_json::from_slice::<Jwk>(data);
    let _ = serde_json::from_slice::<JarClaims>(data);
    let _ = serde_json::from_slice::<IntrospectionResponse>(data);
    let _ = serde_json::from_slice::<TokenClaims>(data);

    let lossy = String::from_utf8_lossy(data);
    let escaped = serde_json::to_string(lossy.as_ref()).unwrap_or_else(|_| "\"\"".to_string());
    let wrapped = format!(
        r#"{{"keys":[{{"kty":{escaped},"crv":{escaped},"x":{escaped},"kid":{escaped},"alg":{escaped},"use":{escaped}}}]}}"#
    );
    let _ = serde_json::from_str::<JwksDocument>(&wrapped);
});
