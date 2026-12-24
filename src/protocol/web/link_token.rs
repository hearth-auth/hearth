use std::sync::Arc;

use axum::extract::{OriginalUri, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::auth::{cookie_secret_bytes, cookie_value_from_headers, CookieSecret};
use super::WebState;
use crate::core::{ct_eq_secret_str, FormSecret};

pub const LINK_TOKEN_COOKIE: &str = "hearth_link_token";

pub const LINK_TOKEN_TTL_SECS: u64 = 900;

const MAX_TOKEN_LEN: usize = 2048;

#[derive(Clone, Copy, Debug)]
pub struct LinkTokenSpent;

#[must_use]
pub fn mark_spent(mut resp: Response) -> Response {
    resp.extensions_mut().insert(LinkTokenSpent);
    resp
}

#[must_use]
pub fn read(headers: &HeaderMap) -> Option<FormSecret> {
    cookie_value_from_headers(headers, LINK_TOKEN_COOKIE)
        .filter(|v| !v.is_empty())
        .map(|v| FormSecret::new(v.to_string()))
}

#[must_use]
pub fn link_binding(secret: &CookieSecret, token: &str) -> String {
    keyed_binding(secret, "hearth-link-binding", token)
}

#[must_use]
pub fn keyed_binding(secret: &CookieSecret, purpose: &str, token: &str) -> String {
    // INVARIANT: HMAC-SHA256 accepts a key of any length.
    #[allow(clippy::unwrap_used)]
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(cookie_secret_bytes(secret)).unwrap();
    mac.update(purpose.as_bytes());
    mac.update(b"|");
    mac.update(token.as_bytes());
    BASE64URL_NOPAD.encode(&mac.finalize().into_bytes())
}

#[must_use]
pub fn binding_matches(secret: &CookieSecret, token: &str, submitted: &str) -> bool {
    ct_eq_secret_str(&link_binding(secret, token), submitted)
}

#[must_use]
pub fn confirmed_token(
    state: &WebState,
    headers: &HeaderMap,
    link_binding: &str,
    csrf: &str,
    check_csrf: bool,
) -> Option<FormSecret> {
    if check_csrf {
        let csrf_ok = match super::auth::csrf_cookie_value_from_headers(headers) {
            Some(cookie) => super::auth::csrf_token_eq(cookie, csrf),
            None => state.dev_mode,
        };
        if !csrf_ok {
            return None;
        }
    }
    read(headers).filter(|t| binding_matches(&state.cookie_secret, t, link_binding))
}

pub const ORIGIN_COOKIE: &str = "hearth_fed_origin";

pub const ORIGIN_TTL_SECS: u64 = 24 * 60 * 60;

const ORIGIN_PURPOSE: &str = "hearth-federated-origin";

#[must_use]
pub fn origin_cookie(secret: &CookieSecret, token: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    let binding = keyed_binding(secret, ORIGIN_PURPOSE, token);
    format!(
        "{ORIGIN_COOKIE}={binding}; HttpOnly; Path=/ui; SameSite=Lax; \
         Max-Age={ORIGIN_TTL_SECS}{secure_attr}"
    )
}

const RETURN_COOKIE: &str = "hearth_fed_return";

#[must_use]
pub fn return_cookie(return_to: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    let value: String = form_urlencoded::byte_serialize(return_to.as_bytes()).collect();
    format!(
        "{RETURN_COOKIE}={value}; HttpOnly; Path=/ui; SameSite=Lax; \
         Max-Age={ORIGIN_TTL_SECS}{secure_attr}"
    )
}

#[must_use]
pub fn clear_return_cookie(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{RETURN_COOKIE}=; HttpOnly; Path=/ui; SameSite=Lax; Max-Age=0{secure_attr}")
}

#[must_use]
pub fn return_query(headers: &HeaderMap) -> Option<String> {
    let kept = cookie_value_from_headers(headers, RETURN_COOKIE)?;
    let query = format!("return_to={kept}");
    let (_, return_to) = form_urlencoded::parse(query.as_bytes()).next()?;
    super::auth::sanitize_return_to(&return_to)?;
    Some(query)
}

#[must_use]
pub fn clear_origin_cookie(secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{ORIGIN_COOKIE}=; HttpOnly; Path=/ui; SameSite=Lax; Max-Age=0{secure_attr}")
}

#[must_use]
pub fn verification_origin(
    secret: &CookieSecret,
    headers: &HeaderMap,
    token: &str,
) -> crate::identity::VerificationOrigin {
    let held = cookie_value_from_headers(headers, ORIGIN_COOKIE)
        .filter(|v| !v.is_empty())
        .is_some_and(|v| ct_eq_secret_str(&keyed_binding(secret, ORIGIN_PURPOSE, token), v));
    if held {
        crate::identity::VerificationOrigin::SameBrowser
    } else {
        crate::identity::VerificationOrigin::Elsewhere
    }
}

pub async fn stash(State(state): State<Arc<WebState>>, req: Request, next: Next) -> Response {
    let path = req
        .extensions()
        .get::<OriginalUri>()
        .map_or_else(|| req.uri().path().to_string(), |u| u.0.path().to_string());
    let secure = state.is_secure_request(req.headers());
    let cookie_path_ok = is_cookie_safe_path(&path);

    if req.method() == Method::GET && cookie_path_ok {
        if let Some((token, other_params)) = req.uri().query().and_then(split_token) {
            return stash_redirect(&path, &other_params, &token, secure);
        }
    }

    let mut resp = next.run(req).await;
    if resp.extensions().get::<LinkTokenSpent>().is_some() && cookie_path_ok {
        append_header(&mut resp, header::SET_COOKIE, &clear_cookie(&path, secure));
    }
    resp.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

fn stash_redirect(path: &str, other_params: &str, token: &FormSecret, secure: bool) -> Response {
    let location = if other_params.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{other_params}")
    };
    let cookie = if is_cookie_safe_token(token) {
        set_cookie(path, token, secure)
    } else {
        clear_cookie(path, secure)
    };
    let mut resp = StatusCode::SEE_OTHER.into_response();
    append_header(&mut resp, header::LOCATION, &location);
    append_header(&mut resp, header::SET_COOKIE, &cookie);
    let h = resp.headers_mut();
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn split_token(query: &str) -> Option<(FormSecret, String)> {
    let mut token = None;
    let mut rest = form_urlencoded::Serializer::new(String::new());
    for (name, value) in form_urlencoded::parse(query.as_bytes()) {
        if name == "token" {
            token.get_or_insert_with(|| FormSecret::new(value.into_owned()));
        } else {
            rest.append_pair(&name, &value);
        }
    }
    token.map(|t| (t, rest.finish()))
}

fn is_cookie_safe_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_LEN
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
}

fn is_cookie_safe_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~%".contains(&b))
}

fn set_cookie(path: &str, token: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{LINK_TOKEN_COOKIE}={token}; HttpOnly; Path={path}; SameSite=Lax; \
         Max-Age={LINK_TOKEN_TTL_SECS}{secure_attr}"
    )
}

fn clear_cookie(path: &str, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!("{LINK_TOKEN_COOKIE}=; HttpOnly; Path={path}; SameSite=Lax; Max-Age=0{secure_attr}")
}

fn append_header(resp: &mut Response, name: header::HeaderName, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        resp.headers_mut().append(name, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_token_decodes_the_token_and_keeps_the_rest() {
        let (token, rest) = split_token("a=1&token=ab%2Bc%3D&next=%2Fhome").expect("has token");
        assert_eq!(token.expose(), "ab+c=");
        assert_eq!(rest, "a=1&next=%2Fhome");
    }

    #[test]
    fn split_token_without_a_token_is_none() {
        assert!(split_token("next=%2Fhome&tokens=x").is_none());
    }

    #[test]
    fn split_token_drops_every_repeated_token() {
        let (token, rest) = split_token("token=first&token=second&x=1").expect("has token");
        assert_eq!(token.expose(), "first", "the first occurrence wins");
        assert_eq!(rest, "x=1", "no copy of the token survives in the redirect");
    }

    #[test]
    fn cookie_safe_tokens_are_the_minted_alphabets() {
        assert!(is_cookie_safe_token("aGVsbG8_d29ybGQ-"));
        assert!(is_cookie_safe_token(
            "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.c2ln"
        ));
        assert!(is_cookie_safe_token("0123abcdef"));
        assert!(!is_cookie_safe_token(""));
        assert!(!is_cookie_safe_token("has space"));
        assert!(!is_cookie_safe_token("semi;colon"));
        assert!(!is_cookie_safe_token("quote\""));
        assert!(!is_cookie_safe_token(&"a".repeat(MAX_TOKEN_LEN + 1)));
    }

    #[test]
    fn cookie_safe_paths_reject_header_breaking_characters() {
        assert!(is_cookie_safe_path("/ui/realms/acme/reset-password"));
        assert!(is_cookie_safe_path("/required-action/VERIFY_EMAIL/confirm"));
        assert!(!is_cookie_safe_path("//evil.test/ui"));
        assert!(!is_cookie_safe_path("/ui/realms/a;b/reset-password"));
        assert!(!is_cookie_safe_path("ui/relative"));
    }

    #[test]
    fn stash_and_clear_cookies_are_scoped_and_hardened() {
        let set = set_cookie("/ui/magic-link", "tok", true);
        assert_eq!(
            set,
            "hearth_link_token=tok; HttpOnly; Path=/ui/magic-link; SameSite=Lax; \
             Max-Age=900; Secure"
        );
        let clear = clear_cookie("/ui/magic-link", false);
        assert_eq!(
            clear,
            "hearth_link_token=; HttpOnly; Path=/ui/magic-link; SameSite=Lax; Max-Age=0"
        );
    }

    #[test]
    fn binding_is_keyed_and_token_specific() {
        let a = CookieSecret::from_bytes([1u8; 32]);
        let b = CookieSecret::from_bytes([2u8; 32]);
        let bind = link_binding(&a, "token-1");
        assert!(binding_matches(&a, "token-1", &bind));
        assert!(!binding_matches(&a, "token-2", &bind), "another token");
        assert!(!binding_matches(&b, "token-1", &bind), "another secret");
        assert!(!binding_matches(&a, "token-1", ""), "empty submission");
        assert!(
            !bind.contains("token-1"),
            "the binding does not reveal the token"
        );
    }

    #[test]
    fn read_ignores_an_empty_cookie() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("hearth_link_token=; other=1"),
        );
        assert!(read(&h).is_none());
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("other=1; hearth_link_token=abc"),
        );
        assert_eq!(read(&h).as_deref(), Some("abc"));
    }
}
