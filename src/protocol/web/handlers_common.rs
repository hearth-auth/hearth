use askama::Template;

use super::templates::Flash;

pub(crate) const PASSWORD_LEAKED: &str =
    "This password appears in a known data leak. Choose a different one.";

#[derive(Template)]
#[template(path = "ui/errors/not_found.html")]
pub(crate) struct NotFoundTemplate {
    pub(crate) title: &'static str,
    pub(crate) message: String,
    pub(crate) chrome: bool,
    pub(crate) active: &'static str,
    pub(crate) user_email: Option<String>,
    pub(crate) is_admin: bool,
    pub(crate) flash: Option<Flash>,
    pub(crate) csrf: Option<String>,
    pub(crate) narrow: bool,
    pub(crate) product_name: String,
    pub(crate) logo_url: String,
    pub(crate) realm_theme_url: Option<String>,
    pub(crate) inline_theme_css: Option<String>,
}

impl NotFoundTemplate {
    pub(crate) fn new(message: String) -> Self {
        Self::titled("Not Found", message)
    }

    pub(crate) fn titled(title: &'static str, message: String) -> Self {
        Self {
            title,
            message,
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: "Hearth".to_string(),
            logo_url: super::DEFAULT_LOGO_URL.to_string(),
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(Template)]
#[template(path = "ui/errors/forbidden.html")]
pub(crate) struct ForbiddenTemplate {
    pub(crate) detail: &'static str,
    pub(crate) back_href: String,
    pub(crate) back_label: &'static str,
    pub(crate) chrome: bool,
    pub(crate) active: &'static str,
    pub(crate) user_email: Option<String>,
    pub(crate) is_admin: bool,
    pub(crate) flash: Option<Flash>,
    pub(crate) csrf: Option<String>,
    pub(crate) narrow: bool,
    pub(crate) product_name: String,
    pub(crate) logo_url: String,
    pub(crate) realm_theme_url: Option<String>,
    pub(crate) inline_theme_css: Option<String>,
}

impl ForbiddenTemplate {
    pub(crate) fn new(user_email: Option<String>) -> Self {
        Self {
            detail: "You do not have permission to view this page.",
            back_href: "/ui/".to_string(),
            back_label: "Return to the dashboard",
            chrome: true,
            active: "",
            user_email,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: "Hearth".to_string(),
            logo_url: super::DEFAULT_LOGO_URL.to_string(),
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }

    pub(crate) fn refused_network(sign_in: String) -> Self {
        Self {
            detail: "Your organization does not allow access from your current network. \
                     Connect to an allowed network, then sign in again.",
            back_href: sign_in,
            back_label: "Back to sign-in",
            chrome: false,
            ..Self::new(None)
        }
    }
}

#[derive(Template)]
#[template(path = "ui/errors/server_error.html")]
pub(crate) struct ServerErrorTemplate {
    pub(crate) chrome: bool,
    pub(crate) active: &'static str,
    pub(crate) user_email: Option<String>,
    pub(crate) is_admin: bool,
    pub(crate) flash: Option<Flash>,
    pub(crate) csrf: Option<String>,
    pub(crate) narrow: bool,
    pub(crate) product_name: String,
    pub(crate) logo_url: String,
    pub(crate) realm_theme_url: Option<String>,
    pub(crate) inline_theme_css: Option<String>,
}

impl ServerErrorTemplate {
    pub(crate) fn new() -> Self {
        Self {
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: "Hearth".to_string(),
            logo_url: super::DEFAULT_LOGO_URL.to_string(),
            realm_theme_url: None,
            inline_theme_css: None,
        }
    }
}

#[derive(askama::Template)]
#[template(path = "ui/errors/service_unavailable.html")]
pub(crate) struct KdfShedTemplate {
    pub(crate) retry_after_secs: u64,
    pub(crate) retry_url: Option<String>,
    pub(crate) chrome: bool,
    pub(crate) active: &'static str,
    pub(crate) user_email: Option<String>,
    pub(crate) is_admin: bool,
    pub(crate) flash: Option<Flash>,
    pub(crate) csrf: Option<String>,
    pub(crate) narrow: bool,
    pub(crate) product_name: String,
    pub(crate) logo_url: String,
    pub(crate) realm_theme_url: Option<String>,
    pub(crate) inline_theme_css: Option<String>,
}

use axum::http::StatusCode;
use axum::response::Response;

use super::templates::render_status;

pub(crate) fn not_found(msg: &str) -> Response {
    render_status(
        &NotFoundTemplate::new(msg.to_string()),
        StatusCode::NOT_FOUND,
    )
}

pub(crate) fn not_found_authed(
    state: &super::WebState,
    session: &super::auth::UiSession,
    msg: &str,
) -> Response {
    render_status(
        &NotFoundTemplate {
            title: "Not Found",
            message: msg.to_string(),
            chrome: true,
            active: "",
            user_email: Some(session.user_email.clone()),
            is_admin: super::handlers::is_admin(state, session),
            flash: None,
            csrf: session.csrf.clone(),
            narrow: true,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        },
        StatusCode::NOT_FOUND,
    )
}

pub(crate) fn sign_in_refused(realm_name: &str, detail: &'static str) -> Response {
    render_status(
        &ForbiddenTemplate {
            detail,
            ..ForbiddenTemplate::refused_network(super::auth::login_url_for_realm(Some(realm_name)))
        },
        StatusCode::FORBIDDEN,
    )
}

pub(crate) fn version_of(written_by_the_form: &impl serde::Serialize) -> String {
    use sha2::Digest as _;
    serde_json::to_vec(written_by_the_form).map_or_else(
        |_| String::new(),
        |bytes| data_encoding::BASE64URL_NOPAD.encode(&sha2::Sha256::digest(bytes)),
    )
}

pub(crate) fn opened_record<T, E: std::fmt::Display>(
    loaded: Result<Option<T>, E>,
    version: impl Fn(&T) -> String,
    opened: &str,
    missing: &str,
) -> Result<T, Response> {
    match loaded {
        Ok(Some(record)) if !opened.is_empty() && opened == version(&record) => Ok(record),
        Ok(Some(_)) => Err(render_status(
            &NotFoundTemplate::titled("Changed in the meantime", STALE_FORM.to_string()),
            StatusCode::CONFLICT,
        )),
        Ok(None) => Err(not_found(missing)),
        Err(e) => {
            tracing::warn!(error = %e, "loading the edited record failed");
            Err(server_error())
        }
    }
}

const STALE_FORM: &str =
    "This was changed while your form was open, so nothing is saved. Open the \
                          edit page again to see the current values, and make your change there.";

#[derive(Template)]
#[template(path = "ui/errors/bad_request.html")]
struct BadRequestTemplate {
    message: String,
    chrome: bool,
    active: &'static str,
    user_email: Option<String>,
    is_admin: bool,
    flash: Option<Flash>,
    csrf: Option<String>,
    narrow: bool,
    product_name: String,
    logo_url: String,
    realm_theme_url: Option<String>,
    inline_theme_css: Option<String>,
}

pub(crate) fn bad_request(msg: &str) -> Response {
    render_status(
        &BadRequestTemplate {
            message: msg.to_string(),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: "Hearth".to_string(),
            logo_url: super::DEFAULT_LOGO_URL.to_string(),
            realm_theme_url: None,
            inline_theme_css: None,
        },
        StatusCode::BAD_REQUEST,
    )
}

#[derive(Template)]
#[template(path = "ui/errors/too_many_requests.html")]
pub(crate) struct TooManyRequestsTemplate {
    pub(crate) message: String,
    pub(crate) chrome: bool,
    pub(crate) active: &'static str,
    pub(crate) user_email: Option<String>,
    pub(crate) is_admin: bool,
    pub(crate) flash: Option<Flash>,
    pub(crate) csrf: Option<String>,
    pub(crate) narrow: bool,
    pub(crate) product_name: String,
    pub(crate) logo_url: String,
    pub(crate) realm_theme_url: Option<String>,
    pub(crate) inline_theme_css: Option<String>,
}

pub(crate) fn too_many_requests(state: &super::WebState, msg: &str) -> Response {
    render_status(
        &TooManyRequestsTemplate {
            message: msg.to_string(),
            chrome: false,
            active: "",
            user_email: None,
            is_admin: false,
            flash: None,
            csrf: None,
            narrow: true,
            product_name: state.product_name.clone(),
            logo_url: state.logo_url.clone(),
            realm_theme_url: state.realm_theme_url(),
            inline_theme_css: state.inline_theme_css(),
        },
        StatusCode::TOO_MANY_REQUESTS,
    )
}

pub(crate) fn lookup_failed(err: &crate::identity::IdentityError) -> Response {
    let status = if crate::protocol::http::credential_unavailable_response(err).is_some() {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    render_status(&ServerErrorTemplate::new(), status)
}

pub(crate) fn server_error() -> Response {
    render_status(
        &ServerErrorTemplate::new(),
        StatusCode::INTERNAL_SERVER_ERROR,
    )
}

#[derive(serde::Serialize)]
pub(super) struct PasskeyAlgorithm {
    r#type: &'static str,
    alg: i64,
}

pub(super) fn passkey_algorithms() -> [PasskeyAlgorithm; 2] {
    crate::identity::PASSKEY_ALGORITHMS.map(|alg| PasskeyAlgorithm {
        r#type: "public-key",
        alg,
    })
}

pub(crate) async fn add_registration_extensions(
    state: &super::WebState,
    realm_id: &crate::core::RealmId,
    options: &mut serde_json::Value,
) {
    let policy = state
        .identity
        .get_realm(realm_id)
        .await
        .ok()
        .flatten()
        .and_then(|r| r.config().webauthn_attestation.clone());
    let inputs = crate::identity::RegistrationExtensionInputs::for_policy(policy.as_ref());
    if inputs.is_empty() {
        return;
    }
    if let (Some(obj), Ok(value)) = (options.as_object_mut(), serde_json::to_value(&inputs)) {
        obj.insert("extensions".to_string(), value);
    }
}

pub struct FriendlyForm<T>(pub T);

impl<T, S> axum::extract::FromRequest<S> for FriendlyForm<T>
where
    T: serde::de::DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = axum::response::Response;

    async fn from_request(req: axum::extract::Request, state: &S) -> Result<Self, Self::Rejection> {
        match axum::Form::<T>::from_request(req, state).await {
            Ok(axum::Form(value)) => Ok(Self(value)),
            Err(rejection) => {
                tracing::warn!(error = %rejection, "form deserialization failed");
                Err(bad_request(
                    "We couldn't read that form. Please go back and try again.",
                ))
            }
        }
    }
}

pub(crate) fn empty_string_as_none<'de, D, T>(de: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    let opt: Option<String> = serde::Deserialize::deserialize(de)?;
    match opt.as_deref() {
        None | Some("") => Ok(None),
        Some(s) => s.parse::<T>().map(Some).map_err(serde::de::Error::custom),
    }
}

pub(crate) fn string_or_vec<'de, D>(de: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct StringOrVec;

    impl<'de> serde::de::Visitor<'de> for StringOrVec {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a string or sequence of strings")
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Vec<String>, E> {
            Ok(vec![v.to_owned()])
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Vec<String>, A::Error> {
            let mut out = Vec::new();
            while let Some(s) = seq.next_element::<String>()? {
                out.push(s);
            }
            Ok(out)
        }
    }

    de.deserialize_any(StringOrVec)
}

pub(crate) fn collect_form_pairs(body: &[u8]) -> Vec<(String, String)> {
    form_urlencoded::parse(body).into_owned().collect()
}

pub(crate) fn form_scalar(pairs: &[(String, String)], key: &str) -> String {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

pub(crate) fn form_vec(pairs: &[(String, String)], key: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.clone())
        .collect()
}

pub(crate) fn form_opt_u32(pairs: &[(String, String)], key: &str) -> Option<u32> {
    let s = form_scalar(pairs, key);
    if s.is_empty() {
        None
    } else {
        s.parse().ok()
    }
}
