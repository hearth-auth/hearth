use serde::Deserialize;

#[derive(Debug)]
pub enum SeedError {
    Http(reqwest::Error),
    Api {
        op: &'static str,
        status: u16,
        body: String,
    },
    Io(std::io::Error),
}

impl std::fmt::Display for SeedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Http(e) => write!(f, "http error: {e}"),
            Self::Api { op, status, body } => {
                write!(f, "{op} failed: HTTP {status}: {body}")
            }
            Self::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for SeedError {}

impl From<reqwest::Error> for SeedError {
    fn from(e: reqwest::Error) -> Self {
        Self::Http(e)
    }
}

impl From<std::io::Error> for SeedError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub const DEV_REALM_NAME: &str = "dev-realm";

#[derive(Debug)]
pub struct Bootstrap {
    pub realm_id: String,
    #[allow(dead_code)]
    pub realm_name: String,
    pub admin_token: String,
}

#[derive(Deserialize)]
struct BootstrapResponse {
    realm_id: String,
    access_token: String,
}

#[derive(Deserialize)]
struct CreatedUser {
    id: String,
}

#[derive(Deserialize)]
struct RegisteredClient {
    client_id: String,
}

#[derive(Deserialize)]
struct DcrRegisteredClient {
    client_id: String,
    client_secret: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct IntrospectionResponse {
    active: bool,
}

#[derive(Deserialize)]
struct DevSessionResponse {
    session_id: String,
}

pub struct SeedClient {
    base_url: String,
    realm_id: String,
    realm_name: String,
    http: reqwest::Client,
}

impl SeedClient {
    pub async fn bootstrap(
        base_url: &str,
        admin_token: Option<&str>,
    ) -> Result<(Self, Bootstrap), SeedError> {
        let base_url = base_url.trim_end_matches('/').to_string();
        let anon = reqwest::Client::builder().build()?;
        let mut req = anon.post(format!("{base_url}/admin/bootstrap"));
        if let Some(token) = admin_token {
            req = req.bearer_auth(token);
        }
        let resp = req.send().await?;
        let boot: BootstrapResponse = json_or_err("bootstrap", resp).await?;

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            "X-Realm-ID",
            reqwest::header::HeaderValue::from_str(&boot.realm_id)
                .map_err(|_| api_err("bootstrap", 0, "invalid realm id in response"))?,
        );
        headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_str(&format!("Bearer {}", boot.access_token))
                .map_err(|_| api_err("bootstrap", 0, "invalid token in response"))?,
        );
        let http = reqwest::Client::builder()
            .default_headers(headers)
            .build()?;

        let bootstrap = Bootstrap {
            realm_id: boot.realm_id.clone(),
            realm_name: DEV_REALM_NAME.to_string(),
            admin_token: boot.access_token.clone(),
        };
        let client = Self {
            base_url,
            realm_id: boot.realm_id,
            realm_name: DEV_REALM_NAME.to_string(),
            http,
        };
        Ok((client, bootstrap))
    }

    #[must_use]
    pub fn realm_id(&self) -> &str {
        &self.realm_id
    }

    #[must_use]
    pub fn realm_name(&self) -> &str {
        &self.realm_name
    }

    pub async fn create_user(&self, email: &str, display_name: &str) -> Result<String, SeedError> {
        let resp = self
            .http
            .post(format!("{}/admin/users", self.base_url))
            .json(&serde_json::json!({
                "email": email,
                "display_name": display_name,
            }))
            .send()
            .await?;
        let user: CreatedUser = json_or_err("create_user", resp).await?;
        Ok(user.id)
    }

    pub async fn register_client(&self, name: &str) -> Result<String, SeedError> {
        let resp = self
            .http
            .post(format!("{}/clients", self.base_url))
            .json(&serde_json::json!({
                "client_name": name,
                "redirect_uris": ["https://loadtest.test/callback"],
                "grant_types": ["authorization_code"],
            }))
            .send()
            .await?;
        let client: RegisteredClient = json_or_err("register_client", resp).await?;
        Ok(client.client_id)
    }

    pub async fn set_dcr_policy(&self, policy: &str) -> Result<(), SeedError> {
        let resp = self
            .http
            .patch(format!(
                "{}/admin/realms/{}/config",
                self.base_url, self.realm_id
            ))
            .json(&serde_json::json!({"dcr_policy": policy}))
            .send()
            .await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(status_err("set_dcr_policy", resp).await)
        }
    }

    pub async fn set_introspection_mode(&self, client_id: &str) -> Result<(), SeedError> {
        let resp = self
            .http
            .patch(format!("{}/admin/applications/{client_id}", self.base_url))
            .json(&serde_json::json!({"access_token_authorization": "introspection"}))
            .send()
            .await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(status_err("set_introspection_mode", resp).await)
        }
    }

    pub async fn register_confidential_client(
        &self,
        name: &str,
    ) -> Result<(String, String), SeedError> {
        let resp = self
            .http
            .post(format!("{}/register", self.base_url))
            .json(&serde_json::json!({
                "client_name": name,
                "grant_types": ["client_credentials"],
            }))
            .send()
            .await?;
        let client: DcrRegisteredClient = json_or_err("register_confidential_client", resp).await?;
        Ok((client.client_id, client.client_secret))
    }

    pub async fn seed_token(&self, user_id: &str) -> Result<String, SeedError> {
        let resp = self
            .http
            .post(format!("{}/dev/seed-token", self.base_url))
            .json(&serde_json::json!({"user_id": user_id}))
            .send()
            .await?;
        let token: TokenResponse = json_or_err("seed_token", resp).await?;
        Ok(token.access_token)
    }

    pub async fn create_dev_session(&self, user_id: &str) -> Result<String, SeedError> {
        let resp = self
            .http
            .post(format!("{}/dev/seed-session", self.base_url))
            .json(&serde_json::json!({"user_id": user_id}))
            .send()
            .await?;
        let session: DevSessionResponse = json_or_err("create_dev_session", resp).await?;
        Ok(session.session_id)
    }

    pub async fn set_password(&self, user_id: &str, password: &str) -> Result<(), SeedError> {
        let resp = self
            .http
            .post(format!("{}/dev/seed-password", self.base_url))
            .json(&serde_json::json!({"user_id": user_id, "password": password}))
            .send()
            .await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(status_err("set_password", resp).await)
        }
    }

    pub async fn client_credentials_token(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<String, SeedError> {
        let resp = self
            .http
            .post(format!("{}/token", self.base_url))
            .basic_auth(client_id, Some(client_secret))
            .form(&[("grant_type", "client_credentials"), ("scope", "openid")])
            .send()
            .await?;
        let token: TokenResponse = json_or_err("client_credentials_token", resp).await?;
        Ok(token.access_token)
    }

    pub async fn revoke(
        &self,
        client_id: &str,
        client_secret: &str,
        token: &str,
    ) -> Result<(), SeedError> {
        let resp = self
            .http
            .post(format!("{}/revoke", self.base_url))
            .basic_auth(client_id, Some(client_secret))
            .json(&serde_json::json!({
                "token": token,
                "token_type_hint": "access_token",
            }))
            .send()
            .await?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(status_err("revoke", resp).await)
        }
    }

    pub async fn introspect_active(
        &self,
        client_id: &str,
        client_secret: &str,
        token: &str,
    ) -> Result<bool, SeedError> {
        let resp = self
            .http
            .post(format!("{}/introspect", self.base_url))
            .basic_auth(client_id, Some(client_secret))
            .json(&serde_json::json!({ "token": token }))
            .send()
            .await?;
        let body: IntrospectionResponse = json_or_err("introspect", resp).await?;
        Ok(body.active)
    }
}

async fn json_or_err<T: serde::de::DeserializeOwned>(
    op: &'static str,
    resp: reqwest::Response,
) -> Result<T, SeedError> {
    if resp.status().is_success() {
        Ok(resp.json::<T>().await?)
    } else {
        Err(status_err(op, resp).await)
    }
}

async fn status_err(op: &'static str, resp: reqwest::Response) -> SeedError {
    let status = resp.status().as_u16();
    let mut body = resp.text().await.unwrap_or_default();
    body.truncate(500);
    SeedError::Api { op, status, body }
}

fn api_err(op: &'static str, status: u16, body: &str) -> SeedError {
    SeedError::Api {
        op,
        status,
        body: body.to_string(),
    }
}
