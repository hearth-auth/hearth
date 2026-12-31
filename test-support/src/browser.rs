use axum::body::{to_bytes, Body};
use axum::http::{header, Request};
use axum::response::Response;
use tower::ServiceExt;

#[derive(Clone, Debug)]
struct Cookie {
    name: String,
    value: String,
    path: String,
}

#[derive(Clone)]
pub struct Browser {
    app: axum::Router,
    jar: Vec<Cookie>,
    headers: Vec<(String, String)>,
}

impl Browser {
    pub fn new(app: axum::Router) -> Self {
        Self {
            app,
            jar: Vec::new(),
            headers: Vec::new(),
        }
    }

    pub fn set_header(&mut self, name: &str, value: &str) {
        self.headers.retain(|(known, _)| known != name);
        self.headers.push((name.to_string(), value.to_string()));
    }

    pub fn accept_set_cookie(&mut self, line: &str, request_path: &str) {
        let mut parts = line.split(';');
        let Some((name, value)) = parts.next().and_then(|p| p.trim().split_once('=')) else {
            return;
        };
        let mut path = default_path(request_path);
        let mut delete = false;
        for attr in parts {
            let attr = attr.trim();
            let (key, val) = attr.split_once('=').unwrap_or((attr, ""));
            if key.eq_ignore_ascii_case("path") && val.starts_with('/') {
                path = val.to_string();
            } else if key.eq_ignore_ascii_case("max-age") && val.trim() == "0" {
                delete = true;
            }
        }
        self.jar.retain(|c| !(c.name == name && c.path == path));
        if !delete {
            self.jar.push(Cookie {
                name: name.to_string(),
                value: value.to_string(),
                path,
            });
        }
    }

    pub fn cookie_header(&self, request_path: &str) -> Option<String> {
        let mut matching: Vec<&Cookie> = self
            .jar
            .iter()
            .filter(|c| path_matches(request_path, &c.path))
            .collect();
        if matching.is_empty() {
            return None;
        }
        matching.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
        Some(
            matching
                .iter()
                .map(|c| format!("{}={}", c.name, c.value))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    pub fn has_cookie(&self, name: &str) -> bool {
        self.jar.iter().any(|c| c.name == name)
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        self.jar
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.value.clone())
    }

    pub async fn post_json(
        &mut self,
        uri: &str,
        body: &serde_json::Value,
        headers: &[(&str, &str)],
    ) -> Response {
        let mut req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        self.send(uri, req, Body::from(body.to_string())).await
    }

    pub async fn get(&mut self, uri: &str) -> Response {
        let req = Request::builder().method("GET").uri(uri);
        self.send(uri, req, Body::empty()).await
    }

    pub async fn post_form(&mut self, uri: &str, fields: &[(String, String)]) -> Response {
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .finish();
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        self.send(uri, req, Body::from(body)).await
    }

    pub async fn confirm_mailed_code(
        &mut self,
        page: &str,
        last_mail: impl FnOnce() -> String,
    ) -> Response {
        let (send, verify) = (format!("{page}/send"), format!("{page}/verify"));
        let asked = body_text(self.get(page).await).await;
        let form = self.post_form(&send, &hidden_fields(&asked, &send)).await;
        let mut fields = hidden_fields(&body_text(form).await, &verify);
        let mail = last_mail();
        let code = mail
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|word| word.len() == 6 && word.bytes().all(|b| b.is_ascii_digit()));
        fields.push(("code".to_string(), code.expect("a mailed code").to_string()));
        self.post_form(&verify, &fields).await
    }

    async fn send(
        &mut self,
        uri: &str,
        mut req: axum::http::request::Builder,
        body: Body,
    ) -> Response {
        let path = uri.split('?').next().unwrap_or(uri).to_string();
        if let Some(cookies) = self.cookie_header(&path) {
            req = req.header(header::COOKIE, cookies);
        }
        for (name, value) in &self.headers {
            req = req.header(name.as_str(), value.as_str());
        }
        let resp = self
            .app
            .clone()
            .oneshot(req.body(body).expect("build request"))
            .await
            .expect("oneshot");
        let lines: Vec<String> = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(str::to_string)
            .collect();
        assert_eq!(
            starts_a_session(&lines),
            lines
                .iter()
                .any(|line| line.starts_with("__Host-hearth_device_")),
            "{path}: a completed sign-in, and nothing else, sets the device cookie"
        );
        for line in lines {
            self.accept_set_cookie(&line, &path);
        }
        resp
    }
}

fn starts_a_session(set_cookies: &[String]) -> bool {
    set_cookies.iter().any(|line| {
        line.starts_with("hearth_ui_session=") && !line.starts_with("hearth_ui_session=;")
    })
}

pub fn location(resp: &Response) -> Option<String> {
    let value = |name| resp.headers().get(name).and_then(|v| v.to_str().ok());
    value(header::LOCATION).map(str::to_string).or_else(|| {
        value(header::REFRESH)
            .and_then(|v| v.split_once(";url="))
            .map(|(_, url)| url.to_string())
    })
}

pub async fn body_text(resp: Response) -> String {
    let bytes = to_bytes(resp.into_body(), 4 << 20).await.expect("body");
    String::from_utf8_lossy(&bytes).into_owned()
}

pub async fn opened_field(app: &axum::Router, cookie: &str, path: &str) -> String {
    let request = Request::get(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("request");
    let page = app.clone().oneshot(request).await.expect("response");
    let fields = hidden_fields(&body_text(page).await, path);
    let opened = fields.iter().find(|(name, _)| name == "opened");
    opened.map_or_else(String::new, |(_, value)| format!("&opened={value}"))
}

pub fn hidden_fields(html: &str, action: &str) -> Vec<(String, String)> {
    let marker = format!("action=\"{action}\"");
    let start = html
        .find(&marker)
        .unwrap_or_else(|| panic!("no form posting to {action} on the page"));
    let form = &html[start..];
    let form = &form[..form.find("</form>").unwrap_or(form.len())];
    let mut fields = Vec::new();
    for input in form.split("<input").skip(1) {
        let tag = &input[..input.find('>').unwrap_or(input.len())];
        if !tag.contains("type=\"hidden\"") {
            continue;
        }
        let attr = |name: &str| {
            let key = format!("{name}=\"");
            tag.find(&key).map(|i| {
                let rest = &tag[i + key.len()..];
                unescape(&rest[..rest.find('"').unwrap_or(rest.len())])
            })
        };
        if let Some(name) = attr("name") {
            fields.push((name, attr("value").unwrap_or_default()));
        }
    }
    fields
}

fn unescape(s: &str) -> String {
    s.replace("&#x2F;", "/")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn default_path(request_path: &str) -> String {
    match request_path.rfind('/') {
        Some(0) | None => "/".to_string(),
        Some(i) => request_path[..i].to_string(),
    }
}

fn path_matches(request_path: &str, cookie_path: &str) -> bool {
    request_path == cookie_path
        || (request_path.starts_with(cookie_path)
            && (cookie_path.ends_with('/')
                || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/')))
}
