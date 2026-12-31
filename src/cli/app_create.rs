use std::io::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use hearth::webhook::outbound;
use zeroize::Zeroizing;

use crate::cluster_cli::{read_roots, token_from_env};

#[derive(Args, Debug)]
pub(crate) struct AppCreateArgs {
    #[arg(
        long,
        help = "URL of the running Hearth server (e.g. `http://127.0.0.1:8080`)"
    )]
    server: String,

    #[arg(long, help = "Realm UUID to register the application under")]
    realm_id: String,

    #[arg(long, help = "Human-readable name for the application")]
    name: String,

    #[arg(long, help = "OAuth 2.0 redirect URI for the application")]
    redirect_uri: String,

    #[arg(
        long,
        required_unless_present = "token",
        conflicts_with = "token",
        help = "Name of the environment variable that holds an access token of an administrator of the realm, with `hearth.clients.admin` or `hearth.admin`. The token is never printed"
    )]
    token_env: Option<String>,

    #[arg(
        long,
        help = "The access token itself. Other users of this host can read it in the process list: use --token-env"
    )]
    token: Option<Zeroizing<String>>,

    #[arg(
        long,
        help = "PEM file of the CA that signed the server's HTTPS certificate. Without it the Mozilla root CAs are trusted"
    )]
    ca_cert: Option<PathBuf>,
}

pub(crate) fn run_app_create(args: AppCreateArgs) -> Result<(), Box<dyn std::error::Error>> {
    let token = match (args.token, &args.token_env) {
        (Some(token), _) => token,
        (None, Some(name)) => token_from_env(name)?,
        (None, None) => return Err("--token-env is required".into()),
    };
    let mut tls = ureq::tls::TlsConfig::builder();
    if let Some(path) = &args.ca_cert {
        tls = tls.root_certs(read_roots(path)?);
    }
    let url = format!("{}/clients", args.server.trim_end_matches('/'));
    let body = serde_json::json!({
        "client_name": args.name,
        "redirect_uris": [args.redirect_uri],
    });

    let calls = outbound::config(Duration::from_secs(10), Duration::from_secs(60))
        .http_status_as_error(false)
        .tls_config(tls.build())
        .build();
    let bearer = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let answer = outbound::agent_for_one_call(calls)
        .post(&url)
        .header("Authorization", bearer.as_str())
        .header("X-Realm-ID", &args.realm_id)
        .send_json(&body)
        .map_err(|e| format!("no answer from {url}: {e}"))?;
    let status = answer.status();
    let text = outbound::text(answer)?;
    if !status.is_success() {
        return Err(format!("the server answered {status}: {}", text.trim()).into());
    }
    writeln!(std::io::stdout().lock(), "{}", text.trim())?;
    Ok(())
}
