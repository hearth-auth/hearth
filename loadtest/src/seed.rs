use crate::client::{SeedClient, SeedError};
use crate::handle::{SeedHandle, SeededRealm, SeededSession, SeededToken, SeededUser};
use crate::params::SeedParams;

pub async fn run_seed(params: &SeedParams) -> Result<SeedHandle, SeedError> {
    println!("hearth-loadtest seed: {}", params.dataset_shape_summary());
    println!("  target: {}", params.target_host);

    if params.allow_remote_target {
        println!(
            "  WARNING: --allow-remote-target set — seeding a NON-loopback host. \
             Only do this to an isolated lab instance you control."
        );
    }

    if params.realms > 1 {
        println!(
            "  WARNING: POST /admin/realms is disabled on the server (realms come \
             from hearth.yaml). Seeding the single bootstrap dev realm only; \
             requested realms={} clamped to 1. See the README for multi-realm runs.",
            params.realms
        );
    }

    let (client, boot) =
        match SeedClient::bootstrap(&params.target_host, params.admin_token.as_deref()).await {
            Ok(v) => v,
            Err(e) => {
                if params.admin_token.is_none()
                    && matches!(
                        &e,
                        SeedError::Api {
                            op: "bootstrap",
                            status: 401,
                            ..
                        }
                    )
                {
                    eprintln!(
                        "  HINT: this target is already bootstrapped, so anonymous \
                         POST /admin/bootstrap is rejected. Re-run with the admin bearer \
                         token from your first bootstrap:\n\
                         \x20     make seed ARGS=\"--admin-token $ADMIN_TOKEN ...\"\n\
                         \x20   (or set HEARTH_LOADTEST_ADMIN_TOKEN). Alternatively restart \
                         the dev server from a clean data dir, or use `make loadtest`, which \
                         boots its own fresh instance. See loadtest/README.md."
                    );
                }
                return Err(e);
            }
        };
    println!("  bootstrapped realm {}", boot.realm_id);

    let realm = seed_realm(&client, params, 0).await?;

    let mut handle = SeedHandle::new(params);
    handle.admin_token = boot.admin_token;
    handle.realms.push(realm);

    let out = std::path::Path::new(&params.seed_out);
    handle.write_to(out)?;
    println!(
        "  wrote seed handle: {} ({} users, {} sessions, {} tokens of which {} revoked)",
        params.seed_out,
        handle.realms.iter().map(|r| r.users.len()).sum::<usize>(),
        handle.total_sessions(),
        handle.total_tokens(),
        handle.total_revoked(),
    );

    Ok(handle)
}

async fn seed_realm(
    client: &SeedClient,
    params: &SeedParams,
    realm_index: u32,
) -> Result<SeededRealm, SeedError> {
    let client_id = client.register_client("hearth-loadtest").await?;
    println!("    registered OAuth client {}", &client_id[..8]);

    client.set_dcr_policy("authenticated").await?;
    let cc_result = client
        .register_confidential_client("hearth-loadtest-cc")
        .await;
    let restore = client.set_dcr_policy("disabled").await;
    let (cc_client_id, cc_client_secret) = cc_result?;
    restore?;
    client.set_introspection_mode(&cc_client_id).await?;
    println!(
        "    registered confidential client_credentials client {} (issuance plane)",
        &cc_client_id[..8]
    );

    let mut users = Vec::with_capacity(params.users_per_realm as usize);
    for user_index in 0..params.users_per_realm {
        let email = params.user_email(realm_index, user_index);
        let id = client.create_user(&email, "Load Test User").await?;
        if let Some(password) = params.login_password.as_deref() {
            client.set_password(&id, password).await?;
        }
        users.push(SeededUser { id, email });
    }
    if params.login_password.is_some() {
        println!(
            "    created {} users (with login password for the login/KDF plane)",
            users.len()
        );
    } else {
        println!("    created {} users", users.len());
    }

    let mut tokens = Vec::with_capacity(users.len());
    for user in &users {
        let access_token = client.seed_token(&user.id).await?;
        tokens.push(SeededToken {
            user_email: user.email.clone(),
            access_token,
            revoked: false,
        });
    }
    println!("    minted {} access tokens", tokens.len());

    let want_revoked = params.revoked_per_realm() as usize;
    let revoke_count = revoke_target_count(want_revoked, tokens.len());
    for token in tokens.iter_mut().take(revoke_count) {
        let owned = client
            .client_credentials_token(&cc_client_id, &cc_client_secret)
            .await?;
        if !client
            .introspect_active(&cc_client_id, &cc_client_secret, &owned)
            .await?
        {
            return Err(SeedError::Api {
                op: "pre-revoke",
                status: 200,
                body: "a freshly minted token does not introspect active:true".to_string(),
            });
        }
        client
            .revoke(&cc_client_id, &cc_client_secret, &owned)
            .await?;
        if client
            .introspect_active(&cc_client_id, &cc_client_secret, &owned)
            .await?
        {
            return Err(SeedError::Api {
                op: "pre-revoke",
                status: 200,
                body: "a revoked token still introspects active:true".to_string(),
            });
        }
        token.user_email = String::new();
        token.access_token = owned;
        token.revoked = true;
    }
    if revoke_count > 0 {
        println!(
            "    pre-revoked {revoke_count} of {} access tokens",
            tokens.len()
        );
    }

    let want_sessions = params.sessions_per_realm() as usize;
    let mut sessions = Vec::with_capacity(want_sessions);
    for user in users.iter().take(want_sessions) {
        let session_id = client.create_dev_session(&user.id).await?;
        sessions.push(SeededSession {
            user_id: user.id.clone(),
            session_id,
        });
    }
    if !sessions.is_empty() {
        println!("    created {} sessions", sessions.len());
    }

    Ok(SeededRealm {
        realm_id: client.realm_id().to_string(),
        realm_name: client.realm_name().to_string(),
        client_id,
        cc_client_id,
        cc_client_secret,
        users,
        tokens,
        sessions,
    })
}

fn revoke_target_count(want: usize, minted: usize) -> usize {
    if minted == 0 {
        return 0;
    }
    want.min(minted.saturating_sub(1))
}

#[cfg(test)]
mod tests {
    use super::revoke_target_count;

    #[test]
    fn revocation_never_consumes_the_whole_live_pool() {
        assert_eq!(revoke_target_count(0, 10), 0);
        assert_eq!(revoke_target_count(1, 10), 1);
        assert_eq!(revoke_target_count(10, 10), 9, "one token must stay live");
        assert_eq!(revoke_target_count(999, 10), 9);
        assert_eq!(
            revoke_target_count(5, 1),
            0,
            "a single token is never revoked"
        );
        assert_eq!(revoke_target_count(5, 0), 0);
    }
}
