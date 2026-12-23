use std::io::Write as _;
use std::path::Path;

use hearth::identity::host_operator::create_host_operator;
use hearth::identity::onboarding::remove_setup_token;
use hearth::identity::CreateUserRequest;

use crate::cli::offline_store::OfflineStore;

pub(crate) fn run_admin_create(
    user: &str,
    name: Option<&str>,
    data_dir: Option<&Path>,
    config_path: Option<&Path>,
    sole_cluster_node: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let command = "hearth admin create";
    let store = OfflineStore::open(command, data_dir, config_path, sole_cluster_node)?;
    let request = CreateUserRequest {
        email: user.to_string(),
        display_name: name.unwrap_or(user).to_string(),
        ..CreateUserRequest::default()
    };
    let made = create_host_operator(
        store.identity.as_ref(),
        store.rbac.as_ref(),
        store.audit.as_ref(),
        &request,
    )?;
    remove_setup_token(&store.data_dir);

    match made.other_operators {
        0 => {}
        1 => tracing::warn!("1 other account already holds hearth.admin in the system realm"),
        n => tracing::warn!("{n} other accounts already hold hearth.admin in the system realm"),
    }
    let base = store.config.public_base_url();
    let link = format!(
        "{base}/ui/admin/reset-password?token={}\n",
        made.setup_token
    );
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(link.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|e| {
            format!(
                "the administrator {user} was created, but the link that sets the password could \
                 not be written: {e}. Run the command again with another address, then delete \
                 this account in the console"
            )
        })?;
    tracing::warn!(
        user_id = %made.user_id,
        "a new administrator of this server was created. Start the server and open the link on \
         stdout to set the password; the link works once. The first sign-in asks for a second \
         factor"
    );
    Ok(())
}
