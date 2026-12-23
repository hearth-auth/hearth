use std::io::Write as _;
use std::path::Path;

use hearth::identity::host_operator::create_host_operator;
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

    match made.other_operators {
        0 => {}
        1 => tracing::warn!("1 other account already holds hearth.admin in the system realm"),
        n => tracing::warn!("{n} other accounts already hold hearth.admin in the system realm"),
    }
    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "{}/ui/admin/reset-password?token={}",
        store.config.public_base_url(),
        made.setup_token
    )?;
    stdout.flush()?;
    tracing::warn!(
        user_id = %made.user_id,
        "a new administrator of this server was created. Start the server and open the link on \
         stdout to set the password; the link works once. The first sign-in asks for a second \
         factor"
    );
    Ok(())
}
