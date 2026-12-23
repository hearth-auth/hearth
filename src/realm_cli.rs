use std::collections::BTreeSet;
use std::io::Write as _;
use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::json;

use crate::cluster_cli::{AdminApi, Answer, Endpoint, Failure, HttpApi, Method};

#[derive(Subcommand, Debug)]
pub(crate) enum RealmAction {
    #[command(about = "Create a new realm (generates a UUID)")]
    Create,
    #[command(
        about = "Delete an archived realm with its users, clients and keys, for good",
        long_about = "Delete an archived realm with its users, clients and keys, for good.\n\nRemove the realm from `hearth.yaml` and reload first: that archives it. A realm that is in use is refused. Only a backup brings the data back."
    )]
    Delete {
        #[arg(help = "The realm's name")]
        name: String,
        #[command(flatten)]
        endpoint: Endpoint,
    },
    #[command(
        about = "Give a realm a new signing key, once",
        long_about = "Give a realm a new signing key, once.\n\nNew tokens are signed with the new key at once. Tokens of the old key stay valid for `--grace-period`: use the lifetime of the realm's refresh tokens (7d by default) for a planned rotation, and 0s for a stolen key, which signs everybody out."
    )]
    RotateSigningKey {
        #[arg(help = "The realm's name")]
        name: String,
        #[arg(
            long,
            value_parser = crate::cluster_cli::parse_wait,
            help = "How long tokens of the old key stay valid, such as `7d`, or `0s` for a stolen key"
        )]
        grace_period: Duration,
        #[command(flatten)]
        endpoint: Endpoint,
    },
    #[command(
        about = "Move the users of a suspended realm to another realm",
        long_about = "Move the users of a suspended realm to another realm.\n\nThe source realm must stand still: take it out of `hearth.yaml` and reload, or suspend it. Users arrive with their ID, password, second factors, roles and memberships. A user who cannot be moved stays in the source realm and is named with the reason; the exit code is then 1. A command that was interrupted goes on where it stopped when you run it again. Not for a cluster."
    )]
    MoveUsers(UsersArgs),
    #[command(
        about = "Copy the users of a realm to another realm",
        long_about = "Copy the users of a realm to another realm.\n\nThe source realm stays as it is. A user who cannot be copied is named with the reason; the exit code is then 1. A command that was interrupted goes on where it stopped when you run it again. Not for a cluster."
    )]
    CopyUsers(UsersArgs),
}

#[derive(Args, Debug)]
pub(crate) struct UsersArgs {
    #[arg(help = "The name of the realm that has the users")]
    source: String,
    #[arg(
        long,
        value_name = "REALM",
        help = "The name of the realm that gets the users"
    )]
    to: String,
    #[arg(long, help = "Leave out memberships and roles in organizations")]
    without_organizations: bool,
    #[arg(
        long,
        help = "Go on without the users who exist in the destination already, instead of refusing"
    )]
    skip_existing: bool,
    #[command(flatten)]
    endpoint: Endpoint,
}

pub(crate) fn run(action: RealmAction) -> i32 {
    let done = match action {
        RealmAction::Create => Ok(create()),
        RealmAction::Delete { name, endpoint } => connect(&endpoint).and_then(|api| {
            let path = format!("/admin/realms/{}", realm_id(&api, &name)?);
            send(&api, Method::Delete, &path, None)?;
            Ok(match api.send(Method::Get, &path, None) {
                Ok(answer) if answer.status == 404 => format!("Realm '{name}' is deleted."),
                _ => format!("The server is deleting realm '{name}' in the background."),
            })
        }),
        RealmAction::RotateSigningKey {
            name,
            grace_period,
            endpoint,
        } => connect(&endpoint).and_then(|api| {
            let seconds = grace_period.as_secs();
            let path = format!(
                "/admin/realms/{}/rotate-signing-key?grace_period_secs={seconds}",
                realm_id(&api, &name)?
            );
            send(&api, Method::Post, &path, None)?;
            Ok(format!(
                "Realm '{name}' has a new signing key. Tokens of the old key stay valid for \
                 {seconds} s."
            ))
        }),
        RealmAction::MoveUsers(args) => {
            connect(&args.endpoint).and_then(|api| transfer(&api, &args, false))
        }
        RealmAction::CopyUsers(args) => {
            connect(&args.endpoint).and_then(|api| transfer(&api, &args, true))
        }
    };
    match done {
        Ok(message) => {
            let _ = writeln!(std::io::stdout().lock(), "{message}");
            0
        }
        Err(message) => {
            let _ = writeln!(std::io::stderr().lock(), "error: {message}");
            1
        }
    }
}

fn create() -> String {
    let realm_id = uuid::Uuid::new_v4();
    serde_json::json!({ "realm_id": realm_id.to_string() }).to_string()
}

fn connect(endpoint: &Endpoint) -> Result<HttpApi, String> {
    HttpApi::connect(
        &endpoint.url,
        &endpoint.token_env,
        endpoint.ca_cert.as_deref(),
    )
}

fn realm_id(api: &dyn AdminApi, name: &str) -> Result<uuid::Uuid, String> {
    let mut path = "/admin/realms?limit=100".to_string();
    loop {
        let page = send(api, Method::Get, &path, None)?.body;
        let realms = page["items"].as_array().map_or(&[][..], Vec::as_slice);
        if let Some(realm) = realms.iter().find(|realm| realm["name"] == name) {
            let id = realm["id"].as_str().and_then(|id| id.parse().ok());
            return id.ok_or_else(|| format!("the server named no ID for realm '{name}'"));
        }
        match page["next_cursor"].as_str().filter(|_| !realms.is_empty()) {
            Some(cursor) => path = format!("/admin/realms?limit=100&cursor={cursor}"),
            None => return Err(format!("there is no realm '{name}'")),
        }
    }
}

fn transfer(api: &dyn AdminApi, args: &UsersArgs, copy: bool) -> Result<String, String> {
    let done_word = if copy { "copied" } else { "moved" };
    let path = format!("/admin/realms/{}/move-users", realm_id(api, &args.source)?);
    let mut body = json!({
        "destination": realm_id(api, &args.to)?,
        "copy": copy,
        "without_organizations": args.without_organizations,
        "skip_existing": args.skip_existing,
    });
    let (mut done, mut left) = (0, 0);
    let (mut not_copied, mut organizations) = (BTreeSet::new(), BTreeSet::new());
    loop {
        let answer = send(api, Method::Post, &path, Some(&body)).map_err(|e| {
            format!(
                "{e}\n{done} users were {done_word} before that. Run the command again to go on"
            )
        })?;
        let texts = |key: &str| {
            let list = answer.body[key].as_array().map_or(&[][..], Vec::as_slice);
            list.iter()
                .filter_map(|text| text.as_str().map(str::to_string))
                .collect::<Vec<_>>()
        };
        done += answer.body["done"].as_u64().unwrap_or(0);
        for user in texts("left") {
            left += 1;
            let _ = writeln!(std::io::stderr().lock(), "not {done_word}: {user}");
        }
        not_copied.extend(texts("not_copied"));
        organizations.extend(texts("organizations"));
        if answer.body["next"].is_null() {
            break;
        }
        body["after"] = answer.body["next"].clone();
    }
    for note in &not_copied {
        let _ = writeln!(std::io::stderr().lock(), "note: {note}");
    }
    let mut summary = format!(
        "{done} users {done_word} from '{}' to '{}'.",
        args.source, args.to
    );
    if !organizations.is_empty() {
        let names = organizations.into_iter().collect::<Vec<_>>().join(", ");
        summary = format!("{summary} Organizations matched by slug: {names}.");
    }
    if left == 0 {
        return Ok(summary);
    }
    Err(format!(
        "{summary} {left} users were not {done_word}; the reasons are above. Run the command again \
         when they are solved"
    ))
}

fn send(
    api: &dyn AdminApi,
    method: Method,
    path: &str,
    body: Option<&serde_json::Value>,
) -> Result<Answer, String> {
    let answer = api.send(method, path, body).map_err(|e| match e {
        Failure::Unreachable(e) => format!("the server was not reached, nothing changed: {e}"),
        Failure::NoAnswer(e) => {
            format!("the server did not answer, so it is unknown if the change was made: {e}")
        }
    })?;
    if (200..300).contains(&answer.status) {
        return Ok(answer);
    }
    let reason = ["error_description", "message", "error"]
        .into_iter()
        .find_map(|key| answer.body[key].as_str());
    Err(format!(
        "the server answered {}: {}",
        answer.status,
        reason.map_or_else(|| answer.body.to_string(), str::to_string)
    ))
}
