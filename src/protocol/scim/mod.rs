use std::sync::Arc;

use axum::routing::{get, patch, post};
use axum::Router;

use crate::protocol::http::AppState;

pub mod auth;
pub mod discovery;
pub mod error;
pub mod etag;
pub mod filter;
pub mod groups;
pub mod mount;
pub mod patch_apply;
pub mod types;
pub mod users;

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/ServiceProviderConfig",
            get(discovery::service_provider_config),
        )
        .route("/ResourceTypes", get(discovery::resource_types))
        .route("/Schemas", get(discovery::schemas))
        .route("/Users", post(users::create_user).get(users::list_users))
        .route(
            "/Users/{id}",
            get(users::get_user)
                .put(users::replace_user)
                .delete(users::delete_user),
        )
        .route("/Users/{id}", patch(users::patch_user))
        .route(
            "/Groups",
            post(groups::create_group).get(groups::list_groups),
        )
        .route(
            "/Groups/{id}",
            get(groups::get_group)
                .put(groups::replace_group)
                .delete(groups::delete_group),
        )
        .route("/Groups/{id}", patch(groups::patch_group))
}
