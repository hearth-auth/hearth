use std::sync::Arc;

use axum::middleware::from_fn_with_state;
use axum::routing::{any, get, patch, post};
use axum::Router;

use super::{auth, discovery, error, groups, users};
use crate::protocol::http::AppState;

pub fn router(state: &Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/ServiceProviderConfig",
            get(discovery::service_provider_config),
        )
        .route("/ResourceTypes", get(discovery::resource_types))
        .route("/ResourceTypes/{id}", get(discovery::resource_type))
        .route("/Schemas", get(discovery::schemas))
        .route("/Schemas/{id}", get(discovery::schema))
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
        .route("/", any(error::unknown_address))
        .route("/{*rest}", any(error::unknown_address))
        .method_not_allowed_fallback(error::unknown_method)
        .route_layer(from_fn_with_state(Arc::clone(state), auth::enforce_dpop))
}
