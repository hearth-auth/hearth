pub mod auth;
pub mod discovery;
pub mod error;
pub mod etag;
pub mod filter;
pub mod groups;
pub mod mount;
pub mod patch_apply;
mod routes;
pub mod types;
pub mod users;

pub use routes::router;
