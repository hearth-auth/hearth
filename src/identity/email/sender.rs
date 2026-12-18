use std::sync::Arc;

use super::EmailSender;

pub type SharedEmailSender = Arc<dyn EmailSender>;
