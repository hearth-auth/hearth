use std::sync::Arc;

use super::IdentityFacade;
use crate::identity::{AuditContext, IdentityEngine};

impl IdentityFacade {
    #[must_use]
    pub fn new(engine: Arc<dyn IdentityEngine>) -> Self {
        Self {
            engine,
            acting: None,
        }
    }

    #[must_use]
    pub fn acting_as(&self, who: AuditContext) -> Self {
        Self {
            engine: Arc::clone(&self.engine),
            acting: Some(who),
        }
    }
}

impl From<Arc<dyn IdentityEngine>> for IdentityFacade {
    fn from(engine: Arc<dyn IdentityEngine>) -> Self {
        Self::new(engine)
    }
}

impl<E: IdentityEngine + 'static> From<Arc<E>> for IdentityFacade {
    fn from(engine: Arc<E>) -> Self {
        Self::new(engine)
    }
}
