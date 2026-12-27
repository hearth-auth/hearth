use std::sync::Arc;
use std::time::Duration;

use super::{AuditEngine, AuditError, AuditEvent};

#[must_use]
#[derive(Debug)]
pub enum Recorded {
    Written(AuditEvent),
    Owed(AuditError),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwedPayment {
    pub paid: usize,
    pub left: usize,
}

const FIRST_PAUSE: Duration = Duration::from_secs(1);

const LONGEST_PAUSE: Duration = Duration::from_secs(30);

fn next_pause(pause: Duration, payment: OwedPayment) -> Duration {
    if payment.left == 0 || payment.paid > 0 {
        FIRST_PAUSE
    } else {
        (pause * 2).min(LONGEST_PAUSE)
    }
}

pub async fn run_owed_audit_payer(
    audit: Arc<dyn AuditEngine>,
    stopping: impl Fn() -> bool + Clone + Send + 'static,
) {
    let mut pause = FIRST_PAUSE;
    while !stopping() {
        let (audit, stopping) = (Arc::clone(&audit), stopping.clone());
        let payment =
            tokio::task::spawn_blocking(move || audit.pay_owed(&stopping, &mut |_| ())).await;
        pause = match payment {
            Ok(Ok(payment)) => next_pause(pause, payment),
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "owed audit events wait: this node cannot read them");
                FIRST_PAUSE
            }
            Err(e) => {
                tracing::error!(error = %e, "the payment of owed audit events stopped");
                LONGEST_PAUSE
            }
        };
        tokio::time::sleep(pause).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pause_grows_only_while_no_owed_event_gets_written() {
        let after = |pause, paid, left| next_pause(pause, OwedPayment { paid, left });
        assert_eq!(after(FIRST_PAUSE, 0, 1), FIRST_PAUSE * 2);
        assert_eq!(after(LONGEST_PAUSE, 0, 1), LONGEST_PAUSE);
        assert_eq!(after(LONGEST_PAUSE, 1, 1), FIRST_PAUSE);
        assert_eq!(after(LONGEST_PAUSE, 0, 0), FIRST_PAUSE);
    }
}
