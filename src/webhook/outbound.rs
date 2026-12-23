use std::time::{Duration, Instant};

use ureq::config::{Config, ConfigBuilder};
use ureq::http::Response;
use ureq::typestate::AgentScope;
use ureq::unversioned::resolver::{DefaultResolver, Resolver};
use ureq::unversioned::transport::{
    Buffers, ConnectProxyConnector, ConnectionDetails, Connector, NextTimeout, RustlsConnector,
    TcpConnector, Transport,
};
use ureq::{Agent, Body, Error};

const MAX_ANSWER_BYTES: u64 = 1024 * 1024;
const OUTPUT_BUFFER_BYTES: usize = 16 * 1024;
const LONGEST_CALL: Duration = Duration::from_secs(30);

#[must_use]
pub fn config(connect: Duration, whole_call: Duration) -> ConfigBuilder<AgentScope> {
    Config::builder()
        .timeout_connect(Some(connect))
        .timeout_global(Some(whole_call))
        .output_buffer_size(OUTPUT_BUFFER_BYTES)
        .max_redirects(super::ssrf::MAX_WEBHOOK_REDIRECTS)
}

#[must_use]
pub fn agent_for_one_call(config: Config) -> Agent {
    agent_with_resolver(config, DefaultResolver::default())
}

pub(super) fn agent_with_resolver(config: Config, resolver: impl Resolver) -> Agent {
    let whole_call = config.timeouts().global.unwrap_or(LONGEST_CALL);
    let connector =
        ().chain(ConnectProxyConnector::default())
            .chain(TcpConnector::default())
            .chain(Deadline(Instant::now() + whole_call))
            .chain(RustlsConnector::default());
    Agent::with_parts(config, connector, resolver)
}

pub fn text(answer: Response<Body>) -> Result<String, Error> {
    answer
        .into_body()
        .into_with_config()
        .limit(MAX_ANSWER_BYTES)
        .read_to_string()
}

pub fn json<T: serde::de::DeserializeOwned>(answer: Response<Body>) -> Result<T, Error> {
    answer
        .into_body()
        .into_with_config()
        .limit(MAX_ANSWER_BYTES)
        .read_json()
}

#[derive(Debug, Clone, Copy)]
struct Deadline(Instant);

impl Deadline {
    fn left(self, timeout: NextTimeout) -> Result<NextTimeout, Error> {
        let left = self.0.saturating_duration_since(Instant::now());
        let after = left.min(*timeout.after);
        if after.is_zero() {
            return Err(Error::Timeout(timeout.reason));
        }
        Ok(NextTimeout {
            after: after.into(),
            reason: timeout.reason,
        })
    }
}

impl<In: Transport> Connector<In> for Deadline {
    type Out = UntilDeadline<In>;

    fn connect(
        &self,
        _: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, Error> {
        Ok(chained.map(|inner| UntilDeadline {
            inner,
            deadline: *self,
        }))
    }
}

#[derive(Debug)]
struct UntilDeadline<T> {
    inner: T,
    deadline: Deadline,
}

impl<T: Transport> Transport for UntilDeadline<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), Error> {
        self.inner
            .transmit_output(amount, self.deadline.left(timeout)?)
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        self.inner.await_input(self.deadline.left(timeout)?)
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

#[cfg(test)]
mod tests;
