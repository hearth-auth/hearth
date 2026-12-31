use std::io::IsTerminal as _;

use thiserror::Error;

use opentelemetry::KeyValue;
use opentelemetry_otlp::{WithExportConfig, WithHttpConfig, WithTonicConfig};
use opentelemetry_sdk::trace::{BatchSpanProcessor, SdkTracerProvider};
use opentelemetry_sdk::Resource;
use opentelemetry_semantic_conventions::resource::SERVICE_NAME;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

use serde::Deserialize;

use crate::core::{Clock, SystemClock};

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OtlpProtocol {
    #[default]
    Grpc,
    Http,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OtlpConfig {
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub protocol: OtlpProtocol,
    #[serde(default)]
    pub headers: std::collections::HashMap<String, String>,
    #[serde(default = "OtlpConfig::default_service_name")]
    pub service_name: String,
}

impl OtlpConfig {
    fn default_service_name() -> String {
        "hearth".to_string()
    }

    pub fn effective_endpoint(&self) -> String {
        if let Some(ep) = &self.endpoint {
            return ep.clone();
        }
        match self.protocol {
            OtlpProtocol::Grpc => "http://localhost:4317".to_string(),
            OtlpProtocol::Http => "http://localhost:4318".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityConfig {
    #[serde(default = "ObservabilityConfig::default_log_level")]
    pub log_level: String,
    #[serde(default = "ObservabilityConfig::default_log_format")]
    pub log_format: String,
    #[serde(default)]
    pub otlp: Option<OtlpConfig>,
    #[serde(skip)]
    pub dev_mode: bool,
}

impl ObservabilityConfig {
    fn default_log_level() -> String {
        "info".to_string()
    }

    fn default_log_format() -> String {
        "text".to_string()
    }

    pub(crate) const VALID_LOG_LEVELS: &'static [&'static str] =
        &["trace", "debug", "info", "warn", "error"];

    pub(crate) const VALID_LOG_FORMATS: &'static [&'static str] = &["text", "json"];
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_level: Self::default_log_level(),
            log_format: Self::default_log_format(),
            otlp: None,
            dev_mode: false,
        }
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TelemetryError {
    #[error("failed to build OTLP span exporter: {0}")]
    OtlpBuild(#[source] Box<dyn std::error::Error + Send + Sync + 'static>),
}

pub struct TracingGuard {
    provider: Option<SdkTracerProvider>,
}

impl Drop for TracingGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.provider.take() {
            let _ = provider.shutdown();
        }
    }
}

pub(crate) mod log_text;
pub mod redact;

const WIRE_DUMP_CAPS: &[&str] = &[
    "ureq_proto::util=off",
    "ureq_proto=warn",
    "h2=warn",
    "hyper=warn",
    "hyper_util=warn",
    "rustls=warn",
    "axum::rejection=off",
];

const NOISY_DEFAULTS: &str = "globset=warn,tower=warn";

#[must_use]
pub fn build_env_filter(log_level: &str) -> EnvFilter {
    let mut filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("{log_level},{NOISY_DEFAULTS}")));

    for cap in WIRE_DUMP_CAPS {
        if let Ok(directive) = cap.parse() {
            filter = filter.add_directive(directive);
        }
    }

    filter
}

pub fn init(config: &ObservabilityConfig) -> TracingGuard {
    let filter = build_env_filter(&config.log_level);

    let json = config.log_format == "json";
    let is_tty = std::io::stdout().is_terminal();
    let use_pretty = !json && (config.dev_mode || is_tty);
    let ansi = is_tty;

    let (provider, otlp_error) = match config.otlp.as_ref() {
        Some(cfg) => match build_provider(cfg) {
            Ok(p) => (Some(p), None),
            Err(e) => (None, Some(e)),
        },
        None => (None, None),
    };

    if let Some(ref p) = provider {
        let tracer = {
            use opentelemetry::trace::TracerProvider as _;
            p.tracer("hearth")
        };
        opentelemetry::global::set_tracer_provider(p.clone());
        let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);

        if json {
            tracing_subscriber::registry()
                .with(filter)
                .with(otel_layer)
                .with(tracing_subscriber::fmt::layer().json())
                .init();
        } else if use_pretty {
            tracing_subscriber::registry()
                .with(filter)
                .with(otel_layer)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_ansi(ansi)
                        .event_format(DevFormatter {
                            ansi,
                            clock: SystemClock,
                        }),
                )
                .init();
        } else {
            tracing_subscriber::registry()
                .with(filter)
                .with(otel_layer)
                .with(tracing_subscriber::fmt::layer().with_ansi(ansi))
                .init();
        }
    } else if json {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().json())
            .init();
    } else if use_pretty {
        tracing_subscriber::registry()
            .with(filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(ansi)
                    .event_format(DevFormatter {
                        ansi,
                        clock: SystemClock,
                    }),
            )
            .init();
    } else {
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_ansi(ansi))
            .init();
    }

    if let Some(ref e) = otlp_error {
        tracing::warn!(error = %e, "OTLP exporter unavailable; traces disabled");
    }

    TracingGuard { provider }
}

struct DevFormatter {
    ansi: bool,
    clock: SystemClock,
}

impl<S, N> FormatEvent<S, N> for DevFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> std::fmt::Result {
        let meta = event.metadata();

        let secs_of_day = self.clock.now().as_secs().rem_euclid(86_400);
        write!(
            writer,
            "{:02}:{:02}:{:02} ",
            secs_of_day / 3_600,
            secs_of_day % 3_600 / 60,
            secs_of_day % 60
        )?;

        if self.ansi {
            let colored = match *meta.level() {
                Level::ERROR => "\x1b[31mERROR\x1b[0m",
                Level::WARN => "\x1b[33m WARN\x1b[0m",
                Level::INFO => "\x1b[32m INFO\x1b[0m",
                Level::DEBUG => "\x1b[34mDEBUG\x1b[0m",
                Level::TRACE => "\x1b[35mTRACE\x1b[0m",
            };
            write!(writer, "{colored} ")?;
        } else {
            write!(writer, "{:>5} ", meta.level())?;
        }

        write!(writer, "{}: ", short_target(meta.target()))?;

        ctx.format_fields(writer.by_ref(), event)?;

        writeln!(writer)
    }
}

fn short_target(target: &str) -> String {
    let mut rev = target.rsplit("::");
    let last = rev.next().unwrap_or(target);
    match rev.next() {
        Some(second_last) => format!("{second_last}::{last}"),
        None => target.to_string(),
    }
}

fn build_provider(cfg: &OtlpConfig) -> Result<SdkTracerProvider, TelemetryError> {
    let resource = Resource::builder()
        .with_attribute(KeyValue::new(SERVICE_NAME, cfg.service_name.clone()))
        .build();
    let exporter = build_exporter(cfg)?;
    let processor = BatchSpanProcessor::builder(exporter).build();
    Ok(SdkTracerProvider::builder()
        .with_span_processor(processor)
        .with_resource(resource)
        .build())
}

fn build_exporter(cfg: &OtlpConfig) -> Result<opentelemetry_otlp::SpanExporter, TelemetryError> {
    let endpoint = cfg.effective_endpoint();

    match cfg.protocol {
        OtlpProtocol::Grpc => {
            let mut builder = opentelemetry_otlp::SpanExporter::builder()
                .with_tonic()
                .with_endpoint(endpoint);

            if !cfg.headers.is_empty() {
                let metadata = tonic_metadata_from_headers(&cfg.headers);
                builder = builder.with_metadata(metadata);
            }

            builder
                .build()
                .map_err(|e| TelemetryError::OtlpBuild(Box::new(e)))
        }
        OtlpProtocol::Http => {
            let runtime = tokio::runtime::Handle::try_current()
                .map_err(|e| TelemetryError::OtlpBuild(Box::new(e)))?;
            let client =
                otlp_http_client(runtime).map_err(|e| TelemetryError::OtlpBuild(Box::new(e)))?;
            let mut builder = opentelemetry_otlp::SpanExporter::builder()
                .with_http()
                .with_http_client(client)
                .with_endpoint(endpoint);

            if !cfg.headers.is_empty() {
                builder = builder.with_headers(cfg.headers.clone());
            }

            builder
                .build()
                .map_err(|e| TelemetryError::OtlpBuild(Box::new(e)))
        }
    }
}

#[derive(Debug)]
struct OnRuntime<C> {
    runtime: tokio::runtime::Handle,
    client: C,
}

impl<C: opentelemetry_http::HttpClient> opentelemetry_http::HttpClient for OnRuntime<C> {
    fn send_bytes<'client, 'send>(
        &'client self,
        request: opentelemetry_http::Request<opentelemetry_http::Bytes>,
    ) -> SendingSpans<'send>
    where
        'client: 'send,
        Self: 'send,
    {
        let mut sending = self.client.send_bytes(request);
        Box::pin(std::future::poll_fn(move |cx| {
            let _on_runtime = self.runtime.enter();
            sending.as_mut().poll(cx)
        }))
    }
}

type SendingSpans<'send> = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    opentelemetry_http::Response<opentelemetry_http::Bytes>,
                    opentelemetry_http::HttpError,
                >,
            > + Send
            + 'send,
    >,
>;

fn otlp_http_client(
    runtime: tokio::runtime::Handle,
) -> Result<impl opentelemetry_http::HttpClient + 'static, rustls::Error> {
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls::crypto::aws_lc_rs::default_provider())?
        .https_or_http()
        .enable_http1()
        .build();
    Ok(OnRuntime {
        runtime,
        client: opentelemetry_http::hyper::HyperClient::new(
            connector,
            std::time::Duration::from_secs(10),
            None,
        ),
    })
}

fn tonic_metadata_from_headers(
    headers: &std::collections::HashMap<String, String>,
) -> tonic::metadata::MetadataMap {
    let mut map = tonic::metadata::MetadataMap::new();
    for (k, v) in headers {
        if let (Ok(key), Ok(val)) = (
            tonic::metadata::MetadataKey::from_bytes(k.as_bytes()),
            tonic::metadata::AsciiMetadataValue::try_from(v.as_str()),
        ) {
            map.insert(key, val);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::{build_exporter, short_target, ObservabilityConfig, OtlpConfig, OtlpProtocol};

    #[test]
    fn an_empty_observability_section_takes_the_defaults() {
        let cfg: ObservabilityConfig = serde_norway::from_str("{}").expect("empty section parses");
        assert_eq!(cfg.log_level, "info");
        assert_eq!(cfg.log_format, "text");
        assert!(cfg.otlp.is_none());
        assert!(!cfg.dev_mode);
        assert!(serde_norway::from_str::<ObservabilityConfig>("dev_mode: true\n").is_err());
    }

    #[test]
    fn an_otlp_section_defaults_its_endpoint_by_protocol() {
        let grpc: OtlpConfig = serde_norway::from_str("{}").expect("empty otlp parses");
        assert!(matches!(grpc.protocol, OtlpProtocol::Grpc));
        assert_eq!(grpc.service_name, "hearth");
        assert_eq!(grpc.effective_endpoint(), "http://localhost:4317");
        let http: OtlpConfig = serde_norway::from_str("protocol: http\n").expect("http parses");
        assert_eq!(http.effective_endpoint(), "http://localhost:4318");
        assert!(serde_norway::from_str::<OtlpConfig>("protocol: HTTP\n").is_err());
        assert!(serde_norway::from_str::<OtlpConfig>("compression: gzip\n").is_err());
    }

    fn bad_endpoint_cfg(protocol: OtlpProtocol) -> OtlpConfig {
        OtlpConfig {
            endpoint: Some("not a valid uri at all".to_string()),
            protocol,
            headers: std::collections::HashMap::new(),
            service_name: "test".to_string(),
        }
    }

    #[test]
    fn build_exporter_grpc_returns_err_on_invalid_endpoint() {
        let result = build_exporter(&bad_endpoint_cfg(OtlpProtocol::Grpc));
        assert!(
            result.is_err(),
            "expected Err for invalid gRPC endpoint, got Ok"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn the_http_exporter_sends_spans_from_a_thread_outside_the_runtime() {
        use opentelemetry::trace::{Tracer as _, TracerProvider as _};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let collector = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind collector");
        let provider = super::build_provider(&OtlpConfig {
            endpoint: Some(format!(
                "http://{}/v1/traces",
                collector.local_addr().expect("collector address")
            )),
            protocol: OtlpProtocol::Http,
            headers: std::collections::HashMap::new(),
            service_name: "test".to_string(),
        })
        .expect("build provider");
        let received = tokio::spawn(async move {
            let (mut stream, _) = collector.accept().await.expect("accept export");
            let mut head = [0u8; 64];
            let n = stream.read(&mut head).await.expect("read export");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .await
                .expect("answer export");
            String::from_utf8_lossy(&head[..n]).into_owned()
        });

        provider.tracer("test").in_span("probe", |_| {});
        let flushed = tokio::task::spawn_blocking(move || provider.force_flush());

        let head = tokio::time::timeout(std::time::Duration::from_secs(10), received)
            .await
            .expect("no export reached the collector")
            .expect("collector task");
        assert!(head.starts_with("POST /v1/traces "), "{head}");
        flushed.await.expect("flush task").expect("export succeeds");
    }

    #[tokio::test]
    async fn build_exporter_http_returns_err_on_invalid_endpoint() {
        let result = build_exporter(&bad_endpoint_cfg(OtlpProtocol::Http));
        assert!(
            result.is_err(),
            "expected Err for invalid HTTP endpoint, got Ok"
        );
    }

    #[test]
    fn short_target_three_segments() {
        assert_eq!(short_target("hearth::identity::engine"), "identity::engine");
    }

    #[test]
    fn short_target_four_segments() {
        assert_eq!(
            short_target("hearth::identity::engine::reconcile"),
            "engine::reconcile"
        );
    }

    #[test]
    fn short_target_two_segments_unchanged() {
        assert_eq!(short_target("identity::engine"), "identity::engine");
    }

    #[test]
    fn short_target_one_segment_unchanged() {
        assert_eq!(short_target("hearth"), "hearth");
    }

    #[test]
    fn short_target_empty_unchanged() {
        assert_eq!(short_target(""), "");
    }
}
