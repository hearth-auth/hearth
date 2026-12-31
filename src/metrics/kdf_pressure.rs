use prometheus::core::{Collector, Desc};
use prometheus::proto::MetricFamily;
use prometheus::IntGauge;

use super::Metrics;

struct KdfPressureCollector<F> {
    under_pressure: F,
    gauge: IntGauge,
}

impl<F: Fn() -> bool + Send + Sync> Collector for KdfPressureCollector<F> {
    fn desc(&self) -> Vec<&Desc> {
        self.gauge.desc()
    }

    fn collect(&self) -> Vec<MetricFamily> {
        self.gauge.set(i64::from((self.under_pressure)()));
        self.gauge.collect()
    }
}

impl Metrics {
    pub(crate) fn export_kdf_pressure(
        &self,
        under_pressure: impl Fn() -> bool + Send + Sync + 'static,
    ) {
        let gauge = IntGauge::new(
            "hearth_kdf_pressure",
            "1 while the shared KDF pool sheds untrusted requests, 0 otherwise",
        )
        .expect("metric descriptor is valid");
        let collector = KdfPressureCollector {
            under_pressure,
            gauge,
        };
        if let Err(error) = self.register(Box::new(collector)) {
            tracing::warn!(%error, "hearth_kdf_pressure is not exported");
        }
    }
}
