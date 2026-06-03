use std::sync::Arc;

use indexmap::IndexMap;
use opentelemetry::metrics::{Counter, Histogram, MeterProvider, UpDownCounter};

use crate::observability::metric::{
    counter::{AttributedCounter, WithAttributes},
    stream::{PendingCounter, StreamWithCounter},
};

pub struct ServiceMetricsCreator(Arc<dyn MeterProvider + Send + Sync>);

impl ServiceMetricsCreator {
    pub fn new_creator(
        meter_provider: Arc<dyn MeterProvider + Send + Sync>,
    ) -> ServiceMetricsCreator {
        ServiceMetricsCreator(meter_provider)
    }

    pub fn new_service_metrics(
        &self,
        attributes: impl Into<IndexMap<String, String>>,
    ) -> ServiceMetrics {
        ServiceMetrics::new(self.0.clone(), attributes)
    }
}

/// ServiceMetrics is a set of metrics for a service.
///
/// This struct is free be cloned and used anywhere.
#[derive(Debug, Clone)]
pub struct ServiceMetrics {
    cx_total: AttributedCounter<Counter<u64>, u64>,
    cx_active: AttributedCounter<UpDownCounter<i64>, i64>,
    cx_failed: AttributedCounter<Counter<u64>, u64>,
    tx_bytes_total: AttributedCounter<Counter<u64>, u64>,
    rx_bytes_total: AttributedCounter<Counter<u64>, u64>,
    hook_total: AttributedCounter<Counter<u64>, u64>,
    hook_active: AttributedCounter<UpDownCounter<i64>, i64>,
    hook_failed: AttributedCounter<Counter<u64>, u64>,
    hook_bypassed: AttributedCounter<Counter<u64>, u64>,
    hook_connect_latency_ms: AttributedCounter<Histogram<f64>, f64>,
}

impl ServiceMetrics {
    pub(self) fn new(
        meter_provider: Arc<dyn MeterProvider + Send + Sync>,
        attributes: impl Into<IndexMap<String, String>>,
    ) -> Self {
        let attributes = Arc::new(attributes.into());

        let meter = meter_provider.meter("tng");
        let cx_total = meter
            .u64_counter("cx_total")
            .with_description("Total number of connections handled since the instance started")
            .build()
            .with_attributes(attributes.clone());
        cx_total.add(0);

        let cx_active = meter
            .i64_up_down_counter("cx_active")
            .with_description("The number of active connections")
            .build()
            .with_attributes(attributes.clone());
        cx_active.add(0);

        let cx_failed = meter
            .u64_counter("cx_failed")
            .with_description("Total number of failed connections since the instance started")
            .build()
            .with_attributes(attributes.clone());
        cx_failed.add(0);

        let tx_bytes_total = meter
            .u64_counter("tx_bytes_total")
            .with_unit("bytes")
            .with_description("The total number of bytes sent")
            .build()
            .with_attributes(attributes.clone());
        tx_bytes_total.add(0);

        let rx_bytes_total = meter
            .u64_counter("rx_bytes_total")
            .with_unit("bytes")
            .with_description("The total number of bytes received")
            .build()
            .with_attributes(attributes.clone());
        rx_bytes_total.add(0);

        let hook_total = meter
            .u64_counter("hook_total")
            .with_description("Total number of post-decap hook attempts")
            .build()
            .with_attributes(attributes.clone());
        hook_total.add(0);

        let hook_active = meter
            .i64_up_down_counter("hook_active")
            .with_description("The number of active post-decap hooked streams")
            .build()
            .with_attributes(attributes.clone());
        hook_active.add(0);

        let hook_failed = meter
            .u64_counter("hook_failed")
            .with_description("Total number of failed post-decap hook attempts or streams")
            .build()
            .with_attributes(attributes.clone());
        hook_failed.add(0);

        let hook_bypassed = meter
            .u64_counter("hook_bypassed")
            .with_description("Total number of streams that bypassed post-decap hook")
            .build()
            .with_attributes(attributes.clone());
        hook_bypassed.add(0);

        let hook_connect_latency_ms = meter
            .f64_histogram("hook_connect_latency_ms")
            .with_unit("ms")
            .with_description("Post-decap hook CONNECT handshake latency in milliseconds")
            .build()
            .with_attributes(attributes.clone());

        Self {
            cx_total,
            cx_active,
            cx_failed,
            tx_bytes_total,
            rx_bytes_total,
            hook_total,
            hook_active,
            hook_failed,
            hook_bypassed,
            hook_connect_latency_ms,
        }
    }

    pub fn new_cx(&self) -> ActiveConnectionCounter {
        ActiveConnectionCounter::new(
            self.cx_total.clone(),
            self.cx_active.clone(),
            self.cx_failed.clone(),
        )
    }

    pub fn new_hook_cx(&self) -> ActiveHookCounter {
        ActiveHookCounter::new(
            self.hook_total.clone(),
            self.hook_active.clone(),
            self.hook_failed.clone(),
        )
    }

    pub fn record_hook_bypassed(&self) {
        self.hook_bypassed.add(1);
    }

    pub fn record_hook_connect_latency(&self, latency: std::time::Duration) {
        self.hook_connect_latency_ms
            .record(latency.as_secs_f64() * 1000.0);
    }

    pub fn new_wrapped_stream<
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + std::marker::Unpin,
    >(
        &self,
        stream: T,
    ) -> StreamWithCounter<T> {
        StreamWithCounter {
            inner: stream,
            tx: PendingCounter::new(self.tx_bytes_total.clone()),
            rx: PendingCounter::new(self.rx_bytes_total.clone()),
        }
    }
}

pub struct ActiveHookCounter {
    hook_active: AttributedCounter<UpDownCounter<i64>, i64>,
    hook_failed: AttributedCounter<Counter<u64>, u64>,
    finished_successfully: bool,
}

impl ActiveHookCounter {
    pub fn new(
        hook_total: AttributedCounter<Counter<u64>, u64>,
        hook_active: AttributedCounter<UpDownCounter<i64>, i64>,
        hook_failed: AttributedCounter<Counter<u64>, u64>,
    ) -> Self {
        hook_total.add(1);
        hook_active.add(1);

        Self {
            hook_active,
            hook_failed,
            finished_successfully: false,
        }
    }

    pub fn mark_connect_successful(&mut self) {
        self.finished_successfully = true;
    }
}

impl Drop for ActiveHookCounter {
    fn drop(&mut self) {
        if !self.finished_successfully {
            self.hook_failed.add(1);
        }
        self.hook_active.add(-1);
    }
}

pub struct ActiveConnectionCounter {
    cx_active: AttributedCounter<UpDownCounter<i64>, i64>,
    cx_failed: AttributedCounter<Counter<u64>, u64>,
    finished_successfully: bool,
}

impl ActiveConnectionCounter {
    pub fn new(
        cx_total: AttributedCounter<Counter<u64>, u64>,
        cx_active: AttributedCounter<UpDownCounter<i64>, i64>,
        cx_failed: AttributedCounter<Counter<u64>, u64>,
    ) -> Self {
        cx_total.add(1);
        cx_active.add(1);

        Self {
            cx_active,
            cx_failed,
            finished_successfully: false,
        }
    }

    /// Call this function when the stream is finished successfully, or it will report an failed connection when it is droppeds.
    pub fn mark_finished_successfully(mut self) {
        self.finished_successfully = true;
    }
}

impl Drop for ActiveConnectionCounter {
    fn drop(&mut self) {
        if !self.finished_successfully {
            self.cx_failed.add(1);
        }
        self.cx_active.add(-1);
    }
}
