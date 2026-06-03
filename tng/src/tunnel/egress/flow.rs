use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use async_trait::async_trait;
use auto_enums::auto_enum;
use futures::Stream;
use futures::StreamExt;
use indexmap::IndexMap;
use tokio::sync::mpsc::Sender;

use crate::config::egress::CommonArgs;
use crate::config::egress::PostDecapHookFailMode;
use crate::tunnel::access_log::{
    AccessLog, EgressMode, PostDecapHookAccessLog, PostDecapHookDecision,
};
use crate::tunnel::egress::post_decap_hook::{PostDecapHook, PostDecapHookConnectContext};
use crate::tunnel::service_metrics::ServiceMetrics;
use crate::tunnel::service_metrics::ServiceMetricsCreator;
use crate::tunnel::utils;
use crate::tunnel::utils::socket::tcp_connect;
use crate::{service::RegistedService, CommonStreamTrait, ContextualStream};

use super::stream_manager::{trusted::TrustedStreamManager, StreamManager};
use crate::tunnel::endpoint::TngEndpoint;
use crate::tunnel::utils::runtime::TokioRuntime;

pub struct EgressFlow {
    egress: Box<dyn EgressTrait>,
    trusted_stream_manager: Arc<TrustedStreamManager>,
    metrics: ServiceMetrics,
    runtime: TokioRuntime,
    post_decap_hook: Option<Arc<PostDecapHook>>,
}

#[async_trait]
pub(super) trait EgressTrait: Sync + Send {
    /// Return the metric attributes of this egress.
    fn metric_attributes(&self) -> IndexMap<String, String>;

    /// Return the so_mark which should be used for creating new tcp stream to upstream.
    fn transport_so_mark(&self) -> Option<u32>;

    /// Accept incomming streams. The returned stream should be a stream of incomming accepted streams.
    /// Note that this method should be called only once.
    async fn accept(&self, runtime: TokioRuntime) -> Result<Incomming>;
}

pub(super) type Incomming<'a> = Box<dyn Stream<Item = Result<AcceptedStream>> + Send + 'a>;

pub(super) struct AcceptedStream {
    pub stream: Box<dyn CommonStreamTrait + Sync>,
    pub src: SocketAddr,
    pub dst: TngEndpoint,
    pub listener_addr: SocketAddr,
    pub egress_mode: EgressMode,
}

impl EgressFlow {
    #[allow(private_bounds)]
    pub async fn new(
        egress: impl EgressTrait + 'static,
        common_args: &CommonArgs,
        service_metrics_creator: &ServiceMetricsCreator,
        runtime: TokioRuntime,
    ) -> Result<Self> {
        let egress = Box::new(egress);

        let metric_attributes = egress.metric_attributes();
        let metrics = service_metrics_creator.new_service_metrics(metric_attributes);

        let trusted_stream_manager =
            Arc::new(TrustedStreamManager::new(common_args, runtime.clone()).await?);
        let post_decap_hook = common_args
            .post_decap_hook
            .clone()
            .map(PostDecapHook::new)
            .transpose()?
            .map(Arc::new);

        Ok(Self {
            egress,
            metrics,
            trusted_stream_manager,
            runtime,
            post_decap_hook,
        })
    }
}

#[async_trait]
impl RegistedService for EgressFlow {
    async fn serve(&self, ready: Sender<()>) -> Result<()> {
        // Accept incomming streams
        let mut incomming = Box::into_pin(self.egress.accept(self.runtime.clone()).await?);

        ready.send(()).await?;

        while let Some(next) = incomming.next().await {
            let accepted_stream = match next {
                Ok(next) => next,
                Err(error) => {
                    tracing::error!(?error, "Failed to accept incomming stream");
                    continue;
                }
            };

            #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
            let transport_so_mark = self.egress.transport_so_mark();

            self.serve_in_async_task_no_throw_error(
                accepted_stream,
                #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
                transport_so_mark,
                self.runtime.clone(),
            )
            .await;
        }

        Ok(())
    }
}

impl EgressFlow {
    #[auto_enum]
    async fn serve_in_async_task_no_throw_error(
        &self,
        accepted_stream: AcceptedStream,
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        transport_so_mark: Option<u32>,
        runtime: TokioRuntime,
    ) {
        let AcceptedStream {
            stream,
            src,
            dst,
            listener_addr,
            egress_mode,
        } = accepted_stream;

        let trusted_stream_manager = self.trusted_stream_manager.clone();
        let metrics = self.metrics.clone();
        let post_decap_hook = self.post_decap_hook.clone();

        // TODO: stop all task when downstream is already closed

        let span = tracing::info_span!("serve", client=?src);
        let runtime_cloned = runtime.clone();
        runtime.spawn_supervised_task_with_span(span, async move {
            tracing::debug!("Start serving new connection from client");

            // Consume streams come from downstream
            let mut pending = match trusted_stream_manager.consume_stream(stream).await {
                Ok(pending) => pending,
                Err(error) => {
                    tracing::error!(?error, "Failed to consume stream from client");
                    return;
                }
            };

            while let Some(next_stream) = pending.next().await {
                let next_stream = match next_stream {
                    Ok(next_stream) => next_stream,
                    Err(error) => {
                        tracing::error!(?error, "Failed to get next stream");
                        continue;
                    }
                };

                let metrics = metrics.clone();

                // Spawn a task to handle the connection
                runtime_cloned.spawn_supervised_task_current_span({
                    let dst = dst.clone();
                    let post_decap_hook = post_decap_hook.clone();

                    async move {
                        let fut = async {
                            let active_cx = metrics.new_cx();

                            let from_trusted_tunnel = next_stream.is_secured();
                            let attestation_result = next_stream.attestation_result().cloned();
                            let attestation_info = attestation_result.clone().map(Cow::Owned);
                            let downstream = next_stream.into_stream();

                            let mut post_decap_hook_active_cx = None;

                            let (upstream, egress_local, hook_access_log) =
                                if let Some(hook) = post_decap_hook.as_ref() {
                                    if hook.matches(&dst) {
                                        let mut hook_active_cx = metrics.new_hook_cx();
                                        let start = Instant::now();
                                        let hook_result = hook
                                            .connect(
                                                PostDecapHookConnectContext {
                                                    dst: &dst,
                                                    original_destination_source:
                                                        original_destination_source(egress_mode),
                                                    from_trusted_tunnel,
                                                    attestation_result: attestation_result.as_ref(),
                                                    downstream_remote: src,
                                                    downstream_local: listener_addr,
                                                    egress_mode,
                                                },
                                                #[cfg(any(
                                                    target_os = "android",
                                                    target_os = "fuchsia",
                                                    target_os = "linux"
                                                ))]
                                                transport_so_mark,
                                            )
                                            .await;
                                        let latency = start.elapsed();
                                        metrics.record_hook_connect_latency(latency);

                                        match hook_result {
                                            Ok(hook_connection) => {
                                                hook_active_cx.mark_connect_successful();
                                                post_decap_hook_active_cx = Some(hook_active_cx);
                                                (
                                                    hook_connection.stream,
                                                    hook_connection.local_addr,
                                                    Some(PostDecapHookAccessLog {
                                                        endpoint: Cow::Owned(
                                                            hook.endpoint_display().to_owned(),
                                                        ),
                                                        decision: PostDecapHookDecision::Matched,
                                                        latency_ms: Some(
                                                            latency.as_secs_f64() * 1000.0,
                                                        ),
                                                    }),
                                                )
                                            }
                                            Err(error) => match hook.fail_mode() {
                                                PostDecapHookFailMode::Open => {
                                                    tracing::warn!(
                                                        ?error,
                                                        "post_decap_hook failed, falling back to direct upstream"
                                                    );
                                                    metrics.record_hook_bypassed();
                                                    let upstream = tcp_connect(
                                                        (dst.host(), dst.port()),
                                                        #[cfg(any(
                                                            target_os = "android",
                                                            target_os = "fuchsia",
                                                            target_os = "linux"
                                                        ))]
                                                        transport_so_mark,
                                                    )
                                                    .await
                                                    .context("Failed to connect to upstream")?;
                                                    let egress_local = upstream.local_addr().ok();
                                                    (
                                                        Box::new(ContextualStream::new(
                                                            upstream,
                                                            "egress-tcp-connect",
                                                        ))
                                                            as Box<dyn CommonStreamTrait>,
                                                        egress_local,
                                                        Some(PostDecapHookAccessLog {
                                                            endpoint: Cow::Owned(
                                                                hook.endpoint_display().to_owned(),
                                                            ),
                                                            decision:
                                                                PostDecapHookDecision::BypassedFailOpen,
                                                            latency_ms: Some(
                                                                latency.as_secs_f64() * 1000.0,
                                                            ),
                                                        }),
                                                    )
                                                }
                                                PostDecapHookFailMode::Closed => {
                                                    let hook_access_log =
                                                        Some(PostDecapHookAccessLog {
                                                            endpoint: Cow::Owned(
                                                                hook.endpoint_display().to_owned(),
                                                            ),
                                                            decision:
                                                                PostDecapHookDecision::FailedClosed,
                                                            latency_ms: Some(
                                                                latency.as_secs_f64() * 1000.0,
                                                            ),
                                                        });
                                                    let access_log = AccessLog::Egress {
                                                        downstream_remote: src,
                                                        upstream_remote: &dst,
                                                        from_trusted_tunnel,
                                                        attestation_info,
                                                        downstream_local: listener_addr,
                                                        egress_mode,
                                                        upstream_local: None,
                                                        post_decap_hook: hook_access_log,
                                                    };
                                                    tracing::info!(%access_log);
                                                    return Err(error.context(
                                                        "post_decap_hook failed in closed mode",
                                                    ));
                                                }
                                            },
                                        }
                                    } else {
                                        metrics.record_hook_bypassed();
                                        let upstream = tcp_connect(
                                            (dst.host(), dst.port()),
                                            #[cfg(any(
                                                target_os = "android",
                                                target_os = "fuchsia",
                                                target_os = "linux"
                                            ))]
                                            transport_so_mark,
                                        )
                                        .await
                                        .context("Failed to connect to upstream")?;
                                        let egress_local = upstream.local_addr().ok();
                                        (
                                            Box::new(ContextualStream::new(
                                                upstream,
                                                "egress-tcp-connect",
                                            ))
                                                as Box<dyn CommonStreamTrait>,
                                            egress_local,
                                            Some(PostDecapHookAccessLog {
                                                endpoint: Cow::Owned(
                                                    hook.endpoint_display().to_owned(),
                                                ),
                                                decision: PostDecapHookDecision::BypassedNoMatch,
                                                latency_ms: None,
                                            }),
                                        )
                                    }
                                } else {
                                    let upstream = tcp_connect(
                                        (dst.host(), dst.port()),
                                        #[cfg(any(
                                            target_os = "android",
                                            target_os = "fuchsia",
                                            target_os = "linux"
                                        ))]
                                        transport_so_mark,
                                    )
                                    .await
                                    .context("Failed to connect to upstream")?;
                                    let egress_local = upstream.local_addr().ok();
                                    (
                                        Box::new(ContextualStream::new(
                                            upstream,
                                            "egress-tcp-connect",
                                        ))
                                            as Box<dyn CommonStreamTrait>,
                                        egress_local,
                                        None,
                                    )
                                };

                            // Print access log
                            let access_log = AccessLog::Egress {
                                downstream_remote: src,
                                upstream_remote: &dst,
                                from_trusted_tunnel,
                                attestation_info,
                                downstream_local: listener_addr,
                                egress_mode,
                                upstream_local: egress_local,
                                post_decap_hook: hook_access_log,
                            };
                            tracing::info!(%access_log);

                            let downstream = metrics.new_wrapped_stream(downstream);

                            utils::forward::forward_stream(upstream, downstream).await?;

                            drop(post_decap_hook_active_cx);
                            active_cx.mark_finished_successfully();
                            Ok::<_, anyhow::Error>(())
                        };

                        if let Err(e) = fut.await {
                            tracing::error!(error=?e, "Failed to forward stream");
                        }
                    }
                });
            }
        });
    }
}

fn original_destination_source(egress_mode: EgressMode) -> &'static str {
    match egress_mode {
        EgressMode::Mapping => "mapping-out",
        EgressMode::Netfilter => "netfilter-so-original-dst",
    }
}
