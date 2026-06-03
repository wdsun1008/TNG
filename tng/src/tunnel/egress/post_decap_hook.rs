use std::{
    io::Cursor,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use anyhow::{anyhow, bail, Context as _, Result};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::{
    config::egress::{
        PostDecapHookArgs, PostDecapHookEndpointArgs, PostDecapHookFailMode, PostDecapHookProtocol,
    },
    tunnel::{
        access_log::EgressMode, attestation_result::AttestationResult, endpoint::TngEndpoint,
        utils::socket::tcp_connect,
    },
    CommonStreamTrait, ContextualStream,
};

const HOOK_RESPONSE_HEAD_MAX_LEN: usize = 16 * 1024;
const HOOK_CONNECT_PATH: &str = "/cai/post-decap";

#[derive(Debug, Clone)]
pub struct PostDecapHook {
    args: PostDecapHookArgs,
    endpoint_display: String,
    connect_timeout: Duration,
}

pub struct PostDecapHookConnectContext<'a> {
    pub dst: &'a TngEndpoint,
    pub original_destination_source: &'static str,
    pub from_trusted_tunnel: bool,
    pub attestation_result: Option<&'a AttestationResult>,
    pub downstream_remote: SocketAddr,
    pub downstream_local: SocketAddr,
    pub egress_mode: EgressMode,
}

pub struct PostDecapHookConnection {
    pub stream: Box<dyn CommonStreamTrait>,
    pub local_addr: Option<SocketAddr>,
}

impl PostDecapHook {
    pub fn new(args: PostDecapHookArgs) -> Result<Self> {
        if args.protocol != PostDecapHookProtocol::HttpConnect {
            bail!("unsupported post_decap_hook protocol");
        }
        if args.connect_timeout_ms == 0 {
            bail!("post_decap_hook connect_timeout_ms must be greater than 0");
        }

        if let PostDecapHookEndpointArgs::Tcp { host, .. } = &args.endpoint {
            let is_loopback = host == "localhost"
                || host
                    .parse::<IpAddr>()
                    .map(|addr| addr.is_loopback())
                    .unwrap_or(false);
            if !is_loopback {
                bail!("post_decap_hook tcp endpoint must be loopback; use a unix socket for non-loopback IPC");
            }
        }

        let endpoint_display = match &args.endpoint {
            PostDecapHookEndpointArgs::Unix { path } => format!("unix:{path}"),
            PostDecapHookEndpointArgs::Tcp { host, port } => format!("tcp:{host}:{port}"),
        };
        let connect_timeout = Duration::from_millis(args.connect_timeout_ms);

        Ok(Self {
            args,
            endpoint_display,
            connect_timeout,
        })
    }

    pub fn matches(&self, dst: &TngEndpoint) -> bool {
        self.args.r#match.ports.is_empty() || self.args.r#match.ports.contains(&dst.port())
    }

    pub fn endpoint_display(&self) -> &str {
        &self.endpoint_display
    }

    pub fn fail_mode(&self) -> PostDecapHookFailMode {
        self.args.fail_mode
    }

    pub async fn connect(
        &self,
        context: PostDecapHookConnectContext<'_>,
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        transport_so_mark: Option<u32>,
    ) -> Result<PostDecapHookConnection> {
        tokio::time::timeout(
            self.connect_timeout,
            self.connect_inner(
                context,
                #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
                transport_so_mark,
            ),
        )
        .await
        .with_context(|| {
            format!(
                "post_decap_hook CONNECT timed out after {} ms",
                self.connect_timeout.as_millis()
            )
        })?
    }

    async fn connect_inner(
        &self,
        context: PostDecapHookConnectContext<'_>,
        #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
        _transport_so_mark: Option<u32>,
    ) -> Result<PostDecapHookConnection> {
        match &self.args.endpoint {
            PostDecapHookEndpointArgs::Unix { path } => {
                let stream = tokio::net::UnixStream::connect(path)
                    .await
                    .with_context(|| {
                        format!("failed to connect post_decap_hook unix socket {path}")
                    })?;
                let stream = self.establish_http_connect(stream, context).await?;
                Ok(PostDecapHookConnection {
                    stream,
                    local_addr: None,
                })
            }
            PostDecapHookEndpointArgs::Tcp { host, port } => {
                let stream = tcp_connect(
                    (host.as_str(), *port),
                    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
                    None,
                )
                .await
                .with_context(|| {
                    format!("failed to connect post_decap_hook tcp endpoint {host}:{port}")
                })?;
                let local_addr = stream.local_addr().ok();
                let stream = self.establish_http_connect(stream, context).await?;
                Ok(PostDecapHookConnection { stream, local_addr })
            }
        }
    }

    async fn establish_http_connect<S>(
        &self,
        mut stream: S,
        context: PostDecapHookConnectContext<'_>,
    ) -> Result<Box<dyn CommonStreamTrait>>
    where
        S: CommonStreamTrait,
    {
        let request = self.build_http_connect_request(&context)?;
        stream
            .write_all(request.as_bytes())
            .await
            .context("failed to write post_decap_hook CONNECT request")?;
        stream
            .flush()
            .await
            .context("failed to flush post_decap_hook CONNECT request")?;

        let (status, read_buf) = read_http_response_head(&mut stream).await?;
        if status != 200 {
            bail!("post_decap_hook returned non-200 CONNECT status {status}");
        }

        let (reader, writer) = tokio::io::split(stream);
        let stream = tokio::io::join(Cursor::new(read_buf).chain(reader), writer);
        Ok(Box::new(ContextualStream::new(
            stream,
            "egress-post-decap-hook",
        )))
    }

    fn build_http_connect_request(
        &self,
        context: &PostDecapHookConnectContext<'_>,
    ) -> Result<String> {
        let mut request = format!("CONNECT {HOOK_CONNECT_PATH} HTTP/1.1\r\n");
        push_header(&mut request, "Host", "tng-post-decap-hook")?;
        push_header(&mut request, "X-TNG-Hook-Version", "1")?;
        push_header(&mut request, "X-TNG-Dst-Host", context.dst.host())?;
        push_header(
            &mut request,
            "X-TNG-Dst-Port",
            &context.dst.port().to_string(),
        )?;
        push_header(
            &mut request,
            "X-TNG-Original-Dst-Source",
            context.original_destination_source,
        )?;
        push_header(
            &mut request,
            "X-TNG-Downstream-Remote",
            &context.downstream_remote.to_string(),
        )?;
        push_header(
            &mut request,
            "X-TNG-Downstream-Local",
            &context.downstream_local.to_string(),
        )?;
        // Egress currently does not receive ingress-mode metadata from tunnel protocols.
        push_header(&mut request, "X-TNG-Ingress-Mode", "unknown")?;
        push_header(
            &mut request,
            "X-TNG-Egress-Mode",
            &context.egress_mode.to_string(),
        )?;
        push_header(
            &mut request,
            "X-TNG-Trusted-Tunnel",
            if context.from_trusted_tunnel {
                "true"
            } else {
                "false"
            },
        )?;

        if self.args.include_attestation_token {
            if let Some(attestation_result) = context.attestation_result {
                push_header(
                    &mut request,
                    "X-TNG-Attestation-Token",
                    attestation_result.as_token_str(),
                )?;
            }
        }

        request.push_str("\r\n");
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use anyhow::Result;

    use super::{PostDecapHook, PostDecapHookConnectContext};
    use crate::{
        config::egress::{
            PostDecapHookArgs, PostDecapHookEndpointArgs, PostDecapHookFailMode,
            PostDecapHookMatchArgs, PostDecapHookProtocol,
        },
        tunnel::{
            access_log::EgressMode,
            attestation_result::AttestationResult,
            endpoint::TngEndpoint,
            provider::{ProviderType, TngToken},
        },
    };

    fn hook_args(endpoint: PostDecapHookEndpointArgs) -> PostDecapHookArgs {
        PostDecapHookArgs {
            r#match: PostDecapHookMatchArgs::default(),
            endpoint,
            protocol: PostDecapHookProtocol::HttpConnect,
            fail_mode: PostDecapHookFailMode::Closed,
            include_attestation_token: true,
            connect_timeout_ms: 5000,
        }
    }

    fn unix_hook_args() -> PostDecapHookArgs {
        hook_args(PostDecapHookEndpointArgs::Unix {
            path: "/tmp/tng-post-decap-hook-test.sock".to_owned(),
        })
    }

    fn connect_context<'a>(
        dst: &'a TngEndpoint,
        attestation_result: Option<&'a AttestationResult>,
    ) -> PostDecapHookConnectContext<'a> {
        PostDecapHookConnectContext {
            dst,
            original_destination_source: "netfilter-so-original-dst",
            from_trusted_tunnel: true,
            attestation_result,
            downstream_remote: "10.0.1.23:54321".parse::<SocketAddr>().unwrap(),
            downstream_local: "0.0.0.0:39000".parse::<SocketAddr>().unwrap(),
            egress_mode: EgressMode::Netfilter,
        }
    }

    #[test]
    fn matches_empty_ports_matches_all() -> Result<()> {
        let hook = PostDecapHook::new(unix_hook_args())?;
        assert!(hook.matches(&TngEndpoint::new("127.0.0.1", 8000)));
        assert!(hook.matches(&TngEndpoint::new("127.0.0.1", 9000)));
        Ok(())
    }

    #[test]
    fn matches_configured_ports() -> Result<()> {
        let mut args = unix_hook_args();
        args.r#match.ports = vec![8000, 8001];
        let hook = PostDecapHook::new(args)?;
        assert!(hook.matches(&TngEndpoint::new("127.0.0.1", 8000)));
        assert!(hook.matches(&TngEndpoint::new("127.0.0.1", 8001)));
        assert!(!hook.matches(&TngEndpoint::new("127.0.0.1", 9000)));
        Ok(())
    }

    #[test]
    fn rejects_non_loopback_tcp_endpoint() {
        let err = PostDecapHook::new(hook_args(PostDecapHookEndpointArgs::Tcp {
            host: "192.0.2.10".to_owned(),
            port: 47000,
        }))
        .expect_err("non-loopback TCP hook endpoint should be rejected");
        assert!(err.to_string().contains("must be loopback"));
    }

    #[test]
    fn rejects_zero_connect_timeout() {
        let mut args = unix_hook_args();
        args.connect_timeout_ms = 0;
        let err = PostDecapHook::new(args).expect_err("zero timeout should be rejected");
        assert!(err.to_string().contains("connect_timeout_ms"));
    }

    #[test]
    fn attestation_token_header_honors_include_flag() -> Result<()> {
        let dst = TngEndpoint::new("127.0.0.1", 8000);
        let token =
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0bmcifQ.TnRzsxi5wVqN33gsRtk8VX36GJd9TAv3Vyf0gC3ZqE4";
        let attestation_result =
            AttestationResult::from_token(TngToken::from_wire(ProviderType::Coco, token.into())?);

        let mut args = unix_hook_args();
        args.include_attestation_token = true;
        let hook = PostDecapHook::new(args)?;
        let request =
            hook.build_http_connect_request(&connect_context(&dst, Some(&attestation_result)))?;
        assert!(request.contains(&format!("X-TNG-Attestation-Token: {token}\r\n")));

        let mut args = unix_hook_args();
        args.include_attestation_token = false;
        let hook = PostDecapHook::new(args)?;
        let request =
            hook.build_http_connect_request(&connect_context(&dst, Some(&attestation_result)))?;
        assert!(!request.contains("X-TNG-Attestation-Token:"));

        Ok(())
    }
}

fn push_header(request: &mut String, name: &'static str, value: &str) -> Result<()> {
    if value.contains('\r') || value.contains('\n') {
        return Err(anyhow!("invalid post_decap_hook metadata header {name}"));
    }
    request.push_str(name);
    request.push_str(": ");
    request.push_str(value);
    request.push_str("\r\n");
    Ok(())
}

async fn read_http_response_head<S>(stream: &mut S) -> Result<(u16, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut response = httparse::Response::new(&mut headers);
        match response
            .parse(&buf)
            .context("failed to parse post_decap_hook CONNECT response")?
        {
            httparse::Status::Complete(head_len) => {
                let status = response
                    .code
                    .ok_or_else(|| anyhow!("post_decap_hook CONNECT response missing status"))?;
                let read_buf = buf.split_off(head_len);
                return Ok((status, read_buf));
            }
            httparse::Status::Partial => {
                if buf.len() >= HOOK_RESPONSE_HEAD_MAX_LEN {
                    bail!("post_decap_hook CONNECT response header is too large");
                }

                let mut chunk = [0_u8; 1024];
                let read = stream
                    .read(&mut chunk)
                    .await
                    .context("failed to read post_decap_hook CONNECT response")?;
                if read == 0 {
                    bail!("post_decap_hook closed before CONNECT response completed");
                }
                buf.extend_from_slice(&chunk[..read]);
            }
        }
    }
}
