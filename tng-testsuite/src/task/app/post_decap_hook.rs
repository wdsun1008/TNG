use std::{collections::HashMap, path::Path};

use anyhow::{anyhow, bail, Context as _, Result};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpStream, UnixListener, UnixStream},
    task::JoinHandle,
};
use tokio_util::sync::CancellationToken;

const REQUEST_HEAD_MAX_LEN: usize = 64 * 1024;

pub async fn launch_post_decap_hook(
    token: CancellationToken,
    socket_path: &str,
    expected_dst_port: u16,
    expect_attestation_token: bool,
) -> Result<JoinHandle<Result<()>>> {
    let socket_path = socket_path.to_owned();
    let path = Path::new(&socket_path);
    if path.exists() {
        std::fs::remove_file(path)
            .with_context(|| format!("failed to remove old unix socket {socket_path}"))?;
    }

    let listener = UnixListener::bind(path)
        .with_context(|| format!("failed to bind post-decap hook unix socket {socket_path}"))?;
    tracing::info!(socket_path, "post-decap hook listening");

    Ok(tokio::task::spawn(async move {
        loop {
            tokio::select! {
                _ = token.cancelled() => {
                    tracing::info!("post-decap hook task cancelled");
                    break;
                }
                accepted = listener.accept() => {
                    let (stream, _) = accepted.context("failed to accept post-decap hook connection")?;
                    tokio::task::spawn(handle_hook_connection(
                        stream,
                        expected_dst_port,
                        expect_attestation_token,
                    ));
                }
            }
        }

        let _ = std::fs::remove_file(&socket_path);
        Ok(())
    }))
}

async fn handle_hook_connection(
    mut stream: UnixStream,
    expected_dst_port: u16,
    expect_attestation_token: bool,
) {
    if let Err(error) =
        handle_hook_connection_inner(&mut stream, expected_dst_port, expect_attestation_token).await
    {
        tracing::error!(?error, "post-decap hook connection failed");
    }
}

async fn handle_hook_connection_inner(
    stream: &mut UnixStream,
    expected_dst_port: u16,
    expect_attestation_token: bool,
) -> Result<()> {
    let (request_head, leftover) = read_request_head(stream).await?;
    let headers = parse_connect_request(&request_head)?;

    let dst_host = required_header(&headers, "x-tng-dst-host")?;
    let dst_port: u16 = required_header(&headers, "x-tng-dst-port")?
        .parse()
        .context("invalid x-tng-dst-port")?;
    if dst_port != expected_dst_port {
        bail!("expected dst port {expected_dst_port}, got {dst_port}");
    }

    if required_header(&headers, "x-tng-trusted-tunnel")? != "true" {
        bail!("expected trusted tunnel metadata");
    }

    if expect_attestation_token
        && headers
            .get("x-tng-attestation-token")
            .map(|value| value.is_empty())
            .unwrap_or(true)
    {
        bail!("expected non-empty x-tng-attestation-token");
    }

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .context("failed to write hook CONNECT response")?;
    stream.flush().await?;

    let mut upstream = TcpStream::connect((dst_host.as_str(), dst_port))
        .await
        .with_context(|| format!("hook failed to connect original dst {dst_host}:{dst_port}"))?;

    if !leftover.is_empty() {
        upstream
            .write_all(&leftover)
            .await
            .context("failed to write CONNECT leftover to upstream")?;
    }

    tokio::io::copy_bidirectional(stream, &mut upstream)
        .await
        .context("hook bidirectional copy failed")?;
    Ok(())
}

async fn read_request_head(stream: &mut UnixStream) -> Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);

    loop {
        if let Some(head_end) = find_header_end(&buf) {
            let leftover = buf.split_off(head_end + 4);
            let head =
                String::from_utf8(buf).context("post-decap hook CONNECT request is not utf-8")?;
            return Ok((head, leftover));
        }

        if buf.len() >= REQUEST_HEAD_MAX_LEN {
            bail!("post-decap hook CONNECT request header is too large");
        }

        let mut chunk = [0_u8; 1024];
        let read = stream
            .read(&mut chunk)
            .await
            .context("failed to read post-decap hook CONNECT request")?;
        if read == 0 {
            bail!("post-decap hook client closed before CONNECT request completed");
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_connect_request(request_head: &str) -> Result<HashMap<String, String>> {
    let mut lines = request_head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow!("missing CONNECT request line"))?;
    if request_line != "CONNECT /cai/post-decap HTTP/1.1" {
        bail!("unexpected CONNECT request line: {request_line}");
    }

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| anyhow!("invalid CONNECT header line: {line}"))?;
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
    }

    Ok(headers)
}

fn required_header(headers: &HashMap<String, String>, name: &'static str) -> Result<String> {
    headers
        .get(name)
        .cloned()
        .ok_or_else(|| anyhow!("missing required hook metadata header {name}"))
}
