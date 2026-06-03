use anyhow::{bail, Result};
use serial_test::serial;
use tng_testsuite::{
    run_test,
    task::{
        app::{AppType, HttpProxy},
        function::FunctionTask,
        tng::TngInstance,
        NodeType, Task as _,
    },
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpStream,
};

const HOOK_FORWARD_SOCK: &str = "/tmp/tng-post-decap-hook-forward.sock";
const HOOK_CLOSED_SOCK: &str = "/tmp/tng-post-decap-hook-closed.sock";
const HOOK_OPEN_SOCK: &str = "/tmp/tng-post-decap-hook-open.sock";

#[serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 10)]
async fn test_egress_netfilter_post_decap_hook_forward_with_attestation_token() -> Result<()> {
    let _ = std::fs::remove_file(HOOK_FORWARD_SOCK);

    run_test(vec![
        TngInstance::TngServer(
            r#"
            {
                "add_egress": [
                    {
                        "netfilter": {
                            "capture_dst": {
                                "port": 9991
                            }
                        },
                        "post_decap_hook": {
                            "match": {
                                "ports": [9991]
                            },
                            "endpoint": {
                                "type": "unix",
                                "path": "/tmp/tng-post-decap-hook-forward.sock"
                            },
                            "protocol": "http-connect",
                            "fail_mode": "closed",
                            "include_attestation_token": true
                        },
                        "attest": {
                            "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
                        },
                        "verify": {
                            "as_addr": "http://192.168.1.254:8080/",
                            "policy_ids": [
                                "default"
                            ]
                        }
                    }
                ]
            }
            "#,
        )
        .boxed(),
        TngInstance::TngClient(
            r#"
            {
                "add_ingress": [
                    {
                        "http_proxy": {
                            "proxy_listen": {
                                "host": "0.0.0.0",
                                "port": 41000
                            },
                            "dst_filters": [
                                {
                                    "domain": "*",
                                    "port": 9991
                                }
                            ]
                        },
                        "attest": {
                            "aa_addr": "unix:///run/confidential-containers/attestation-agent/attestation-agent.sock"
                        },
                        "verify": {
                            "as_addr": "http://192.168.1.254:8080/",
                            "policy_ids": [
                                "default"
                            ]
                        }
                    }
                ]
            }
            "#,
        )
        .boxed(),
        AppType::PostDecapHook {
            socket_path: HOOK_FORWARD_SOCK,
            expected_dst_port: 9991,
            expect_attestation_token: true,
        }
        .boxed(),
        AppType::TcpServer { port: 9991 }.boxed(),
        AppType::TcpClient {
            host: "192.168.1.1",
            port: 9991,
            http_proxy: Some(HttpProxy {
                host: "127.0.0.1",
                port: 41000,
            }),
        }
        .boxed(),
    ])
    .await
}

#[serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 10)]
async fn test_egress_netfilter_post_decap_hook_unavailable_fail_closed() -> Result<()> {
    let _ = std::fs::remove_file(HOOK_CLOSED_SOCK);

    run_test(vec![
        TngInstance::TngServer(
            r#"
            {
                "add_egress": [
                    {
                        "netfilter": {
                            "capture_dst": {
                                "port": 30001
                            }
                        },
                        "post_decap_hook": {
                            "match": {
                                "ports": [30001]
                            },
                            "endpoint": {
                                "type": "unix",
                                "path": "/tmp/tng-post-decap-hook-closed.sock"
                            },
                            "fail_mode": "closed"
                        },
                        "no_ra": true
                    }
                ]
            }
            "#,
        )
        .boxed(),
        TngInstance::TngClient(
            r#"
            {
                "add_ingress": [
                    {
                        "mapping": {
                            "in": {
                                "port": 10001
                            },
                            "out": {
                                "host": "192.168.1.1",
                                "port": 30001
                            }
                        },
                        "no_ra": true
                    }
                ]
            }
            "#,
        )
        .boxed(),
        AppType::TcpServer { port: 30001 }.boxed(),
        expect_tcp_failure_client("127.0.0.1", 10001).boxed(),
    ])
    .await
}

#[serial]
#[tokio::test(flavor = "multi_thread", worker_threads = 10)]
async fn test_egress_netfilter_post_decap_hook_unavailable_fail_open() -> Result<()> {
    let _ = std::fs::remove_file(HOOK_OPEN_SOCK);

    run_test(vec![
        TngInstance::TngServer(
            r#"
            {
                "add_egress": [
                    {
                        "netfilter": {
                            "capture_dst": {
                                "port": 30001
                            }
                        },
                        "post_decap_hook": {
                            "match": {
                                "ports": [30001]
                            },
                            "endpoint": {
                                "type": "unix",
                                "path": "/tmp/tng-post-decap-hook-open.sock"
                            },
                            "fail_mode": "open"
                        },
                        "no_ra": true
                    }
                ]
            }
            "#,
        )
        .boxed(),
        TngInstance::TngClient(
            r#"
            {
                "add_ingress": [
                    {
                        "mapping": {
                            "in": {
                                "port": 10001
                            },
                            "out": {
                                "host": "192.168.1.1",
                                "port": 30001
                            }
                        },
                        "no_ra": true
                    }
                ]
            }
            "#,
        )
        .boxed(),
        AppType::TcpServer { port: 30001 }.boxed(),
        AppType::TcpClient {
            host: "127.0.0.1",
            port: 10001,
            http_proxy: None,
        }
        .boxed(),
    ])
    .await
}

fn expect_tcp_failure_client(host: &'static str, port: u16) -> FunctionTask {
    FunctionTask {
        name: "app_client_expect_failure".to_owned(),
        node_type: NodeType::Client,
        func: Box::new(move |token| {
            Ok(tokio::task::spawn(async move {
                let _drop_guard = token.drop_guard();
                let Ok(mut stream) = TcpStream::connect((host, port)).await else {
                    return Ok(());
                };
                if stream.write_all(b"Hello World TCP!").await.is_err() {
                    return Ok(());
                }
                if stream.shutdown().await.is_err() {
                    return Ok(());
                }

                let mut response = Vec::new();
                let read_result = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    stream.read_to_end(&mut response),
                )
                .await;

                match read_result {
                    Ok(Ok(_)) if response.is_empty() => Ok(()),
                    Ok(Ok(_)) => bail!(
                        "expected fail-closed connection to return no payload, got {}",
                        String::from_utf8_lossy(&response)
                    ),
                    Ok(Err(_)) => Ok(()),
                    Err(_) => bail!("timed out waiting for fail-closed connection to terminate"),
                }
            }))
        }),
    }
}
