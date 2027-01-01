//! Proxy-aware HTTPS with bounded retries that cannot duplicate a submitted write.
use anyhow::{Context, Result};
use reqwest::{Client, Method, RequestBuilder, Response, header};
use std::time::Duration;

const ATTEMPTS: usize = 3;

pub(super) fn client(server: Option<&str>) -> Result<Client> {
    let mut builder = Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        // Own the retry count and replay rules, including for non-idempotent requests.
        .retry(reqwest::retry::never())
        .default_headers(header::HeaderMap::from_iter([
            (
                header::HeaderName::from_static("device-type"),
                header::HeaderValue::from_static(super::DEVICE_TYPE),
            ),
            (
                header::HeaderName::from_static("bitwarden-client-name"),
                header::HeaderValue::from_static("cli"),
            ),
            (
                header::HeaderName::from_static("bitwarden-client-version"),
                header::HeaderValue::from_static(super::BITWARDEN_CLIENT_VERSION),
            ),
        ]))
        .user_agent(concat!("bw-agent/", env!("CARGO_PKG_VERSION")));
    // Loopback vaults/tests must stay local, even when an OS proxy does not
    // propagate its bypass list to the HTTP library.
    if server
        .and_then(|s| url::Url::parse(s).ok())
        .is_some_and(|url| match url.host() {
            Some(url::Host::Domain("localhost")) => true,
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        })
    {
        builder = builder.no_proxy();
    }
    Ok(builder.build()?)
}

pub(super) async fn send(builder: RequestBuilder) -> Result<Response> {
    let (client, request) = builder.build_split();
    let request = request?;
    let read_only = matches!(*request.method(), Method::GET | Method::HEAD);
    for attempt in 1..=ATTEMPTS {
        let replay = request
            .try_clone()
            .context("request body cannot be replayed")?;
        match client.execute(replay).await {
            Ok(response) => return Ok(response), // HTTP errors belong to the API layer.
            Err(error) => {
                // Connect errors occur before the HTTP request is submitted.
                // After submission, only reads can be replayed: a write or token
                // refresh may have succeeded even when its response was lost.
                let retryable =
                    error.is_connect() || (read_only && (error.is_timeout() || error.is_request()));
                if retryable && attempt < ATTEMPTS {
                    tracing::debug!(attempt, "Retrying Bitwarden transport failure");
                    tokio::time::sleep(Duration::from_millis(250 * attempt as u64)).await;
                    continue;
                }
                return Err(error).with_context(|| format!(
                    "Bitwarden network request failed after {attempt} attempt(s); check network/proxy connectivity; restart the daemon after changing proxy settings"
                ));
            }
        }
    }
    unreachable!("last attempt always returns")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn read_headers(stream: &mut tokio::net::TcpStream) {
        let mut byte = [0];
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            bytes.push(byte[0]);
            assert!(bytes.len() < 8192);
        }
    }

    #[tokio::test]
    async fn get_retries_dropped_response_then_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/sync", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut first, _) = listener.accept().await.unwrap();
            read_headers(&mut first).await;
            drop(first);
            let (mut second, _) = listener.accept().await.unwrap();
            read_headers(&mut second).await;
            second
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
        });
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            send(client(Some(&url)).unwrap().get(url)),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tls_handshake_eof_is_retried_but_bounded() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/sync", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for _ in 0..ATTEMPTS {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut hello = [0; 4096];
                assert!(stream.read(&mut hello).await.unwrap() > 0);
                // Close during the TLS handshake, before any HTTP request.
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(300), listener.accept())
                    .await
                    .is_err()
            );
        });
        let error = tokio::time::timeout(
            Duration::from_secs(5),
            send(client(Some(&url)).unwrap().get(url)),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(error.to_string().contains("after 3 attempt(s)"));
        assert!(error.downcast_ref::<reqwest::Error>().unwrap().is_connect());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn submitted_write_is_not_replayed_when_response_is_lost() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/ciphers", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_headers(&mut stream).await;
            drop(stream);
            assert!(
                tokio::time::timeout(Duration::from_millis(750), listener.accept())
                    .await
                    .is_err()
            );
        });
        let error = send(client(Some(&url)).unwrap().post(url))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("after 1 attempt(s)"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_failures_are_returned_without_transport_retries() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/sync", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_headers(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            drop(stream);
            assert!(
                tokio::time::timeout(Duration::from_millis(750), listener.accept())
                    .await
                    .is_err()
            );
        });
        assert_eq!(
            send(client(Some(&url)).unwrap().get(url))
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        );
        server.await.unwrap();
    }

    #[tokio::test]
    #[ignore = "contacts the public Bitwarden API without credentials to verify TLS and configured proxy routing"]
    async fn public_api_tls_probe_without_credentials() {
        let response = send(
            client(None)
                .unwrap()
                .get("https://api.bitwarden.com/sync?excludeDomains=true"),
        )
        .await
        .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::UNAUTHORIZED);
        println!(
            "TLS/proxy probe passed: HTTP 401 without credentials; peer={:?}",
            response.remote_addr()
        );
    }
}
