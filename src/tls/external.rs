//! Classified transport failures for operator-configured public-root connections.

use std::fmt;
use std::io;

use crate::locale::Locale;

/// The failed stage of an external connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalTlsCause {
    /// A TLS handshake that did not complete.
    Handshake,
    /// The peer's certificate could not be verified.
    Certificate,
    /// TCP connection establishment failed.
    Connect,
}

/// The operator setting associated with an external peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExternalPeer {
    /// The ACME server selected in agent.toml.
    Acme,
    /// The `OpenBao` server selected by the CLI or state.json.
    OpenBao,
}

/// A classified external transport failure, retaining the original source.
#[derive(Debug, thiserror::Error)]
pub struct ExternalTlsFailure {
    host: String,
    cause: ExternalTlsCause,
    identified: bool,
    peer: ExternalPeer,
    classical_allowed: bool,
    detail: String,
    #[source]
    source: reqwest::Error,
}

impl ExternalTlsFailure {
    /// Returns the failed connection stage.
    #[must_use]
    pub fn cause(&self) -> ExternalTlsCause {
        self.cause
    }

    /// Returns whether the stage was identified rather than assumed.
    #[must_use]
    pub fn identified(&self) -> bool {
        self.identified
    }

    /// Renders the diagnostic and connection-specific hint in the selected locale.
    #[must_use]
    pub fn render(&self, locale: Locale) -> String {
        let host = &self.host;
        let detail = &self.detail;
        match (locale, self.cause, self.classical_allowed) {
            (Locale::En, ExternalTlsCause::Handshake, false) => {
                let hint = match self.peer {
                    ExternalPeer::Acme => {
                        "If this ACME server cannot use X25519MLKEM768 over TLS 1.3, set `allow_classical_key_exchange = true` under `[trust]` in agent.toml to allow classical key exchange for this connection."
                    }
                    ExternalPeer::OpenBao => {
                        "If this OpenBao cannot use X25519MLKEM768 over TLS 1.3, pass `--openbao-allow-classical-key-exchange` (`bootroot init` records it in state.json for later commands)."
                    }
                };
                format!(
                    "TLS handshake with {host} failed: the server may not accept TLS 1.3 with the post-quantum key exchange X25519MLKEM768 ({detail}). {hint}"
                )
            }
            (Locale::Ko, ExternalTlsCause::Handshake, false) => {
                let hint = match self.peer {
                    ExternalPeer::Acme => {
                        "이 ACME 서버가 TLS 1.3과 X25519MLKEM768을 사용할 수 없다면 agent.toml의 `[trust]` 아래에 `allow_classical_key_exchange = true`를 설정하여 이 연결의 고전 키 교환을 허용하세요."
                    }
                    ExternalPeer::OpenBao => {
                        "이 OpenBao가 TLS 1.3과 X25519MLKEM768을 사용할 수 없다면 `--openbao-allow-classical-key-exchange`를 지정하세요 (`bootroot init`은 이후 명령에서 사용하도록 state.json에 기록합니다)."
                    }
                };
                format!(
                    "{host}와(과)의 TLS 핸드셰이크 실패: 서버가 TLS 1.3과 양자내성 키 교환 X25519MLKEM768을 받지 않을 수 있습니다 ({detail}). {hint}"
                )
            }
            (Locale::En, ExternalTlsCause::Handshake, true) => {
                format!("TLS handshake with {host} failed ({detail})")
            }
            (Locale::Ko, ExternalTlsCause::Handshake, true) => {
                format!("{host}와(과)의 TLS 핸드셰이크 실패 ({detail})")
            }
            (Locale::En, ExternalTlsCause::Certificate, _) => {
                format!("Certificate verification failed for {host} ({detail})")
            }
            (Locale::Ko, ExternalTlsCause::Certificate, _) => {
                format!("{host}의 인증서 검증 실패 ({detail})")
            }
            (Locale::En, ExternalTlsCause::Connect, _) => {
                format!("Could not connect to {host} ({detail})")
            }
            (Locale::Ko, ExternalTlsCause::Connect, _) => {
                format!("{host}에 연결할 수 없습니다 ({detail})")
            }
        }
    }
}

impl fmt::Display for ExternalTlsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render(Locale::En))
    }
}

/// Classifies connect errors, leaving HTTP, body and established-request errors unchanged.
#[must_use]
pub(crate) fn classify_external_error(
    error: reqwest::Error,
    peer: ExternalPeer,
    classical_allowed: bool,
) -> anyhow::Error {
    if !error.is_connect() || error.url().is_none_or(|url| url.scheme() != "https") {
        return error.into();
    }
    let host = error
        .url()
        .and_then(reqwest::Url::host_str)
        .unwrap_or("unknown host")
        .to_owned();
    let (cause, identified, detail) = classify_chain(&error);
    ExternalTlsFailure {
        host,
        cause,
        identified,
        peer,
        classical_allowed,
        detail,
        source: error,
    }
    .into()
}

fn classify_chain(error: &(dyn std::error::Error + 'static)) -> (ExternalTlsCause, bool, String) {
    let mut current = Some(error);
    let mut certificate = false;
    let mut handshake = false;
    let mut connect = false;
    let mut cut = false;
    let mut detail = error.to_string();
    while let Some(source) = current {
        detail = source.to_string();
        if let Some(tls) = source.downcast_ref::<rustls::Error>() {
            if matches!(tls, rustls::Error::InvalidCertificate(_)) {
                certificate = true;
            } else {
                handshake = true;
            }
        }
        if let Some(io) = source.downcast_ref::<io::Error>() {
            match io.kind() {
                io::ErrorKind::ConnectionRefused
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::AddrNotAvailable
                | io::ErrorKind::TimedOut => connect = true,
                io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::BrokenPipe => cut = true,
                _ => {}
            }
            // io::Error's source can skip the wrapped rustls error on some transports.
            if let Some(tls) = io
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
            {
                if matches!(tls, rustls::Error::InvalidCertificate(_)) {
                    certificate = true;
                } else {
                    handshake = true;
                }
            }
        }
        let text = detail.to_ascii_lowercase();
        certificate |= text.contains("invalid peer certificate")
            || text.contains("certificate verify failed")
            || text.contains("certificate verification failed");
        connect |= [
            "dns error",
            "failed to lookup address information",
            "name or service not known",
            "nodename nor servname provided",
            "temporary failure in name resolution",
            "connection refused",
            "network is unreachable",
            "host is unreachable",
            "no route to host",
            "cannot assign requested address",
        ]
        .iter()
        .any(|message| text.contains(message));
        handshake |= text.contains("handshakefailure")
            || text.contains("handshake failure")
            || text.contains("protocolversion")
            || text.contains("protocol version")
            || text.contains("handshake_failure")
            || text.contains("protocol_version")
            || text.contains("nokxgroupsincommon")
            || text.contains("no common")
            || text.contains("peer is incompatible");
        cut |= [
            "tls handshake eof",
            "connection reset",
            "connection aborted",
            "unexpected eof",
            "unexpected end of file",
            "broken pipe",
            "closed during handshake",
        ]
        .iter()
        .any(|message| text.contains(message));
        current = source.source();
    }
    let cause = if certificate {
        ExternalTlsCause::Certificate
    } else if handshake {
        ExternalTlsCause::Handshake
    } else if connect {
        ExternalTlsCause::Connect
    } else {
        ExternalTlsCause::Handshake
    };
    (cause, certificate || handshake || connect || cut, detail)
}

/// Finds a classified failure in an application's error chain.
#[must_use]
pub fn external_tls_failure(error: &anyhow::Error) -> Option<&ExternalTlsFailure> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<ExternalTlsFailure>())
}

/// Returns whether retrying with the same settings cannot fix this handshake.
#[must_use]
pub fn is_identified_handshake_failure(error: &anyhow::Error) -> bool {
    external_tls_failure(error)
        .is_some_and(|failure| failure.identified && failure.cause == ExternalTlsCause::Handshake)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_typed_and_hidden_sources_in_priority_order() {
        for (error, expected, identified) in [
            (
                io::Error::other(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                )),
                ExternalTlsCause::Certificate,
                true,
            ),
            (
                io::Error::other(rustls::Error::AlertReceived(
                    rustls::AlertDescription::HandshakeFailure,
                )),
                ExternalTlsCause::Handshake,
                true,
            ),
            (
                io::Error::from(io::ErrorKind::ConnectionRefused),
                ExternalTlsCause::Connect,
                true,
            ),
            (
                io::Error::from(io::ErrorKind::HostUnreachable),
                ExternalTlsCause::Connect,
                true,
            ),
            (
                io::Error::from(io::ErrorKind::NetworkUnreachable),
                ExternalTlsCause::Connect,
                true,
            ),
            (
                io::Error::from(io::ErrorKind::AddrNotAvailable),
                ExternalTlsCause::Connect,
                true,
            ),
            (
                io::Error::from(io::ErrorKind::TimedOut),
                ExternalTlsCause::Connect,
                true,
            ),
            (
                io::Error::other("dns error"),
                ExternalTlsCause::Connect,
                true,
            ),
            (
                io::Error::from(io::ErrorKind::ConnectionReset),
                ExternalTlsCause::Handshake,
                true,
            ),
            (
                io::Error::from(io::ErrorKind::ConnectionAborted),
                ExternalTlsCause::Handshake,
                true,
            ),
            (
                io::Error::from(io::ErrorKind::UnexpectedEof),
                ExternalTlsCause::Handshake,
                true,
            ),
            (
                io::Error::from(io::ErrorKind::BrokenPipe),
                ExternalTlsCause::Handshake,
                true,
            ),
            (
                io::Error::other("TLS handshake eof"),
                ExternalTlsCause::Handshake,
                true,
            ),
            (
                io::Error::other("unclassified connect timeout"),
                ExternalTlsCause::Handshake,
                false,
            ),
        ] {
            let (cause, known, _) = classify_chain(&error);
            assert_eq!((cause, known), (expected, identified), "{error}");
        }
    }

    #[test]
    fn classifies_messages_when_transport_types_are_hidden() {
        for (message, expected) in [
            ("connection reset by peer", ExternalTlsCause::Handshake),
            ("handshake_failure", ExternalTlsCause::Handshake),
            ("protocol_version", ExternalTlsCause::Handshake),
            ("NoKxGroupsInCommon", ExternalTlsCause::Handshake),
            (
                "connection closed during handshake",
                ExternalTlsCause::Handshake,
            ),
            ("name or service not known", ExternalTlsCause::Connect),
            ("connection refused", ExternalTlsCause::Connect),
            (
                "certificate verification failed",
                ExternalTlsCause::Certificate,
            ),
        ] {
            let (cause, identified, _) = classify_chain(&io::Error::other(message));
            assert_eq!(cause, expected, "{message}");
            assert!(identified, "{message}");
        }
    }

    async fn refused_url() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        format!("https://{address}/path?query=secret")
    }

    #[tokio::test]
    async fn refused_port_and_localized_message_table() {
        let url = refused_url().await;
        for peer in [ExternalPeer::Acme, ExternalPeer::OpenBao] {
            for allowed in [false, true] {
                let client = crate::tls::external_http_client_builder(allowed)
                    .unwrap()
                    .build()
                    .unwrap();
                let error = client.get(&url).send().await.unwrap_err();
                let error = classify_external_error(error, peer, allowed);
                let mut failure = error.downcast::<ExternalTlsFailure>().unwrap();
                assert_eq!(failure.cause, ExternalTlsCause::Connect);
                assert!(failure.identified);
                for cause in [
                    ExternalTlsCause::Handshake,
                    ExternalTlsCause::Certificate,
                    ExternalTlsCause::Connect,
                ] {
                    failure.cause = cause;
                    for locale in [Locale::En, Locale::Ko] {
                        let rendered = failure.render(locale);
                        assert!(rendered.contains("127.0.0.1"));
                        assert!(!rendered.contains("/path"));
                        assert!(!rendered.contains("query=secret"));
                        let hint = cause == ExternalTlsCause::Handshake && !allowed;
                        assert_eq!(
                            rendered.contains("allow_classical_key_exchange"),
                            hint && peer == ExternalPeer::Acme
                        );
                        assert_eq!(
                            rendered.contains("--openbao-allow-classical-key-exchange"),
                            hint && peer == ExternalPeer::OpenBao
                        );
                        assert_eq!(rendered.contains("X25519MLKEM768"), hint);
                        assert_eq!(
                            rendered.contains("인증서 검증"),
                            locale == Locale::Ko && cause == ExternalTlsCause::Certificate
                        );
                        assert_eq!(
                            rendered.contains("Certificate verification"),
                            locale == Locale::En && cause == ExternalTlsCause::Certificate
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn handshake_close_is_identified_and_retry_stops_without_sleeping() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let connections = std::sync::Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let task = tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buffer = [0; 8192];
                assert!(stream.read(&mut buffer).await.unwrap() > 0);
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        let sleeps = AtomicUsize::new(0);
        let client = crate::openbao::OpenBaoClient::new(&url).unwrap();
        let error = crate::utils::retry_with_backoff_and_sleep(
            || client.health_check(),
            |_| {
                sleeps.fetch_add(1, Ordering::SeqCst);
                std::future::ready(())
            },
            |_, _| {},
            &[1, 2, 3],
        )
        .await
        .unwrap_err();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(is_identified_handshake_failure(&error), "{error:?}");
        assert_eq!(connections.load(Ordering::SeqCst), 1);
        assert_eq!(sleeps.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn tcp_failure_keeps_existing_retry_budget_and_http_is_unclassified() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let url = refused_url().await;
        let client = crate::openbao::OpenBaoClient::new(&url).unwrap();
        let attempts = AtomicUsize::new(0);
        let sleeps = AtomicUsize::new(0);
        let error = crate::utils::retry_with_backoff_and_sleep(
            || {
                attempts.fetch_add(1, Ordering::SeqCst);
                client.health_check()
            },
            |_| {
                sleeps.fetch_add(1, Ordering::SeqCst);
                std::future::ready(())
            },
            |_, _| {},
            &[1, 2],
        )
        .await
        .unwrap_err();
        assert_eq!(
            external_tls_failure(&error).unwrap().cause(),
            ExternalTlsCause::Connect
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(sleeps.load(Ordering::SeqCst), 2);
        let error = reqwest::Client::new()
            .get(url.replace("https:", "http:"))
            .send()
            .await
            .unwrap_err();
        assert!(
            external_tls_failure(&classify_external_error(
                error,
                ExternalPeer::OpenBao,
                false
            ))
            .is_none()
        );
    }

    #[tokio::test]
    async fn response_errors_and_established_timeouts_remain_unclassified() {
        use std::time::Duration;

        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/status"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/body"))
            .respond_with(ResponseTemplate::new(200).set_body_string("invalid JSON"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/timeout"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(60)))
            .expect(1)
            .mount(&server)
            .await;
        let client = reqwest::Client::new();
        let status = client
            .get(format!("{}/status", server.uri()))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap_err();
        let body = client
            .get(format!("{}/body", server.uri()))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap_err();
        let timeout = client
            .get(format!("{}/timeout", server.uri()))
            .timeout(Duration::from_secs(1))
            .send()
            .await
            .unwrap_err();
        assert!(timeout.is_timeout());
        for error in [status, body, timeout] {
            assert!(!error.is_connect());
            // HTTPS must reach the is_connect guard as well as HTTP.
            let error = error.with_url(reqwest::Url::parse("https://localhost/fixture").unwrap());
            let classified = classify_external_error(error, ExternalPeer::Acme, false);
            assert!(external_tls_failure(&classified).is_none());
            assert!(classified.downcast_ref::<reqwest::Error>().is_some());
        }
    }

    #[tokio::test]
    async fn ambiguous_connect_timeout_keeps_the_retry_budget() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let attempts = AtomicUsize::new(0);
        let sleeps = AtomicUsize::new(0);
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(async move {
            let mut streams = Vec::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                assert!(stream.read(&mut [0; 8192]).await.unwrap() > 0);
                // Keep TCP open without answering the ClientHello so reqwest's
                // connect timeout does not reveal which stage timed out.
                streams.push(stream);
            }
        });
        let client = crate::tls::external_http_client_builder(false)
            .unwrap()
            .connect_timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let error = crate::utils::retry_with_backoff_and_sleep(
            || {
                attempts.fetch_add(1, Ordering::SeqCst);
                let client = &client;
                let url = &url;
                async move {
                    client.get(url).send().await.map(|_| ()).map_err(|error| {
                        assert!(error.is_connect(), "{error:?}");
                        classify_external_error(error, ExternalPeer::Acme, false)
                    })
                }
            },
            |_| {
                sleeps.fetch_add(1, Ordering::SeqCst);
                std::future::ready(())
            },
            |_, _| {},
            &[1, 2],
        )
        .await
        .unwrap_err();
        tasks.shutdown().await;
        let failure = external_tls_failure(&error).unwrap();
        assert_eq!(failure.cause(), ExternalTlsCause::Handshake);
        assert!(!failure.identified(), "{error:?}");
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(sleeps.load(Ordering::SeqCst), 2);
    }
}
