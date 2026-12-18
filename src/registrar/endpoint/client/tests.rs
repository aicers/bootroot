//! Tests for the registrar endpoint client.
//!
//! **None of these starts the endpoint's own listener.** Every property
//! this module owns is a property of the *caller*: what it presents at
//! the handshake, how many messages it puts on a connection, how much it
//! is willing to read, how long it is willing to wait, and how it
//! classifies what came back. All of it is observable against a **server
//! double** standing entirely inside this file — a `UnixListener` bound
//! to a socket in a `tempfile::tempdir()`, whose behaviour each case
//! chooses.
//!
//! Most cases run the double TLS-wrapped. Two must run it **raw**, with
//! no `TlsAcceptor` at all, because what they exercise happens below or
//! during the handshake and a completed handshake would make the case
//! untestable: the read-timeout case needs a peer that accepts and then
//! never completes a handshake, and the non-pin handshake case needs a
//! peer that answers the `ClientHello` with bytes that are not a TLS
//! record. Being raw is the point of each rather than a shortcut. The
//! connect-failure case has no listener at all, which is likewise the
//! point.
//!
//! The double is required regardless of convenience: the degenerate and
//! hostile behaviours this client's error taxonomy is defined against —
//! a stall, a clean bare close, an unclean disappearance, an oversized
//! frame, an unpinned or wrong-SAN certificate — are precisely the ones
//! the real listener will not produce.
//!
//! The whole file therefore runs under plain, unprivileged `cargo test`:
//! no root, no Docker, no `OpenBao`, no dispatcher and no real verb
//! execution. "Returns the mint success shape" means the double wrote
//! the encoded mint success response and the client handed it back
//! unchanged; nothing is minted and no privileged credential is reached.

use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};

use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::registrar::endpoint::test_support::{
    CapturedEvent, Pki, TestCa, capture_logs, dns_san, endpoint_name, issue_leaf,
    issue_leaf_within, key_der, registrar_client_name, valid_ca, write_leaf_material,
};
use crate::registrar::endpoint_pin::EndpointVerifyRejection;

/// The canned success and refusal payloads, taken from the golden
/// fixtures the protocol module already round-trips, so a case that
/// hand-writes a payload is only ever hand-writing the deviation it is
/// about.
const MINT_SUCCESS: &[u8] = include_bytes!("../fixtures/mint-success.json");
const DEREGISTER_SUCCESS: &[u8] = include_bytes!("../fixtures/deregister-success.json");
const OBSERVE_SUCCESS: &[u8] = include_bytes!("../fixtures/observe-success.json");
const REFUSAL_PERMANENT: &[u8] = include_bytes!("../fixtures/refusal-permanent.json");

/// Bytes that are not a TLS record, for the raw handshake-failure case.
const NOT_A_TLS_RECORD: &[u8] = b"this is not a TLS record, not even slightly\n";

/// A distinctive string a secret-leak assertion looks for. It appears in
/// no path, so finding it anywhere means it came from the material or
/// the payload it was planted in.
const SECRET_MARKER: &str = "z9Q-marker-that-must-never-be-logged";

// ---------------------------------------------------------------------
// The server double
// ---------------------------------------------------------------------

/// What the double writes once it has read one request frame.
#[derive(Clone)]
struct Reply {
    /// The exact bytes to write, response prefix included. Empty means
    /// the double answers with nothing at all.
    bytes: Vec<u8>,
    /// Whether the double ends the stream cleanly. Several cases below
    /// come in pairs that differ by exactly this flag, which is what
    /// pins the clean-versus-unclean rule to a test rather than to a
    /// comment.
    shutdown: bool,
}

/// A clean answer: these bytes, then `close_notify`.
fn answered(bytes: Vec<u8>) -> Reply {
    Reply {
        bytes,
        shutdown: true,
    }
}

/// These bytes, then a disappearance with no `close_notify`.
fn abandoned(bytes: Vec<u8>) -> Reply {
    Reply {
        bytes,
        shutdown: false,
    }
}

/// What the double does with each connection it accepts.
enum Script {
    /// Complete a TLS handshake, read one request frame, then reply.
    Tls { acceptor: TlsAcceptor, reply: Reply },
    /// No `TlsAcceptor` at all: accept and hold the connection open
    /// forever, completing no handshake and writing no bytes.
    RawStall,
    /// No `TlsAcceptor` at all: answer the `ClientHello` with bytes
    /// that are not a TLS record.
    RawGarbage,
}

/// Everything the double saw, which is what a case asserts the client
/// did.
#[derive(Debug, Clone, Default)]
struct Observed {
    /// Connections accepted, whether or not they handshook.
    connections: usize,
    /// Application bytes read across every connection. Zero is what
    /// "the double observes no request byte" means.
    request_bytes: usize,
    /// Complete request frames read, in order.
    requests: Vec<Vec<u8>>,
    /// DER of each connection's client leaf, in order.
    peer_leaves: Vec<Vec<u8>>,
    /// Application bytes that arrived *after* a connection's one
    /// request frame.
    trailing_request_bytes: usize,
    /// Whether a connection's stream ended after its one request frame.
    ended_after_one_request: bool,
    /// Handshakes the double itself could not complete.
    handshake_failures: usize,
}

/// A listener bound in a `tempfile::tempdir()` and driven by this
/// harness.
struct Double {
    observed: Arc<StdMutex<Observed>>,
    /// Connections the double has finished with. The client returns as
    /// soon as it has read its answer, which is before the double has
    /// seen the `close_notify` that follows, so anything asserted about
    /// how a connection *ended* waits on this rather than racing it.
    completed: watch::Receiver<usize>,
    task: JoinHandle<()>,
}

impl Drop for Double {
    fn drop(&mut self) {
        // The double outlives no test: whichever connection it is
        // parked on, the harness owns the handle and ends the task
        // here rather than leaving it detached.
        self.task.abort();
    }
}

impl Double {
    fn start(socket_path: &Path, script: Script) -> Self {
        let listener = UnixListener::bind(socket_path).expect("bind the double's socket");
        let observed = Arc::new(StdMutex::new(Observed::default()));
        let (progress, completed) = watch::channel(0);
        let task = tokio::spawn(run_double(
            listener,
            script,
            Arc::clone(&observed),
            progress,
        ));
        Self {
            observed,
            completed,
            task,
        }
    }

    fn observed(&self) -> Observed {
        self.observed
            .lock()
            .expect("the observation mutex is only held to record and read")
            .clone()
    }

    /// Waits until the double has finished with `count` connections.
    async fn settled(&self, count: usize) {
        let mut completed = self.completed.clone();
        while *completed.borrow_and_update() < count {
            completed
                .changed()
                .await
                .expect("the double outlives the assertion");
        }
    }
}

async fn run_double(
    listener: UnixListener,
    script: Script,
    observed: Arc<StdMutex<Observed>>,
    progress: watch::Sender<usize>,
) {
    // Held so a stalled peer stays a stalled peer: dropping the stream
    // would close it and turn the case into a disappearance.
    let mut stalled = Vec::new();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        record(&observed, |seen| seen.connections += 1);
        match &script {
            Script::Tls { acceptor, reply } => {
                serve_tls(acceptor.clone(), stream, reply.clone(), &observed).await;
            }
            Script::RawStall => stalled.push(stream),
            Script::RawGarbage => serve_garbage(stream).await,
        }
        progress.send_modify(|finished| *finished += 1);
    }
}

async fn serve_tls(
    acceptor: TlsAcceptor,
    stream: UnixStream,
    reply: Reply,
    observed: &Arc<StdMutex<Observed>>,
) {
    let Ok(mut tls) = acceptor.accept(stream).await else {
        record(observed, |seen| seen.handshake_failures += 1);
        return;
    };
    let leaf = {
        let (_, session) = tls.get_ref();
        session
            .peer_certificates()
            .and_then(<[CertificateDer<'_>]>::first)
            .map(|leaf| leaf.as_ref().to_vec())
    };
    if let Some(leaf) = leaf {
        record(observed, |seen| seen.peer_leaves.push(leaf));
    }

    let Some(request) = read_request_frame(&mut tls, observed).await else {
        return;
    };
    record(observed, |seen| seen.requests.push(request));

    if !reply.bytes.is_empty() {
        if tls.write_all(&reply.bytes).await.is_err() {
            return;
        }
        if tls.flush().await.is_err() {
            return;
        }
    }
    if !reply.shutdown {
        // Dropping without `shutdown()` is the whole point of the
        // cases that ask for it: the client must see an
        // `UnexpectedEof` and not an orderly end.
        return;
    }
    let _ = tls.shutdown().await;

    // Whatever else the client had to say on this connection. A client
    // that honours one-request-per-connection says nothing.
    let mut extra = Vec::new();
    if tls.read_to_end(&mut extra).await.is_ok() {
        record(observed, |seen| {
            seen.trailing_request_bytes += extra.len();
            seen.ended_after_one_request = true;
        });
    }
}

async fn serve_garbage(mut stream: UnixStream) {
    let mut buffer = [0_u8; 512];
    let _ = stream.read(&mut buffer).await;
    let _ = stream.write_all(NOT_A_TLS_RECORD).await;
    let _ = stream.flush().await;
}

fn record(observed: &Arc<StdMutex<Observed>>, edit: impl FnOnce(&mut Observed)) {
    let mut seen = observed
        .lock()
        .expect("the observation mutex is only held to record and read");
    edit(&mut seen);
}

async fn read_request_frame<S>(
    stream: &mut S,
    observed: &Arc<StdMutex<Observed>>,
) -> Option<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut prefix = [0_u8; frame::REQUEST_PREFIX_BYTES];
    read_exactly(stream, &mut prefix, observed).await?;
    let payload_length = usize::try_from(frame::declared_payload_length(prefix)).ok()?;
    let name_length = usize::from(frame::declared_name_length(prefix));
    let mut rest = vec![0_u8; name_length + payload_length];
    read_exactly(stream, &mut rest, observed).await?;
    let mut whole = prefix.to_vec();
    whole.extend_from_slice(&rest);
    Some(whole)
}

async fn read_exactly<S>(
    stream: &mut S,
    buffer: &mut [u8],
    observed: &Arc<StdMutex<Observed>>,
) -> Option<()>
where
    S: AsyncRead + Unpin,
{
    let mut received = 0;
    while received < buffer.len() {
        let read = stream.read(&mut buffer[received..]).await.ok()?;
        if read == 0 {
            return None;
        }
        received += read;
        record(observed, |seen| seen.request_bytes += read);
    }
    Some(())
}

// ---------------------------------------------------------------------
// The deployment every case is built from
// ---------------------------------------------------------------------

/// One CA, one pin file, one registrar client pair on disk, and a socket
/// path — all under one `tempfile::tempdir()`.
struct Deployment {
    pki: Pki,
    certificate_path: PathBuf,
    key_path: PathBuf,
}

impl Deployment {
    fn new() -> Self {
        crate::tls::install_crypto_provider();
        let pki = Pki::new();
        let certificate_path = pki.path("registrar-client.crt");
        let key_path = pki.path("registrar-client.key");
        write_leaf_material(
            &pki.ca,
            vec![dns_san(&registrar_client_name())],
            &certificate_path,
            &key_path,
            true,
        );
        Self {
            pki,
            certificate_path,
            key_path,
        }
    }

    fn socket_path(&self) -> PathBuf {
        self.pki.path("registrar.sock")
    }

    /// Replaces the deployment's client pair with one whose `notAfter`
    /// is years in the past, leaving every other property intact: the
    /// same issuer, the same SAN, and a key that is the leaf's. So a
    /// case using it isolates the lapse and nothing else.
    fn write_expired_client_pair(&self) {
        let (certificate, key) = issue_leaf_within(
            &self.pki.ca,
            vec![dns_san(&registrar_client_name())],
            (2020, 1, 1),
            (2021, 1, 1),
        );
        let mut pem = certificate.pem();
        pem.push_str(&self.pki.ca.pem());
        std::fs::write(&self.certificate_path, pem).expect("write the expired leaf chain");
        std::fs::write(&self.key_path, key.serialize_pem()).expect("write the expired leaf key");
    }

    /// A client wired to this deployment, constructed from paths under
    /// the temporary directory and from nothing else.
    fn client(&self) -> RegistrarEndpointClient {
        RegistrarEndpointClient::new(
            self.socket_path(),
            self.pki.pin_file_path(),
            &self.certificate_path,
            &self.key_path,
            endpoint_name(),
        )
    }

    /// An acceptor presenting a leaf carrying `san`, issued by `issuer`
    /// and chained to it, and requiring a client certificate this
    /// deployment's CA issued.
    fn acceptor(&self, issuer: &TestCa, san: &str) -> TlsAcceptor {
        self.acceptor_of(issuer, issue_leaf(issuer, vec![dns_san(san)]))
    }

    /// The same acceptor over a leaf whose `notAfter` is years in the
    /// past, chained to the pinned CA and carrying the expected SAN. So
    /// a case using it isolates the endpoint leaf's lapse and nothing
    /// else: every other pin rule still passes.
    fn expired_acceptor(&self) -> TlsAcceptor {
        self.acceptor_of(
            &self.pki.ca,
            issue_leaf_within(
                &self.pki.ca,
                vec![dns_san(&endpoint_name())],
                (2020, 1, 1),
                (2021, 1, 1),
            ),
        )
    }

    fn acceptor_of(
        &self,
        issuer: &TestCa,
        pair: (rcgen::Certificate, rcgen::KeyPair),
    ) -> TlsAcceptor {
        let (certificate, key) = pair;
        let chain = vec![
            CertificateDer::from(certificate.der().to_vec()),
            CertificateDer::from(issuer.der().to_vec()),
        ];
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.pki.ca.der().to_vec()))
            .expect("the deployment CA is a usable anchor");
        crate::tls::install_crypto_provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(
                rustls::crypto::CryptoProvider::get_default()
                    .expect("the process-default CryptoProvider is installed"),
            ),
        )
        .build()
        .expect("a client verifier over the deployment CA");
        let config = ServerConfig::builder_with_provider(Arc::clone(
            rustls::crypto::CryptoProvider::get_default()
                .expect("the process-default CryptoProvider is installed"),
        ))
        .with_safe_default_protocol_versions()
        .expect("the process-default provider supports the default protocol versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key_der(&key))
        .expect("the double's own server material");
        TlsAcceptor::from(Arc::new(config))
    }

    /// The conforming double: the pinned CA, the expected endpoint SAN.
    fn double(&self, reply: Reply) -> Double {
        self.double_presenting(&self.pki.ca, &endpoint_name(), reply)
    }

    fn double_presenting(&self, issuer: &TestCa, san: &str, reply: Reply) -> Double {
        Double::start(
            &self.socket_path(),
            Script::Tls {
                acceptor: self.acceptor(issuer, san),
                reply,
            },
        )
    }

    /// The conforming double presenting an already-expired leaf.
    fn expired_double(&self, reply: Reply) -> Double {
        Double::start(
            &self.socket_path(),
            Script::Tls {
                acceptor: self.expired_acceptor(),
                reply,
            },
        )
    }

    fn raw_double(&self, script: Script) -> Double {
        Double::start(&self.socket_path(), script)
    }
}

// ---------------------------------------------------------------------
// Payload and frame helpers
// ---------------------------------------------------------------------

fn response_frame(payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).expect("a test payload shorter than 4 GiB");
    let mut frame = length.to_be_bytes().to_vec();
    frame.extend_from_slice(payload);
    frame
}

/// A response prefix declaring `declared` bytes and nothing behind it.
fn response_prefix(declared: u32) -> Vec<u8> {
    declared.to_be_bytes().to_vec()
}

/// A fixture payload with one edit applied, so a case hand-writes only
/// the deviation it is about.
fn payload_with(
    base: &[u8],
    edit: impl FnOnce(&mut serde_json::Map<String, serde_json::Value>),
) -> Vec<u8> {
    let mut members = serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(base)
        .expect("every fixture is a JSON object");
    edit(&mut members);
    serde_json::to_vec(&members).expect("a JSON object re-encodes")
}

fn register_request() -> protocol::RegisterRequest {
    protocol::RegisterRequest {
        protocol_version: protocol::ProtocolVersion::current(),
        service_name: "api".to_string(),
        delivery_mode: protocol::WireDeliveryMode::RemoteBootstrap,
        host: "node".to_string(),
        instance: Some(7),
        spec: protocol::WireServiceSpec {
            component: "api".to_string(),
            service_name: "api".to_string(),
            reload: "opaque reload".to_string(),
            cert_group: None,
        },
        wrap_ttl: 60,
        idempotency_key: "opaque-key".to_string(),
        target_paths: protocol::WireTargetPaths {
            agent_config_path: Some("/etc/api/agent.toml".to_string()),
            role_id_path: Some("/var/lib/api/secrets/role_id".to_string()),
            secret_id_path: Some("/var/lib/api/secrets/secret_id".to_string()),
            eab_file_path: Some("/var/lib/api/secrets/eab.json".to_string()),
            profile_cert_path: Some("/var/lib/api/certs/api.crt".to_string()),
            profile_key_path: Some("/var/lib/api/certs/api.key".to_string()),
            ca_bundle_path: Some("/var/lib/api/certs/ca-bundle.pem".to_string()),
        },
    }
}

fn deregister_request() -> protocol::DeregisterRequest {
    protocol::DeregisterRequest {
        protocol_version: protocol::ProtocolVersion::current(),
        service_name: "api".to_string(),
        host: "node".to_string(),
        instance: Some(7),
        idempotency_key: "opaque-key".to_string(),
    }
}

fn mint_success(reply: MintReply) -> protocol::MintResponse {
    match reply {
        MintReply::Success(response) => response,
        MintReply::Refused(refusal) => panic!("expected the success arm, saw {refusal:?}"),
    }
}

fn mint_refusal(reply: MintReply) -> protocol::RefusalResponse {
    match reply {
        MintReply::Refused(refusal) => refusal,
        MintReply::Success(response) => panic!("expected the refusal arm, saw {response:?}"),
    }
}

/// The `rustls::Error` `tokio_rustls` wrapped in an `io::Error`, which
/// is what selects between the two handshake variants.
fn recovered(err: &io::Error) -> Option<&rustls::Error> {
    err.get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
}

// ---------------------------------------------------------------------
// Round trip
// ---------------------------------------------------------------------

#[tokio::test]
async fn a_mint_returns_the_success_shape_the_double_encoded() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));

    let reply = deployment
        .client()
        .mint(register_request())
        .await
        .expect("the exchange completes");

    let response = mint_success(reply);
    assert_eq!(response.request_id, "request-0001");
    assert_eq!(response.registration_id, "registration-1");
    assert_eq!(response.outcome, protocol::MintWireOutcome::FirstMint);
    assert_eq!(response.material.role_id, "role-id");

    // The client decodes the artifact member out of its base64 wire form
    // into the `bootstrap.json` bytes a caller relays.
    let artifact: serde_json::Value = serde_json::from_slice(
        response
            .material
            .bootstrap_artifact()
            .expect("the remote-bootstrap fixture carries an artifact"),
    )
    .expect("the relayed bytes are the artifact JSON");
    assert_eq!(artifact["schema_version"], 5);
    assert_eq!(artifact["secret_id_path"], "/var/lib/api/secrets/secret_id");
    assert_eq!(artifact["wrap_token"], "wrapped-secret");

    let seen = double.observed();
    assert_eq!(seen.connections, 1);
    assert_eq!(seen.requests.len(), 1);

    // The request it sent carries the seven target paths.
    let sent = String::from_utf8_lossy(seen.requests.first().expect("one request"));
    for member in [
        "agent_config_path",
        "role_id_path",
        "secret_id_path",
        "eab_file_path",
        "profile_cert_path",
        "profile_key_path",
        "ca_bundle_path",
    ] {
        assert!(
            sent.contains(&format!("\"{member}\":\"/")),
            "{member} is sent"
        );
    }
}

#[tokio::test]
async fn a_deregister_returns_the_success_shape_the_double_encoded() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(DEREGISTER_SUCCESS)));

    let reply = deployment
        .client()
        .deregister(deregister_request())
        .await
        .expect("the exchange completes");

    let response = match reply {
        DeregisterReply::Success(response) => response,
        DeregisterReply::Refused(refusal) => panic!("expected the success arm, saw {refusal:?}"),
    };
    assert_eq!(response.request_id, "request-0001");
    assert_eq!(
        response.outcome,
        protocol::DeregisterWireOutcome::AlreadyAbsent
    );
    assert_eq!(double.observed().requests.len(), 1);
}

#[tokio::test]
async fn an_observe_returns_the_success_shape_the_double_encoded() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(OBSERVE_SUCCESS)));

    let reply = deployment
        .client()
        .observe()
        .await
        .expect("the exchange completes");

    let response = match reply {
        ObserveReply::Success(response) => response,
        ObserveReply::Refused(refusal) => panic!("expected the success arm, saw {refusal:?}"),
    };
    assert_eq!(
        response,
        protocol::decode_observe_response(OBSERVE_SUCCESS).expect("the fixture decodes")
    );

    // The one frame the client wrote is an observe frame carrying the
    // version and nothing else.
    double.settled(1).await;
    let expected = frame::encode_request_frame(Operation::Observe, br#"{"protocol_version":1}"#)
        .expect("the request frames");
    assert_eq!(double.observed().requests, vec![expected]);
}

#[tokio::test]
async fn an_observe_refusal_is_a_successful_exchange() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(REFUSAL_PERMANENT)));

    let reply = deployment
        .client()
        .observe()
        .await
        .expect("a refusal is not an exchange failure");

    let refusal = match reply {
        ObserveReply::Refused(refusal) => refusal,
        ObserveReply::Success(response) => panic!("expected the refusal arm, saw {response:?}"),
    };
    assert_eq!(refusal.class, protocol::RefusalClass::Permanent);
    assert_eq!(
        double.observed().connections,
        1,
        "the client retried a refusal"
    );
}

#[tokio::test]
async fn an_older_daemons_unrecognized_operation_answer_is_a_codec_failure() {
    let deployment = Deployment::new();
    let _double = deployment.double(answered(response_frame(
        crate::registrar::endpoint::refusal::UNRECOGNIZED_OPERATION_RESPONSE,
    )));

    let err = deployment
        .client()
        .observe()
        .await
        .expect_err("the fixed marker is not a protocol payload");

    assert!(
        matches!(err, ExchangeError::Codec { .. }),
        "expected a codec failure, saw {err:?}"
    );
}

#[tokio::test]
async fn exactly_one_request_and_one_response_cross_a_connection() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));

    deployment
        .client()
        .mint(register_request())
        .await
        .expect("the exchange completes");

    double.settled(1).await;
    let seen = double.observed();
    assert_eq!(seen.connections, 1, "the client dialed more than once");
    assert_eq!(seen.requests.len(), 1, "the client wrote a second request");
    assert_eq!(
        seen.trailing_request_bytes, 0,
        "the client wrote something after its one request"
    );
    assert!(
        seen.ended_after_one_request,
        "the client left the connection open after the exchange"
    );

    // The one frame the double read is exactly the one the envelope
    // writer composes for this request.
    let payload = protocol::encode_request(&protocol::Request::Register(register_request()))
        .expect("the request encodes");
    let expected =
        frame::encode_request_frame(Operation::Mint, &payload).expect("the request frames");
    assert_eq!(seen.requests.first(), Some(&expected));
}

// ---------------------------------------------------------------------
// Everything that fails before a byte reaches the socket
// ---------------------------------------------------------------------

#[tokio::test]
async fn a_missing_client_certificate_fails_before_the_dial() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    let client = RegistrarEndpointClient::new(
        deployment.socket_path(),
        deployment.pki.pin_file_path(),
        deployment.pki.path("absent.crt"),
        &deployment.key_path,
        endpoint_name(),
    );

    let err = client
        .mint(register_request())
        .await
        .expect_err("a certificate that is not there cannot be presented");

    assert!(
        matches!(
            err,
            ExchangeError::Material {
                source: ClientMaterialError::MissingCertificate { .. }
            }
        ),
        "{err:?}"
    );
    assert_eq!(double.observed().connections, 0);
}

#[tokio::test]
async fn a_missing_client_key_fails_before_the_dial() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    let client = RegistrarEndpointClient::new(
        deployment.socket_path(),
        deployment.pki.pin_file_path(),
        &deployment.certificate_path,
        deployment.pki.path("absent.key"),
        endpoint_name(),
    );

    let err = client
        .mint(register_request())
        .await
        .expect_err("a key that is not there cannot sign");

    assert!(
        matches!(
            err,
            ExchangeError::Material {
                source: ClientMaterialError::MissingKey { .. }
            }
        ),
        "{err:?}"
    );
    assert_eq!(double.observed().connections, 0);
}

/// An expired registrar client leaf is the typed lapse, reported before
/// the socket is opened.
///
/// The listener is the ordinary conforming double, and it is here for
/// one assertion: it counts every connection it accepts, so
/// `connections == 0` is the proof that no dial was attempted rather
/// than an inference from the variant that came back.
#[tokio::test]
async fn an_expired_client_leaf_is_the_typed_lapse_before_any_dial() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    deployment.write_expired_client_pair();

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a lapsed leaf authenticates nothing");

    assert!(
        matches!(
            err,
            ExchangeError::CertificateLapsed {
                leaf: SurfaceLeaf::RegistrarClient
            }
        ),
        "{err:?}"
    );
    let rendered = err.to_string();
    assert!(
        rendered.contains("registrar_client"),
        "the diagnostic names the local role that lapsed: {rendered}"
    );
    assert!(
        rendered.contains("no retry can repair it"),
        "the diagnostic says the error is not retryable: {rendered}"
    );
    assert!(
        rendered.contains("certificate maintenance"),
        "the diagnostic directs the operator at renewal: {rendered}"
    );
    assert_eq!(
        double.observed().connections,
        0,
        "the listener saw no connection attempt"
    );
}

/// The precedence the call sequence implies, asserted end to end.
///
/// A lapsed client leaf is reported even when the daemon is not there at
/// all, and a valid one over the same absent daemon is reported as the
/// connect failure. So the lapse is not merely returned first by
/// accident of ordering — it is returned instead of the failure a caller
/// would otherwise retry.
#[tokio::test]
async fn a_lapsed_client_leaf_outranks_an_unavailable_daemon() {
    let deployment = Deployment::new();

    let unavailable = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("nothing is listening on the socket");
    assert!(
        matches!(unavailable, ExchangeError::Connect { .. }),
        "valid material reaches the connect step: {unavailable:?}"
    );

    deployment.write_expired_client_pair();
    let lapsed = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a lapsed leaf authenticates nothing");
    assert!(
        matches!(
            lapsed,
            ExchangeError::CertificateLapsed {
                leaf: SurfaceLeaf::RegistrarClient
            }
        ),
        "the lapse is reported ahead of the same connect failure: {lapsed:?}"
    );
}

/// The lapse boundary is `notAfter` itself, to the instant.
///
/// Asserted against the predicate directly, because the two sides of the
/// boundary are a nanosecond apart and no dial can be timed that
/// finely. It is the same boundary `remaining_seconds` reports on the
/// wire — `0` and not yet lapsed at `notAfter`, lapsed from the first
/// instant after it — so a comparison that truncated to whole seconds
/// would keep this client dialling for up to a second after the endpoint
/// had already published the leaf as expired.
#[test]
fn the_lapse_boundary_is_not_after_itself() {
    // `issue_leaf_within` takes whole days, so the leaf below expires at
    // 2021-01-01T00:00:00Z, which is this instant.
    let not_after = OffsetDateTime::from_unix_timestamp(1_609_459_200)
        .expect("2021-01-01T00:00:00Z is a representable instant");
    let ca = valid_ca();
    let (certificate, _) = issue_leaf_within(
        &ca,
        vec![dns_san(&registrar_client_name())],
        (2020, 1, 1),
        (2021, 1, 1),
    );
    let chain = vec![CertificateDer::from(certificate.der().to_vec())];

    assert!(
        !client_leaf_has_lapsed(&chain, not_after),
        "at `notAfter` the leaf is still valid"
    );
    assert!(
        client_leaf_has_lapsed(&chain, not_after + time::Duration::nanoseconds(1)),
        "one nanosecond later it has lapsed"
    );
    assert!(
        !client_leaf_has_lapsed(&chain, not_after - time::Duration::nanoseconds(1)),
        "one nanosecond earlier it has not"
    );
    assert!(
        !client_leaf_has_lapsed(&[], not_after),
        "an empty chain claims no lifetime"
    );
}

/// The boundary is `notAfter` itself: a leaf still inside its window
/// dials, and the check does not reject a certificate merely because its
/// window is narrow.
#[tokio::test]
async fn a_leaf_inside_its_window_is_not_reported_as_lapsed() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));

    let reply = deployment
        .client()
        .mint(register_request())
        .await
        .expect("a live leaf completes the exchange");
    assert!(matches!(reply, MintReply::Success(_)));
    assert_eq!(double.observed().connections, 1);
}

/// A certificate file whose leaf will not parse keeps the fault it has.
///
/// The lapse check reads the leaf, so it is the one place that could
/// turn an unparseable file into a claim about a lifetime. It does not:
/// the unusable-material variant, which names the real fault, still
/// wins.
#[tokio::test]
async fn an_unparseable_leaf_is_not_reported_as_lapsed() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    std::fs::write(
        &deployment.certificate_path,
        "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n",
    )
    .expect("write a PEM block that is not an X.509 certificate");

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a certificate that is not X.509 cannot be presented");

    assert!(
        matches!(err, ExchangeError::Material { .. }),
        "the unparseable leaf keeps its material variant: {err:?}"
    );
    assert!(
        !matches!(err, ExchangeError::CertificateLapsed { .. }),
        "a file that will not parse is not a claim about a lifetime: {err:?}"
    );
    assert_eq!(double.observed().connections, 0);
}

#[tokio::test]
async fn a_certificate_that_is_not_pem_fails_before_the_dial() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    std::fs::write(&deployment.certificate_path, b"these bytes are not PEM\n")
        .expect("write the malformed certificate");

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("bytes that are not PEM carry no certificate");

    assert!(
        matches!(
            err,
            ExchangeError::Material {
                source: ClientMaterialError::NoCertificate { .. }
            }
        ),
        "{err:?}"
    );
    assert_eq!(double.observed().connections, 0);
}

#[tokio::test]
async fn a_malformed_block_behind_a_valid_leaf_fails_before_the_dial() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    // The file opens with the leaf the client would otherwise dial
    // with, so nothing here is missing: a load that skipped the block
    // it could not parse would authenticate with that leaf and report
    // no fault at all.
    let mut bytes = std::fs::read(&deployment.certificate_path).expect("read the good leaf");
    bytes.extend_from_slice(
        b"-----BEGIN CERTIFICATE-----\nthis is not base64 at all !!!\n-----END CERTIFICATE-----\n",
    );
    std::fs::write(&deployment.certificate_path, &bytes).expect("write the mixed chain");

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a block the parser refuses is a fault in the file");

    assert!(
        matches!(
            err,
            ExchangeError::Material {
                source: ClientMaterialError::MalformedCertificate { .. }
            }
        ),
        "{err:?}"
    );
    assert_eq!(
        double.observed().connections,
        0,
        "a chain with a refused block reached the socket"
    );
}

#[tokio::test]
async fn a_key_that_is_not_a_private_key_fails_before_the_dial() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    std::fs::write(&deployment.key_path, b"these bytes are not a private key\n")
        .expect("write the malformed key");

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("bytes that are not PEM carry no key");

    assert!(
        matches!(
            err,
            ExchangeError::Material {
                source: ClientMaterialError::NoPrivateKey { .. }
            }
        ),
        "{err:?}"
    );
    assert_eq!(double.observed().connections, 0);
}

#[tokio::test]
async fn a_pem_key_rustls_will_not_load_fails_before_the_dial() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    // Well-formed PEM framing around base64 that is not a key: the
    // parse succeeds and `rustls` refuses the result.
    std::fs::write(
        &deployment.key_path,
        "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5IGF0IGFsbA==\n-----END PRIVATE KEY-----\n",
    )
    .expect("write the unusable key");

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("rustls refuses a key it cannot load");

    assert!(
        matches!(
            err,
            ExchangeError::Material {
                source: ClientMaterialError::Unusable { .. }
            }
        ),
        "{err:?}"
    );
    assert_eq!(double.observed().connections, 0);
}

// ---------------------------------------------------------------------
// The per-dial reload contract
// ---------------------------------------------------------------------

/// A reader that lands between the writer's two renames sees a
/// certificate and a key that are not each other's, and re-reads until
/// it finds a pair that is — it never presents the mismatch.
///
/// The torn state is published from inside the retry's own wait, so the
/// case is deterministic and costs no wall-clock time: nothing sleeps,
/// and the pair is repaired at exactly the point the reader is about to
/// look again.
#[test]
fn a_reader_between_the_two_renames_retries_until_the_pair_matches() {
    let deployment = Deployment::new();

    // The state the *first* rename leaves: the new certificate beside
    // the old key.
    let renewed_cert = deployment.pki.path("renewed.crt");
    let renewed_key = deployment.pki.path("renewed.key");
    write_leaf_material(
        &deployment.pki.ca,
        vec![dns_san(&registrar_client_name())],
        &renewed_cert,
        &renewed_key,
        true,
    );
    std::fs::copy(&renewed_cert, &deployment.certificate_path).expect("the first rename");

    let waits = StdMutex::new(Vec::new());
    let (chain, key) = super::load_matching_client_material(
        &deployment.certificate_path,
        &deployment.key_path,
        |delay| {
            waits.lock().expect("not poisoned").push(delay);
            // The second rename, landing while the reader waits.
            std::fs::copy(&renewed_key, &deployment.key_path).expect("the second rename");
        },
    )
    .expect("the reader finds the matching pair");

    assert_eq!(
        waits.into_inner().expect("not poisoned"),
        vec![Duration::from_millis(50)],
        "one mismatch costs one wait, and the next read finds the pair"
    );
    assert!(
        super::client_pair_matches(&chain, &key),
        "the loader never returns a pair it knows is mismatched"
    );
    assert_eq!(
        chain.first().map(|leaf| leaf.as_ref().to_vec()),
        Some(
            rustls_pemfile::certs(&mut std::io::BufReader::new(
                std::fs::read(&renewed_cert)
                    .expect("read the renewed leaf")
                    .as_slice()
            ))
            .next()
            .expect("one certificate")
            .expect("it parses")
            .as_ref()
            .to_vec()
        ),
        "the pair it returns is the renewed one, not the pre-rename one"
    );
}

/// A pair that never matches costs exactly six reads and the five
/// documented waits, and then returns the typed mismatch rather than
/// presenting anything.
#[test]
fn a_permanent_mismatch_reads_six_times_and_returns_the_typed_error() {
    let deployment = Deployment::new();
    // A key from a different leaf, and nothing repairs it.
    let (_certificate, key) =
        issue_leaf(&deployment.pki.ca, vec![dns_san(&registrar_client_name())]);
    std::fs::write(&deployment.key_path, key.serialize_pem()).expect("write the foreign key");

    let waits = StdMutex::new(Vec::new());
    let err = super::load_matching_client_material(
        &deployment.certificate_path,
        &deployment.key_path,
        |delay| waits.lock().expect("not poisoned").push(delay),
    )
    .expect_err("a pair that never matches is never presented");

    assert!(
        matches!(err, ClientMaterialError::KeyMismatch { reads: 6, .. }),
        "{err:?}"
    );
    assert_eq!(
        waits.into_inner().expect("not poisoned"),
        vec![
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_millis(200),
            Duration::from_millis(400),
            Duration::from_millis(800),
        ],
        "five waits after the first five of six reads, and none after the sixth"
    );
}

/// The budget outlasts a slow writer: a key whose staged write and
/// flush is still under way through the first three waits, and lands
/// inside the fourth, is picked up by the read that follows it.
///
/// The old schedule had given up after 15 ms, long before a key that
/// takes tens of milliseconds to flush is renamed into place.
#[test]
fn a_key_published_inside_the_fourth_wait_is_picked_up() {
    let deployment = Deployment::new();
    let renewed_cert = deployment.pki.path("renewed.crt");
    let renewed_key = deployment.pki.path("renewed.key");
    write_leaf_material(
        &deployment.pki.ca,
        vec![dns_san(&registrar_client_name())],
        &renewed_cert,
        &renewed_key,
        true,
    );
    std::fs::copy(&renewed_cert, &deployment.certificate_path).expect("the first rename");

    let waits = StdMutex::new(Vec::new());
    let (chain, key) = super::load_matching_client_material(
        &deployment.certificate_path,
        &deployment.key_path,
        |delay| {
            let mut waits = waits.lock().expect("not poisoned");
            waits.push(delay);
            if waits.len() == 4 {
                std::fs::copy(&renewed_key, &deployment.key_path).expect("the second rename");
            }
        },
    )
    .expect("the fifth read finds the matching pair");

    assert_eq!(
        waits.into_inner().expect("not poisoned"),
        vec![
            Duration::from_millis(50),
            Duration::from_millis(100),
            Duration::from_millis(200),
            Duration::from_millis(400),
        ],
        "four mismatches cost four waits, and the read after the fourth finds the pair"
    );
    assert!(super::client_pair_matches(&chain, &key));
}

/// The mismatch never reaches the socket: a dial whose pair is
/// permanently torn opens no connection.
#[tokio::test]
async fn a_permanently_torn_pair_never_reaches_the_socket() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    let (_certificate, key) =
        issue_leaf(&deployment.pki.ca, vec![dns_san(&registrar_client_name())]);
    std::fs::write(&deployment.key_path, key.serialize_pem()).expect("write the foreign key");

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a torn pair is refused before the dial");

    assert!(
        matches!(
            err,
            ExchangeError::Material {
                source: ClientMaterialError::KeyMismatch { .. }
            }
        ),
        "{err:?}"
    );
    assert_eq!(double.observed().connections, 0);
}

/// The next dial rereads the pair, so a renewal that landed between two
/// requests is presented without the caller being recreated or told.
#[tokio::test]
async fn the_next_dial_presents_a_renewed_pair_without_recreating_the_caller() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    let client = deployment.client();

    client
        .mint(register_request())
        .await
        .expect("the first exchange succeeds");
    let first = double
        .observed()
        .peer_leaves
        .first()
        .cloned()
        .expect("the double saw the first client leaf");

    // A renewal replaces the pair under the same paths, exactly as the
    // publication does.
    write_leaf_material(
        &deployment.pki.ca,
        vec![dns_san(&registrar_client_name())],
        &deployment.certificate_path,
        &deployment.key_path,
        true,
    );

    client
        .mint(register_request())
        .await
        .expect("the second exchange succeeds over the renewed pair");
    let second = double
        .observed()
        .peer_leaves
        .get(1)
        .cloned()
        .expect("the double saw a second client leaf");

    assert_ne!(
        first, second,
        "the same client presented the renewed leaf on its next dial"
    );
}

#[tokio::test]
async fn a_request_over_the_frame_bound_is_refused_locally() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    let mut request = register_request();
    request.idempotency_key = "k".repeat(endpoint::MAX_FRAME_PAYLOAD_BYTES + 1);

    let err = deployment
        .client()
        .mint(request)
        .await
        .expect_err("the envelope will not carry it");

    let ExchangeError::RequestTooLarge { source } = err else {
        panic!("expected the local frame refusal, saw {err:?}");
    };
    assert_eq!(source.limit, endpoint::MAX_FRAME_PAYLOAD_BYTES);
    assert!(source.length > endpoint::MAX_FRAME_PAYLOAD_BYTES);
    assert_eq!(
        double.observed().connections,
        0,
        "the client dialed for a request it had already refused"
    );
}

#[tokio::test]
async fn a_missing_pin_file_is_a_typed_refusal() {
    let deployment = Deployment::new();
    let client = RegistrarEndpointClient::new(
        deployment.socket_path(),
        deployment.pki.path("absent-pins.sha256"),
        &deployment.certificate_path,
        &deployment.key_path,
        endpoint_name(),
    );

    let err = client
        .mint(register_request())
        .await
        .expect_err("there is no trust decision to make");

    assert!(
        matches!(
            err,
            ExchangeError::Pin {
                source: EndpointPinError::Missing { .. }
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_malformed_pin_file_is_a_typed_refusal() {
    let deployment = Deployment::new();
    let pin_file = deployment.pki.path("malformed-pins.sha256");
    std::fs::write(&pin_file, "not-a-digest\n").expect("write the malformed pin file");
    let client = RegistrarEndpointClient::new(
        deployment.socket_path(),
        pin_file,
        &deployment.certificate_path,
        &deployment.key_path,
        endpoint_name(),
    );

    let err = client
        .mint(register_request())
        .await
        .expect_err("a malformed pin file is not partially accepted");

    assert!(
        matches!(
            err,
            ExchangeError::Pin {
                source: EndpointPinError::Content { .. }
            }
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn an_expected_name_that_is_not_a_dns_name_is_a_typed_refusal() {
    let deployment = Deployment::new();
    let client = RegistrarEndpointClient::new(
        deployment.socket_path(),
        deployment.pki.pin_file_path(),
        &deployment.certificate_path,
        &deployment.key_path,
        "not a dns name",
    );

    let err = client
        .mint(register_request())
        .await
        .expect_err("there is no name to pin against");

    assert!(
        matches!(
            err,
            ExchangeError::Pin {
                source: EndpointPinError::InvalidEndpointName { .. }
            }
        ),
        "{err:?}"
    );
}

// ---------------------------------------------------------------------
// Connect and handshake
// ---------------------------------------------------------------------

#[tokio::test]
async fn a_socket_nothing_listens_on_produces_the_connect_variant() {
    let deployment = Deployment::new();
    let started = tokio::time::Instant::now();

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("nothing is listening");

    assert!(matches!(err, ExchangeError::Connect { .. }), "{err:?}");
    assert!(
        started.elapsed() < CONNECT_TIMEOUT,
        "a refused connect must not wait out the connect timeout"
    );
}

#[tokio::test(start_paused = true)]
async fn the_connect_timeout_wraps_the_dial() {
    // A stalled `AF_UNIX` `connect(2)` is not portably constructible: a
    // missing path fails immediately with `ENOENT`, and a live
    // listener's backlog cannot be filled deterministically across
    // Linux and macOS. The wrapper itself is what this asserts, driven
    // over a future that never resolves.
    let dir = tempfile::tempdir().expect("tempdir");
    let socket = dir.path().join("registrar.sock");
    let started = tokio::time::Instant::now();

    let err = connect_within(
        &socket,
        std::future::pending::<io::Result<UnixStream>>(),
        CONNECT_TIMEOUT,
    )
    .await
    .expect_err("a dial that never resolves must elapse");

    let ExchangeError::ConnectTimeout { timeout, .. } = err else {
        panic!("expected the connect timeout, saw {err:?}");
    };
    assert_eq!(timeout, CONNECT_TIMEOUT);
    assert!(started.elapsed() >= CONNECT_TIMEOUT);
}

#[tokio::test]
async fn a_server_chaining_to_an_unpinned_anchor_is_refused_by_the_pin() {
    let deployment = Deployment::new();
    let stranger = valid_ca();
    let double = deployment.double_presenting(
        &stranger,
        &endpoint_name(),
        answered(response_frame(MINT_SUCCESS)),
    );

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("the anchor is not pinned");

    let ExchangeError::PinRefused {
        expected_name,
        source,
    } = err
    else {
        panic!("expected the pin refusal, saw {err:?}");
    };
    assert_eq!(expected_name, endpoint_name());
    assert!(
        matches!(source, rustls::Error::InvalidCertificate(_)),
        "{source:?}"
    );
    assert_eq!(
        double.observed().request_bytes,
        0,
        "a request byte was written to an unpinned server"
    );
}

#[tokio::test]
async fn a_server_carrying_the_wrong_san_is_refused_by_the_pin() {
    let deployment = Deployment::new();
    let double = deployment.double_presenting(
        &deployment.pki.ca,
        "somewhere.else.example.internal",
        answered(response_frame(MINT_SUCCESS)),
    );

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("the SAN is not the expected one");

    let ExchangeError::PinRefused {
        expected_name,
        source,
    } = err
    else {
        panic!("expected the pin refusal, saw {err:?}");
    };
    assert_eq!(
        expected_name,
        endpoint_name(),
        "the variant names the expected SAN, which the client owns"
    );
    assert!(
        matches!(source, rustls::Error::InvalidCertificate(_)),
        "{source:?}"
    );
    assert_eq!(
        double.observed().request_bytes,
        0,
        "a request byte was written to a server carrying the wrong name"
    );
}

#[tokio::test]
async fn bytes_that_are_not_a_tls_record_produce_the_generic_handshake_variant() {
    let deployment = Deployment::new();
    let _double = deployment.raw_double(Script::RawGarbage);

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("the peer does not speak TLS");

    let ExchangeError::Handshake { source } = err else {
        panic!("expected the generic handshake failure, saw {err:?}");
    };
    // The two handshake variants are selected by the recovery, not by
    // which test wrote them.
    assert!(
        !matches!(
            recovered(&source),
            Some(rustls::Error::InvalidCertificate(_))
        ),
        "{source:?}"
    );
}

#[test]
fn a_signature_failure_after_the_pin_passed_is_not_a_pin_refusal() {
    let deployment = Deployment::new();
    // `rustls` checks the peer's `CertificateVerify` signature after
    // the verifier has already accepted the chain, and reports a bad
    // one as `InvalidCertificate(BadSignature)`. The pin made no such
    // decision, so the wrapper alone must not select the pin-refusal
    // variant — and this case is not reachable from the double, which
    // signs correctly with the key its own leaf carries.
    let err = deployment
        .client()
        .classify_handshake(io::Error::other(rustls::Error::from(
            rustls::CertificateError::BadSignature,
        )));

    let ExchangeError::Handshake { source } = err else {
        panic!("expected the generic handshake failure, saw {err:?}");
    };
    assert!(
        matches!(
            recovered(&source),
            Some(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature
            ))
        ),
        "the recovered error is carried verbatim: {source:?}"
    );
}

#[test]
fn a_verifier_rejection_selects_the_pin_refusal_variant() {
    let deployment = Deployment::new();
    // The other half of the rule above, asserted through the same
    // seam: every rejection `endpoint_pin`'s verifier can reach is a
    // pin refusal here, whichever `CertificateError` it maps onto. The
    // one exception is the presented leaf's expiry, which the case
    // below owns.
    for rejection in [
        EndpointVerifyRejection::SanMismatch,
        EndpointVerifyRejection::AnchorMismatch,
        EndpointVerifyRejection::AnchorNotCa,
        // The pinned anchor's own lapse stays here: it is the caller's
        // pin file having gone stale, not the endpoint's leaf, and
        // renewing that leaf repairs nothing.
        EndpointVerifyRejection::AnchorExpired,
        EndpointVerifyRejection::AnchorNotYetValid,
        EndpointVerifyRejection::AnchorMalformed,
        EndpointVerifyRejection::ChainVerificationFailed,
    ] {
        let err = deployment
            .client()
            .classify_handshake(io::Error::other(rustls::Error::from(rejection)));
        let ExchangeError::PinRefused {
            expected_name,
            source,
        } = err
        else {
            panic!("expected the pin refusal for {rejection:?}, saw {err:?}");
        };
        assert_eq!(expected_name, endpoint_name());
        assert_eq!(source, rustls::Error::from(rejection));
    }
}

/// A TLS expiry verdict on the peer is the endpoint server leaf having
/// lapsed, and is neither a pin refusal nor a generic handshake failure.
///
/// Driven through `classify_handshake` rather than through a live
/// handshake on purpose. An endpoint cannot be started on expired server
/// material — startup renewal repairs it before the loader ever sees it
/// — so the only honest way to reach the verdict is to hand the
/// classifier the `rustls::Error` a verifier produces, which is exactly
/// what `tokio_rustls` would have wrapped.
///
/// Both spellings of the verdict are asserted: `rustls` documents
/// `ExpiredContext` as `Expired` with timestamps attached, and it
/// reaches the generic handshake arm rather than the pin one, so a
/// classification that recognised only the bare form would answer
/// differently for the same fault.
#[test]
fn a_tls_expiry_verdict_is_the_endpoint_server_lapse_and_not_a_handshake_failure() {
    let deployment = Deployment::new();
    let expired_at = rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(1));
    // Each verdict is named rather than rendered into the failure
    // message: a certificate value formatted into a message is what a
    // secret-in-the-log scanner reads, and the label identifies the case
    // just as precisely.
    for (spelling, verdict) in [
        (
            "the verifier's own presented-leaf rejection",
            rustls::Error::from(EndpointVerifyRejection::PresentedCertificateExpired),
        ),
        (
            "the bare rustls expiry verdict",
            rustls::Error::InvalidCertificate(rustls::CertificateError::Expired),
        ),
        (
            "the rustls expiry verdict carrying timestamps",
            rustls::Error::InvalidCertificate(rustls::CertificateError::ExpiredContext {
                time: rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(2)),
                not_after: expired_at,
            }),
        ),
    ] {
        let err = deployment
            .client()
            .classify_handshake(io::Error::other(verdict));
        assert!(
            matches!(
                err,
                ExchangeError::CertificateLapsed {
                    leaf: SurfaceLeaf::EndpointServer
                }
            ),
            "expected the endpoint_server lapse for {spelling}"
        );
        let rendered = err.to_string();
        assert!(
            rendered.contains("endpoint_server"),
            "the diagnostic names the leaf that lapsed: {rendered}"
        );
        assert!(
            rendered.contains("certificate maintenance"),
            "the diagnostic directs the operator at renewal: {rendered}"
        );
        assert!(
            rendered.contains("rather than re-provisioning the host"),
            "the diagnostic rules host re-provisioning out rather than asking for it: {rendered}"
        );
    }
}

/// The `endpoint_server` lapse over a real handshake, which is the only
/// thing that proves the verdict is reachable at all.
///
/// The case above hands the classifier a `rustls::Error` directly, so it
/// pins the mapping but says nothing about whether a live TLS
/// verification can produce that error. This one drives a listener
/// presenting an expired leaf — chained to the pinned CA, carrying the
/// expected SAN, so the lapse is the only rule it breaks — and asserts
/// the client comes back with the typed lapse rather than the pin
/// refusal every other verdict collapses into. No endpoint is started on
/// expired material to get there: the listener is this module's double.
#[tokio::test]
async fn an_expired_endpoint_leaf_is_the_typed_lapse_over_a_real_handshake() {
    let deployment = Deployment::new();
    let double = deployment.expired_double(answered(response_frame(MINT_SUCCESS)));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("an expired endpoint leaf verifies against nothing");

    assert!(
        matches!(
            err,
            ExchangeError::CertificateLapsed {
                leaf: SurfaceLeaf::EndpointServer
            }
        ),
        "expected the endpoint_server lapse, saw {err:?}"
    );
    let rendered = err.to_string();
    assert!(
        rendered.contains("endpoint_server"),
        "the diagnostic names the leaf that lapsed: {rendered}"
    );
    assert!(
        rendered.contains("certificate maintenance"),
        "the diagnostic directs the operator at renewal: {rendered}"
    );
    let observed = double.observed();
    assert_eq!(
        observed.connections, 1,
        "the lapse is reached only once a connection got to verification"
    );
    assert_eq!(
        observed.request_bytes, 0,
        "no request byte reaches a peer whose leaf has lapsed"
    );
}

/// The lapse is distinct from every retryable connection failure, and a
/// non-expiry certificate verdict is untouched by it.
#[tokio::test]
async fn the_lapse_is_not_one_of_the_retryable_connection_failures() {
    let deployment = Deployment::new();
    // Nothing is listening, so this is the connect failure a caller may
    // sensibly retry. It must not be confused with the lapse.
    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a socket nothing listens on fails the exchange");
    assert!(
        matches!(err, ExchangeError::Connect { .. }),
        "an unavailable daemon keeps its own variant: {err:?}"
    );

    let handshake = deployment.client().classify_handshake(io::Error::other(
        rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet),
    ));
    assert!(
        matches!(handshake, ExchangeError::PinRefused { .. }),
        "a not-yet-valid verdict is not an expiry: {handshake:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_peer_that_completes_no_handshake_elapses_the_read_timeout() {
    let deployment = Deployment::new();
    let _double = deployment.raw_double(Script::RawStall);
    let started = tokio::time::Instant::now();

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a stalled peer answers nothing");

    let ExchangeError::ReadTimeout { timeout } = err else {
        panic!("expected the read timeout, saw {err:?}");
    };
    assert_eq!(timeout, READ_TIMEOUT);
    assert!(
        started.elapsed() >= READ_TIMEOUT,
        "the connect timeout fired instead of the read timeout"
    );
}

// ---------------------------------------------------------------------
// Reading the response
// ---------------------------------------------------------------------

#[tokio::test]
async fn a_clean_close_after_zero_bytes_has_its_own_variant() {
    let deployment = Deployment::new();
    let _double = deployment.double(answered(Vec::new()));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a bare close is not an answer");

    assert!(matches!(err, ExchangeError::EmptyResponse), "{err:?}");
}

#[tokio::test]
async fn a_disappearance_before_the_prefix_is_a_transport_failure() {
    let deployment = Deployment::new();
    // The same double as above, minus one `shutdown()`.
    let _double = deployment.double(abandoned(Vec::new()));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a peer that vanished answered nothing");

    let ExchangeError::Transport { phase, source } = err else {
        panic!("expected the transport variant, saw {err:?}");
    };
    assert_eq!(phase, ExchangePhase::Response);
    assert_eq!(source.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn a_short_prefix_before_a_clean_close_is_a_truncation() {
    let deployment = Deployment::new();
    let _double = deployment.double(answered(vec![0x00, 0x00]));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("two bytes are not a response prefix");

    let ExchangeError::Truncated { expected, received } = err else {
        panic!("expected the truncation variant, saw {err:?}");
    };
    assert_eq!(expected, frame::RESPONSE_PREFIX_BYTES);
    assert_eq!(received, 2);
}

#[tokio::test]
async fn a_short_payload_before_a_clean_close_is_a_truncation() {
    let deployment = Deployment::new();
    let mut truncated = response_prefix(64);
    truncated.extend_from_slice(&[b'x'; 10]);
    let _double = deployment.double(answered(truncated));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("ten bytes are not sixty-four");

    let ExchangeError::Truncated { expected, received } = err else {
        panic!("expected the truncation variant, saw {err:?}");
    };
    assert_eq!(expected, frame::RESPONSE_PREFIX_BYTES + 64);
    assert_eq!(received, frame::RESPONSE_PREFIX_BYTES + 10);
}

#[tokio::test]
async fn a_disappearance_mid_payload_is_a_transport_failure() {
    let deployment = Deployment::new();
    let mut truncated = response_prefix(64);
    truncated.extend_from_slice(&[b'x'; 10]);
    // The same double as above, minus one `shutdown()`.
    let _double = deployment.double(abandoned(truncated));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a peer that vanished mid-payload answered nothing");

    let ExchangeError::Transport { phase, source } = err else {
        panic!("expected the transport variant, saw {err:?}");
    };
    assert_eq!(phase, ExchangePhase::Response);
    assert_eq!(source.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn a_complete_response_behind_an_unclean_close_is_a_transport_failure() {
    let deployment = Deployment::new();
    // The round-trip double, minus one `shutdown()`. A complete payload
    // does not exempt a connection from the clean-close rule.
    let _double = deployment.double(abandoned(response_frame(MINT_SUCCESS)));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("the connection did not end cleanly");

    let ExchangeError::Transport { phase, source } = err else {
        panic!("expected the transport variant, saw {err:?}");
    };
    assert_eq!(phase, ExchangePhase::Response);
    assert_eq!(source.kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test]
async fn a_stray_byte_after_a_complete_response_is_refused() {
    let deployment = Deployment::new();
    let mut answer = response_frame(MINT_SUCCESS);
    answer.push(b'!');
    let _double = deployment.double(answered(answer));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("the first frame is not honoured behind trailing bytes");

    assert!(
        matches!(err, ExchangeError::TrailingBytes { observed: 1 }),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_second_frame_after_a_complete_response_is_refused() {
    let deployment = Deployment::new();
    let mut answer = response_frame(MINT_SUCCESS);
    answer.extend_from_slice(&response_frame(DEREGISTER_SUCCESS));
    let _double = deployment.double(answered(answer));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a second frame cannot ride behind the first");

    assert!(
        matches!(err, ExchangeError::TrailingBytes { .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_response_declaring_more_than_the_bound_is_refused_before_the_payload() {
    let deployment = Deployment::new();
    let over = u32::try_from(MAX_DECLARED_PAYLOAD_BYTES + 1).expect("the bound fits a u32");
    // Nothing but the prefix is ever written, so a client that read the
    // payload before checking the declaration would hang instead.
    let _double = deployment.double(answered(response_prefix(over)));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("the declaration is over the bound");

    let ExchangeError::ResponseTooLarge { declared, limit } = err else {
        panic!("expected the oversize variant, saw {err:?}");
    };
    assert_eq!(declared, over);
    assert_eq!(limit, MAX_DECLARED_PAYLOAD_BYTES);
    assert_eq!(
        MAX_RESPONSE_BYTES,
        frame::RESPONSE_PREFIX_BYTES + endpoint::MAX_RESPONSE_PAYLOAD_BYTES,
        "the client's bound is the endpoint's, not a literal of its own"
    );
}

// ---------------------------------------------------------------------
// Discrimination and decoding
// ---------------------------------------------------------------------

#[tokio::test]
async fn a_refusal_is_a_successful_exchange() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(REFUSAL_PERMANENT)));

    let reply = deployment
        .client()
        .mint(register_request())
        .await
        .expect("a refusal is not an exchange failure");

    let refusal = mint_refusal(reply);
    assert_eq!(refusal.class, protocol::RefusalClass::Permanent);
    assert_eq!(
        refusal.error,
        Some(protocol::EnrollError::ServiceHostMismatch)
    );
    assert_eq!(
        double.observed().connections,
        1,
        "the client retried a refusal"
    );
}

#[tokio::test]
async fn a_deregister_refusal_is_a_successful_exchange() {
    // The discrimination is written once per verb, so the deregister
    // arm gets its own refusal case rather than resting on the mint
    // one having exercised the shared rule.
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(REFUSAL_PERMANENT)));

    let reply = deployment
        .client()
        .deregister(deregister_request())
        .await
        .expect("a refusal is not an exchange failure");

    let refusal = match reply {
        DeregisterReply::Refused(refusal) => refusal,
        DeregisterReply::Success(response) => panic!("expected the refusal arm, saw {response:?}"),
    };
    assert_eq!(refusal.class, protocol::RefusalClass::Permanent);
    assert_eq!(
        refusal.error,
        Some(protocol::EnrollError::ServiceHostMismatch)
    );
    assert_eq!(
        double.observed().connections,
        1,
        "the client retried a refusal"
    );
}

#[tokio::test]
async fn a_success_payload_is_not_misdecoded_as_a_refusal() {
    let deployment = Deployment::new();
    let _double = deployment.double(answered(response_frame(DEREGISTER_SUCCESS)));

    let reply = deployment
        .client()
        .deregister(deregister_request())
        .await
        .expect("the exchange completes");

    assert!(matches!(reply, DeregisterReply::Success(_)), "{reply:?}");
}

#[tokio::test]
async fn a_success_payload_missing_a_required_member_names_the_success_shape() {
    let deployment = Deployment::new();
    let payload = payload_with(MINT_SUCCESS, |members| {
        members.remove("registration_id");
    });
    let _double = deployment.double(answered(response_frame(&payload)));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("the success shape requires registration_id");

    let ExchangeError::Codec { source } = err else {
        panic!("expected the decode variant, saw {err:?}");
    };
    assert!(matches!(source, CodecError::Json(_)), "{source:?}");
    assert!(
        source.to_string().contains("registration_id"),
        "the failure must name the one shape it tried: {source}"
    );
}

#[tokio::test]
async fn a_refusal_whose_class_contradicts_its_error_is_a_decode_failure() {
    let deployment = Deployment::new();
    let payload = payload_with(REFUSAL_PERMANENT, |members| {
        members.insert(
            "class".to_string(),
            serde_json::Value::String("retryable".to_string()),
        );
    });
    let _double = deployment.double(answered(response_frame(&payload)));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("retryable does not match ServiceSpecConflict's family");

    let ExchangeError::Codec { source } = err else {
        panic!("expected the decode variant, saw {err:?}");
    };
    assert!(
        matches!(source, CodecError::InvalidRefusalClass(_)),
        "{source:?}"
    );
}

#[tokio::test]
async fn a_null_class_beside_every_success_member_is_a_malformed_refusal() {
    let deployment = Deployment::new();
    // Every member `MintResponse` requires, plus a `class` that is not
    // a class. A discrimination that looked at the value instead of the
    // key would hand this to the success decoder and return it.
    let payload = payload_with(MINT_SUCCESS, |members| {
        members.insert("class".to_string(), serde_json::Value::Null);
    });
    let _double = deployment.double(answered(response_frame(&payload)));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a present class member is a refusal, whatever its value");

    let ExchangeError::Codec { source } = err else {
        panic!("expected the decode variant, saw {err:?}");
    };
    assert!(matches!(source, CodecError::Json(_)), "{source:?}");
}

#[tokio::test]
async fn a_numeric_class_is_a_malformed_refusal() {
    let deployment = Deployment::new();
    let payload = payload_with(MINT_SUCCESS, |members| {
        members.insert("class".to_string(), serde_json::Value::from(7));
    });
    let _double = deployment.double(answered(response_frame(&payload)));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("a present class member is a refusal, whatever its value");

    assert!(matches!(err, ExchangeError::Codec { .. }), "{err:?}");
}

#[tokio::test]
async fn a_json_array_payload_runs_no_protocol_decoder() {
    let deployment = Deployment::new();
    let _double = deployment.double(answered(response_frame(b"[1, 2, 3]")));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("an array is not a response shape");

    let ExchangeError::Codec { source } = err else {
        panic!("expected the decode variant, saw {err:?}");
    };
    assert!(matches!(source, CodecError::Json(_)), "{source:?}");
}

#[tokio::test]
async fn a_payload_that_is_not_json_runs_no_protocol_decoder() {
    let deployment = Deployment::new();
    let _double = deployment.double(answered(response_frame(b"not json at all")));

    let err = deployment
        .client()
        .mint(register_request())
        .await
        .expect_err("these bytes are not JSON");

    let ExchangeError::Codec { source } = err else {
        panic!("expected the decode variant, saw {err:?}");
    };
    assert!(matches!(source, CodecError::Json(_)), "{source:?}");
}

#[test]
fn the_discriminator_reads_the_key_and_not_its_value() {
    assert!(!is_refusal(MINT_SUCCESS).expect("the fixture is a JSON object"));
    assert!(!is_refusal(DEREGISTER_SUCCESS).expect("the fixture is a JSON object"));
    assert!(is_refusal(REFUSAL_PERMANENT).expect("the fixture is a JSON object"));
    assert!(is_refusal(br#"{"class": null}"#).expect("an object with a null member"));
    assert!(is_refusal(br#"{"class": 7}"#).expect("an object with a numeric member"));
    assert!(is_refusal(br"{}").is_ok_and(|refusal| !refusal));
    assert!(is_refusal(b"[]").is_err());
    assert!(is_refusal(b"null").is_err());
    assert!(is_refusal(b"\"class\"").is_err());
}

// ---------------------------------------------------------------------
// The per-dial load seam
// ---------------------------------------------------------------------

#[tokio::test]
async fn a_second_dial_re_reads_the_client_material() {
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    let client = deployment.client();

    client
        .mint(register_request())
        .await
        .expect("the first exchange completes");

    let replacement = write_leaf_material(
        &deployment.pki.ca,
        vec![dns_san(&registrar_client_name())],
        &deployment.certificate_path,
        &deployment.key_path,
        true,
    );

    client
        .mint(register_request())
        .await
        .expect("the second exchange completes");

    double.settled(2).await;
    let seen = double.observed();
    assert_eq!(seen.connections, 2);
    assert_eq!(seen.peer_leaves.len(), 2);
    assert_ne!(
        seen.peer_leaves.first(),
        seen.peer_leaves.get(1),
        "the second dial presented the first dial's cached leaf"
    );
    assert_eq!(
        seen.peer_leaves.get(1),
        Some(&replacement),
        "the second dial did not present what is on disk"
    );
}

// ---------------------------------------------------------------------
// The blocking load's hand-off
// ---------------------------------------------------------------------

#[tokio::test]
async fn a_panicking_dial_load_gives_the_load_abandoned_variant() {
    // The hand-off is exercised at its seam rather than through a verb.
    // A dial cannot be made to abandon its load on demand: the two ways
    // it happens are the runtime shutting down with the load still
    // queued and the load panicking, and a test that shut its own
    // runtime down would have nothing left to await the verb with. What
    // it can do is produce the real `JoinError` — from a blocking task
    // on this runtime's own pool, panicking for real — and hand it to
    // the function that owns the variant.
    let joined = tokio::task::spawn_blocking(|| -> Result<ClientConfig, ExchangeError> {
        panic!("the per-dial load panicked");
    })
    .await;

    let err = finish_dial_load(joined).expect_err("an abandoned load is not a configuration");

    let ExchangeError::LoadAbandoned { source } = &err else {
        panic!("expected the abandoned-load variant, got {err:?}");
    };
    assert!(source.is_panic(), "{source:?}");
    assert!(
        err.to_string()
            .starts_with("the registrar endpoint dial configuration was never loaded"),
        "{err}"
    );
}

#[tokio::test]
async fn a_load_that_reported_back_keeps_its_own_variant() {
    // The other half of the seam: a load that ran to completion owns
    // its outcome, and a failure it decided is not re-labelled as the
    // hand-off failing.
    let path = PathBuf::from("/nonexistent/registrar-client.pem");
    let joined = tokio::task::spawn_blocking(move || {
        Err(ExchangeError::Material {
            source: ClientMaterialError::MissingCertificate { path },
        })
    })
    .await;

    let err = finish_dial_load(joined).expect_err("the load reported a failure");

    assert!(
        matches!(
            err,
            ExchangeError::Material {
                source: ClientMaterialError::MissingCertificate { .. }
            }
        ),
        "{err:?}"
    );
}

// ---------------------------------------------------------------------
// The one variant with no portable test
// ---------------------------------------------------------------------

#[test]
fn the_two_transport_phases_are_distinguishable() {
    // The write phase has no portable test and does not get a fake one.
    // Forcing a real `EPIPE` on the request write means filling the
    // peer's `AF_UNIX` send buffer, whose size differs between Linux
    // and macOS; a double that drops before reading absorbs a small
    // frame into that buffer and fails the *read* instead, exactly as
    // the two disappearance cases above do. What a caller needs from
    // the phase is that the two are distinguishable, and that is
    // asserted here.
    let writing = ExchangeError::Transport {
        phase: ExchangePhase::Request,
        source: io::Error::from(io::ErrorKind::BrokenPipe),
    };
    let reading = ExchangeError::Transport {
        phase: ExchangePhase::Response,
        source: io::Error::from(io::ErrorKind::UnexpectedEof),
    };
    let (
        ExchangeError::Transport { phase: written, .. },
        ExchangeError::Transport { phase: read, .. },
    ) = (&writing, &reading)
    else {
        panic!("both are transport failures");
    };
    assert_ne!(written, read);
    assert_eq!(written.to_string(), "writing the request");
    assert_eq!(read.to_string(), "reading the response");
    assert_ne!(writing.to_string(), reading.to_string());
}

// ---------------------------------------------------------------------
// Nothing secret is logged or rendered
// ---------------------------------------------------------------------

/// Runs `attempt` under a capturing subscriber until it has emitted at
/// least one event, and hands back the last attempt's outcome together
/// with everything captured.
///
/// The retry is the price of `tracing`'s global callsite cache rather
/// than a way of hiding a flake. A callsite's interest is cached
/// process-wide and computed once, the first time any thread reaches it:
/// a sibling test reaching one of the client's log lines first computes
/// it against *its* thread's no-op subscriber and stores
/// `Interest::never()`, which can land after this subscriber's own
/// registration established otherwise. That first registration happens
/// exactly once, so rebuilding the cache with this subscriber live and
/// running again settles it for good. A capture still empty after every
/// attempt fails the test rather than passing vacuously.
async fn captured<T, Fut>(mut attempt: impl FnMut() -> Fut) -> (T, Vec<CapturedEvent>)
where
    Fut: Future<Output = T>,
{
    const ATTEMPTS: usize = 8;

    let (logs, _guard) = capture_logs();
    let mut outcome = attempt().await;
    for _ in 1..ATTEMPTS {
        if !logs.events().is_empty() {
            break;
        }
        tracing::callsite::rebuild_interest_cache();
        outcome = attempt().await;
    }
    let events = logs.events();
    assert!(
        !events.is_empty(),
        "the client emitted nothing to check in {ATTEMPTS} attempts"
    );
    (outcome, events)
}

fn marker_free(events: &[CapturedEvent]) {
    for event in events {
        assert!(
            !format!("{event:?}").contains(SECRET_MARKER),
            "a captured event carried the marker: {event:?}"
        );
    }
}

#[tokio::test]
async fn a_key_load_failure_logs_and_renders_no_key_byte() {
    let deployment = Deployment::new();
    let _double = deployment.double(answered(response_frame(MINT_SUCCESS)));
    // The raw file bytes are in hand on this path and a `source` error
    // is the easiest thing to interpolate, which is why it is the one
    // the marker is planted on.
    std::fs::write(
        &deployment.key_path,
        format!("-----BEGIN NOTHING-----\n{SECRET_MARKER}\n"),
    )
    .expect("write the marked key");
    let client = deployment.client();

    let (outcome, events) = captured(|| client.mint(register_request())).await;

    let err = outcome.expect_err("the marked bytes are not a private key");
    assert!(matches!(err, ExchangeError::Material { .. }), "{err:?}");
    assert!(
        !err.to_string().contains(SECRET_MARKER),
        "Display leaked the marker: {err}"
    );
    assert!(
        !format!("{err:?}").contains(SECRET_MARKER),
        "Debug leaked the marker: {err:?}"
    );
    marker_free(&events);
}

#[tokio::test]
async fn a_successful_exchange_logs_no_response_payload() {
    let deployment = Deployment::new();
    let payload = payload_with(MINT_SUCCESS, |members| {
        let material = members
            .get_mut("material")
            .and_then(serde_json::Value::as_object_mut)
            .expect("the fixture carries material");
        material.insert(
            "wrapped_secret_id".to_string(),
            serde_json::Value::String(SECRET_MARKER.to_string()),
        );
    });
    let _double = deployment.double(answered(response_frame(&payload)));
    let client = deployment.client();

    let (outcome, events) = captured(|| client.mint(register_request())).await;

    let reply = outcome.expect("the exchange completes");
    assert!(matches!(reply, MintReply::Success(_)));
    assert!(
        !format!("{reply:?}").contains(SECRET_MARKER),
        "the response Debug leaked the wrapped secret id"
    );
    marker_free(&events);
}

#[tokio::test]
async fn rotation_mint_with_four_ml_dsa_cas_passes_client_read_path() {
    let payload = super::super::test_support::ml_dsa_rotation_mint();
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(&payload)));
    let response = mint_success(deployment.client().mint(register_request()).await.unwrap());
    assert!(response.material.bootstrap_artifact().unwrap().len() > 30_000);
    double.settled(1).await;
}

#[tokio::test]
async fn a_response_at_the_payload_bound_is_accepted() {
    let mut payload = super::super::test_support::ml_dsa_rotation_mint();
    // JSON permits trailing whitespace, so the response remains a valid mint.
    payload.resize(endpoint::MAX_RESPONSE_PAYLOAD_BYTES, b' ');
    let deployment = Deployment::new();
    let double = deployment.double(answered(response_frame(&payload)));
    mint_success(deployment.client().mint(register_request()).await.unwrap());
    double.settled(1).await;
}
