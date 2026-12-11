use std::fmt::Write as _;

use anyhow::{Context, Result};
use reqwest::{Client, Method, RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::secret::ClientToken;

const VAULT_TOKEN_HEADER: &str = "X-Vault-Token";
const VAULT_WRAP_TTL_HEADER: &str = "X-Vault-Wrap-TTL";
const ROOT_POLICY: &str = "root";
/// The KV v2 `cas` value that admits a write only when the path carries
/// no version yet.
const KV_CREATE_IF_ABSENT_CAS: u64 = 0;
/// The exact substring `OpenBao` puts in the 400 body when a
/// check-and-set write loses. Matching it — rather than the bare status
/// — is what keeps an unrelated 400 an error.
const KV_CAS_MISMATCH_MESSAGE: &str = "check-and-set parameter did not match the current version";

#[derive(Debug, Clone)]
pub struct OpenBaoClient {
    base_url: String,
    client: Client,
    external_classical_allowed: Option<bool>,
    /// The bearer token every authenticated request carries.
    ///
    /// Held as a [`ClientToken`] rather than a `String` so that the
    /// `#[derive(Debug)]` above cannot render it: a client is exactly
    /// the sort of value that ends up in a `tracing` field or an
    /// `anyhow` context.
    token: Option<ClientToken>,
}

#[derive(Debug, Deserialize)]
struct InitStatus {
    initialized: bool,
}

#[derive(Debug, Deserialize)]
pub struct SealStatus {
    pub sealed: bool,
    #[serde(default)]
    pub t: Option<u32>,
    #[serde(default)]
    pub n: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvMountStatus {
    Missing,
    NotKv,
    NotV2,
    Ok,
}

#[derive(Debug, Deserialize, Clone)]
pub struct InitResponse {
    #[serde(default)]
    pub keys: Vec<String>,
    #[serde(default)]
    pub keys_base64: Vec<String>,
    pub root_token: String,
}

#[derive(Debug, Deserialize)]
struct MountResponse {
    data: MountData,
}

#[derive(Debug, Deserialize)]
struct MountData {
    #[serde(rename = "type")]
    mount_type: String,
    #[serde(default)]
    options: Option<MountOptions>,
}

#[derive(Debug, Deserialize)]
struct MountOptions {
    #[serde(default)]
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuthListResponse {
    data: serde_json::Value,
}

#[derive(Debug, Deserialize)]
struct RoleIdResponse {
    data: RoleIdData,
}

#[derive(Debug, Deserialize)]
struct RoleIdData {
    role_id: String,
}

/// Per-issuance options for `create_secret_id`.
///
/// All fields are optional. When every field is `None` (the `Default`
/// value) the resulting API payload is `{}`, which preserves the
/// existing behaviour of deferring to the role-level defaults.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SecretIdOptions {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num_uses: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_bound_cidrs: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct SecretIdResponse {
    data: SecretIdData,
}

#[derive(Debug, Deserialize)]
struct SecretIdData {
    secret_id: String,
}

#[derive(Debug, Deserialize)]
struct AppRoleLoginResponse {
    auth: AppRoleAuth,
}

#[derive(Debug, Deserialize)]
struct AppRoleAuth {
    client_token: String,
}

/// Response-wrapping metadata returned by `OpenBao` when the
/// `X-Vault-Wrap-TTL` header is set on a request.
#[derive(Debug, Deserialize)]
pub struct WrapInfo {
    pub token: String,
    pub ttl: u64,
    pub creation_time: String,
    pub creation_path: String,
}

#[derive(Debug, Deserialize)]
struct WrappedResponse {
    wrap_info: WrapInfo,
}

#[derive(Debug, Deserialize)]
pub struct RootRotationInitResponse {
    pub nonce: String,
    #[serde(default)]
    pub progress: Option<u32>,
}

#[derive(Debug, Deserialize)]
pub struct RootRotationUpdateResponse {
    pub complete: bool,
    #[serde(default)]
    pub keys: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DataEnvelope<T> {
    data: T,
}

/// Outcome of an absent-only KV v2 create
/// ([`OpenBaoClient::create_kv_if_absent`]).
///
/// The two arms are the whole result surface: either this call created
/// the path's first version, or some other writer had already created
/// one. Everything else — transport, protocol, a 400 that is not the
/// documented CAS mismatch — stays an `anyhow` error, so a caller that
/// treats `AlreadyExists` as "another writer won the race" can never
/// reach that arm through a misconfigured mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KvCreateIfAbsent {
    /// This call wrote the path's first version. Carries the version the
    /// write produced, or `None` when the response body did not report
    /// one (older `OpenBao`, or a proxy that stripped it).
    Created(Option<u64>),
    /// The path already carried a version, so nothing was written.
    AlreadyExists,
}

/// A failed `AppRole` login
/// ([`OpenBaoClient::login_approle_with_status`]), with the HTTP status
/// of `OpenBao`'s answer when one arrived.
///
/// The error is exactly the one [`OpenBaoClient::login_approle`]
/// returns for the same failure; the status is carried beside it as a
/// value so a caller can tell a login that never reached the server
/// from one the server answered without parsing a message.
#[derive(Debug)]
pub struct AppRoleLoginError {
    status: Option<u16>,
    error: anyhow::Error,
}

impl AppRoleLoginError {
    /// Returns the HTTP status of the login response, or `None` when the
    /// request produced no response at all (connection refused, name
    /// resolution, TLS, timeout).
    #[must_use]
    pub fn status(&self) -> Option<u16> {
        self.status
    }

    /// Returns the error [`OpenBaoClient::login_approle`] reports for
    /// this failure.
    #[must_use]
    pub fn into_error(self) -> anyhow::Error {
        self.error
    }
}

/// Versioned KV v2 read result.
#[derive(Debug, Clone)]
pub struct KvReadWithVersion {
    /// The secret data body (`data.data` in the `OpenBao` envelope).
    pub data: serde_json::Value,
    /// The KV v2 version number of this read (`data.metadata.version`).
    pub version: u64,
}

#[derive(Debug, Deserialize)]
struct KvVersionedResponse {
    data: KvVersionedResponseData,
}

#[derive(Debug, Deserialize)]
struct KvVersionedResponseData {
    data: serde_json::Value,
    metadata: KvVersionedResponseMetadata,
}

#[derive(Debug, Deserialize)]
struct KvVersionedResponseMetadata {
    version: u64,
}

#[derive(Debug, Deserialize)]
struct TokenCreateResponse {
    auth: AppRoleAuth,
}

/// The `auth/cert/login` response envelope.
///
/// `lease_duration` is what a certificate-authenticated client refreshes
/// against: the backend decides the token's lifetime, so the client
/// never assumes one.
#[derive(Debug, Deserialize)]
struct CertLoginResponse {
    auth: CertAuth,
}

#[derive(Debug, Deserialize)]
struct CertAuth {
    client_token: ClientToken,
    #[serde(default)]
    lease_duration: u64,
    #[serde(default)]
    policies: Vec<String>,
}

/// The `auth/token/lookup-self` response envelope, narrowed to the one
/// field an authority check reads.
#[derive(Debug, Deserialize)]
struct TokenLookupResponse {
    data: TokenLookupData,
}

#[derive(Debug, Deserialize)]
struct TokenLookupData {
    #[serde(default)]
    policies: Vec<String>,
}

/// A certificate login's result: the token and the lifetime `OpenBao`
/// granted it.
///
/// The token is a [`ClientToken`], so it is already redacting by the
/// time it leaves the deserializer: `Debug` here is derived precisely
/// because the field cannot render itself, and no enclosing type has to
/// remember to hide it.
#[derive(Debug)]
pub struct CertLogin {
    /// The issued client token.
    pub client_token: ClientToken,
    /// The token's lease duration in seconds, as reported by `OpenBao`.
    pub lease_duration_secs: u64,
    /// The policies the issued token carries, as reported by `OpenBao`.
    pub policies: Vec<String>,
}

/// Checks whether a response status and body indicate a missing resource.
///
/// `OpenBao` returns 404 for most missing resources but some endpoints
/// (e.g. `sys/mounts`) return 400 with a specific message instead.
fn is_not_found(status: StatusCode, text: &str) -> bool {
    status == StatusCode::NOT_FOUND
        || (status == StatusCode::BAD_REQUEST && text.contains("No secret engine mount"))
}

/// Whether an enable-mount response says the mount is already there.
///
/// `OpenBao` answers 400 rather than a conflict status, so the body is
/// what distinguishes "someone else mounted it first" from a real
/// rejection.
fn is_mount_already_in_use(status: StatusCode, text: &str) -> bool {
    status == StatusCode::BAD_REQUEST && text.contains("path is already in use")
}

impl OpenBaoClient {
    /// Creates an `OpenBao` client trusting the OS store with the default TLS 1.3 profile.
    ///
    /// See [`Self::new_allowing_classical_key_exchange`] for a per-connection opt-in.
    ///
    /// # Errors
    /// Returns an error if the HTTP client cannot be initialized.
    pub fn new(base_url: &str) -> Result<Self> {
        Self::new_external(base_url, false)
    }

    /// Creates an OS-store client with library-default groups and TLS versions.
    ///
    /// # Errors
    /// Returns an error if the HTTP client cannot be initialized.
    pub fn new_allowing_classical_key_exchange(base_url: &str) -> Result<Self> {
        Self::new_external(base_url, true)
    }

    fn new_external(base_url: &str, classical_allowed: bool) -> Result<Self> {
        let client = crate::tls::external_http_client_builder(classical_allowed)?
            .connect_timeout(crate::tls::OPENBAO_CONNECT_TIMEOUT)
            .timeout(crate::tls::OPENBAO_REQUEST_TIMEOUT)
            .build()
            .context("Failed to build OpenBao HTTP client")?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            external_classical_allowed: Some(classical_allowed),
            token: None,
        })
    }

    /// Creates a new `OpenBao` client whose TLS verification is anchored
    /// to the given PEM-encoded CA bundle with optional SHA-256 pins.
    ///
    /// This is the primary constructor for RN-side bootstrap: the PEM
    /// content travels inside the bootstrap artifact and `pins` carries
    /// optional SHA-256 fingerprints from `trust.trusted_ca_sha256`.
    ///
    /// # Errors
    ///
    /// Returns an error if the PEM content cannot be parsed or the HTTP
    /// client fails to build.
    pub fn with_pem_trust(base_url: &str, ca_pem: &str, pins: &[String]) -> Result<Self> {
        let client = crate::tls::build_http_client_from_pem(ca_pem, pins)?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            external_classical_allowed: None,
            token: None,
        })
    }

    /// Creates a client that augments the Mozilla webpki trust
    /// roots with the step-ca trust bundle at
    /// `<secrets_dir>/certs/{root_ca.crt,intermediate_ca.crt}` when
    /// `base_url` is HTTPS and the root bundle exists.
    ///
    /// Used by CLI commands that load the URL from `state.json`: after
    /// `init` switches `OpenBao` to TLS the URL becomes `https://...` but
    /// the server cert is signed by step-ca's private root, which is not
    /// in the OS trust store used by the default `Client`. Without
    /// this anchor every post-init operator command (service add, status,
    /// rotate, the second `init` pass during reinit) would fail the TLS
    /// handshake with `UnknownIssuer`.
    ///
    /// The local PEM is *appended* to the webpki root store rather than
    /// replacing it, so an externally-managed (publicly-trusted) HTTPS
    /// `OpenBao` URL keeps verifying against the public CA even after
    /// `init` has populated `<secrets_dir>/certs/`. Such a server must also
    /// accept X25519MLKEM768 over TLS 1.3. An earlier revision
    /// of this constructor swapped the trust store to PEM-only and
    /// regressed that path into `UnknownIssuer` once `root_ca.crt`
    /// existed.
    ///
    /// The `OpenBao` TLS server cert is issued by `step certificate create`
    /// against the step-ca intermediate and written as a single leaf cert
    /// (no chain).  The server therefore presents only the leaf during
    /// the handshake, so the client trust store must accept the
    /// intermediate as a trust anchor directly — anchoring on the root
    /// alone would leave rustls unable to bridge leaf → intermediate →
    /// root.  Include the intermediate when it exists so the same client
    /// works against both leaf-only and full-chain server certs.
    ///
    /// Falls back to [`Self::new`] or [`Self::new_allowing_classical_key_exchange`]
    /// when `base_url` is HTTP or the root bundle does not exist.
    /// `allow_classical_key_exchange` selects
    /// library defaults only on this fallback path; a found bundle always
    /// uses the default profile. Plain HTTP is unchanged.
    ///
    /// # Errors
    ///
    /// Returns an error if a bundle file exists but cannot be read or
    /// parsed, or if the HTTP client fails to build.
    pub fn with_local_trust(
        base_url: &str,
        secrets_dir: &std::path::Path,
        allow_classical_key_exchange: bool,
    ) -> Result<Self> {
        if reqwest::Url::parse(base_url).is_ok_and(|url| url.scheme() == "https") {
            let certs_dir = secrets_dir.join("certs");
            let root_path = certs_dir.join("root_ca.crt");
            if root_path.exists() {
                let mut ca_pem = std::fs::read_to_string(&root_path).with_context(|| {
                    format!(
                        "Failed to read OpenBao trust bundle at {}",
                        root_path.display()
                    )
                })?;
                let intermediate_path = certs_dir.join("intermediate_ca.crt");
                if intermediate_path.exists() {
                    let intermediate_pem = std::fs::read_to_string(&intermediate_path)
                        .with_context(|| {
                            format!(
                                "Failed to read OpenBao trust bundle at {}",
                                intermediate_path.display()
                            )
                        })?;
                    if !ca_pem.ends_with('\n') {
                        ca_pem.push('\n');
                    }
                    ca_pem.push_str(&intermediate_pem);
                }
                let client = crate::tls::build_http_client_with_local_and_webpki_roots(&ca_pem)?;
                return Ok(Self {
                    base_url: base_url.trim_end_matches('/').to_string(),
                    client,
                    external_classical_allowed: None,
                    token: None,
                });
            }
        }
        Self::new_external(base_url, allow_classical_key_exchange)
    }

    /// Creates a new `OpenBao` client with a pre-configured
    /// [`reqwest::Client`].
    #[must_use]
    pub fn with_client(base_url: &str, client: Client) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            client,
            external_classical_allowed: None,
            token: None,
        }
    }

    /// Sets the bearer token this client sends.
    ///
    /// This is the one place a token's bytes are handed over, which is
    /// why it takes anything convertible into a [`ClientToken`]: a
    /// caller holding a wrapped token passes it through without ever
    /// unwrapping it.
    pub fn set_token(&mut self, token: impl Into<ClientToken>) {
        self.token = Some(token.into());
    }

    /// Checks the `OpenBao` health endpoint.
    ///
    /// # Errors
    /// Returns an error if the health endpoint cannot be reached or responds
    /// with an unexpected status.
    pub async fn health_check(&self) -> Result<()> {
        let url = self.endpoint("sys/health");
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|error| self.transport_error(error))
            .context("OpenBao health check failed")?;
        let status = response.status();
        // The Vault/OpenBao health endpoint returns non-200 codes for
        // degraded-but-running states:
        //   429 – node is a standby (HA mode)
        //   503 – node is sealed
        //   501 – node is not yet initialized
        // All of these indicate that the server is reachable, so we treat
        // them as a successful health check.
        if status == StatusCode::OK
            || status == StatusCode::TOO_MANY_REQUESTS
            || status == StatusCode::SERVICE_UNAVAILABLE
            || status == StatusCode::NOT_IMPLEMENTED
        {
            return Ok(());
        }
        anyhow::bail!("OpenBao health check failed with status: {status}");
    }

    /// Checks whether the `OpenBao` instance is initialized.
    ///
    /// # Errors
    /// Returns an error if the init status endpoint cannot be queried.
    pub async fn is_initialized(&self) -> Result<bool> {
        let status: InitStatus = self.get_json("sys/init", false, None).await?;
        Ok(status.initialized)
    }

    /// Initializes `OpenBao` with the provided shares and threshold.
    ///
    /// # Errors
    /// Returns an error if initialization fails or the response is invalid.
    pub async fn init(&self, shares: u8, threshold: u8) -> Result<InitResponse> {
        #[derive(Serialize)]
        struct InitRequest {
            secret_shares: u8,
            secret_threshold: u8,
        }
        let url = self.endpoint("sys/init");
        let response = self
            .client
            .post(url)
            .json(&InitRequest {
                secret_shares: shares,
                secret_threshold: threshold,
            })
            .send()
            .await
            .map_err(|error| self.transport_error(error))
            .context("OpenBao init request failed")?;
        Self::parse_response(response).await
    }

    /// Fetches the seal status from `OpenBao`.
    ///
    /// # Errors
    /// Returns an error if the seal status endpoint cannot be queried.
    pub async fn seal_status(&self) -> Result<SealStatus> {
        self.get_json("sys/seal-status", false, None).await
    }

    /// Returns whether this node is the active node and serves writes.
    ///
    /// `sys/health` answers 200 only on an unsealed active node; every other
    /// status (429 standby, 501 uninitialized, 503 sealed) reads as `false`.
    ///
    /// # Errors
    /// Returns an error if the health endpoint cannot be reached.
    pub async fn is_active(&self) -> Result<bool> {
        let request = self.request_builder(Method::GET, "sys/health");
        let response = self.send_request(request, "sys/health").await?;
        Ok(response.status() == StatusCode::OK)
    }

    /// Submits an unseal key to `OpenBao`.
    ///
    /// # Errors
    /// Returns an error if the unseal request fails or the response is invalid.
    pub async fn unseal(&self, key: &str) -> Result<SealStatus> {
        #[derive(Serialize)]
        struct UnsealRequest<'a> {
            key: &'a str,
        }
        let url = self.endpoint("sys/unseal");
        let response = self
            .client
            .post(url)
            .json(&UnsealRequest { key })
            .send()
            .await
            .map_err(|error| self.transport_error(error))
            .context("OpenBao unseal request failed")?;
        Self::parse_response(response).await
    }

    /// Starts a Shamir root-key rotation with the given share and
    /// threshold values via `POST /sys/rotate/root/init`.
    ///
    /// # Errors
    /// Returns an error if the rotation init request fails.
    pub async fn start_root_rotation(
        &self,
        shares: u32,
        threshold: u32,
    ) -> Result<RootRotationInitResponse> {
        #[derive(Serialize)]
        struct RootRotationInitRequest {
            secret_shares: u32,
            secret_threshold: u32,
        }

        let envelope: DataEnvelope<RootRotationInitResponse> = self
            .post_json(
                "sys/rotate/root/init",
                &RootRotationInitRequest {
                    secret_shares: shares,
                    secret_threshold: threshold,
                },
                None,
            )
            .await?;
        Ok(envelope.data)
    }

    /// Submits one existing unseal key for an in-progress root-key
    /// rotation via `POST /sys/rotate/root/update`.
    ///
    /// # Errors
    /// Returns an error if the rotation update request fails.
    pub async fn submit_root_rotation_share(
        &self,
        nonce: &str,
        key: &str,
    ) -> Result<RootRotationUpdateResponse> {
        #[derive(Serialize)]
        struct RootRotationUpdateRequest<'a> {
            nonce: &'a str,
            key: &'a str,
        }

        let envelope: DataEnvelope<RootRotationUpdateResponse> = self
            .post_json(
                "sys/rotate/root/update",
                &RootRotationUpdateRequest { nonce, key },
                None,
            )
            .await?;
        Ok(envelope.data)
    }

    /// Creates a new root-policy token.
    ///
    /// # Errors
    /// Returns an error if token creation fails.
    pub async fn create_root_token(&self) -> Result<String> {
        #[derive(Serialize)]
        struct TokenCreateRequest<'a> {
            policies: &'a [&'a str],
            renewable: bool,
            no_parent: bool,
        }

        let response: TokenCreateResponse = self
            .post_json(
                "auth/token/create",
                &TokenCreateRequest {
                    policies: &[ROOT_POLICY],
                    renewable: false,
                    no_parent: true,
                },
                None,
            )
            .await?;
        Ok(response.auth.client_token)
    }

    /// Ensures a KV v2 secrets engine is mounted at the given path.
    ///
    /// # Errors
    /// Returns an error if the mount exists with the wrong type/version or if
    /// enabling the mount fails.
    pub async fn ensure_kv_v2(&self, mount: &str) -> Result<()> {
        if let Some(data) = self.get_mount(mount).await? {
            if data.mount_type != "kv" {
                anyhow::bail!("Mount {mount} exists but is not KV");
            }
            let version = data.options.and_then(|opt| opt.version);
            if version.as_deref() != Some("2") {
                anyhow::bail!("Mount {mount} exists but is not KV v2");
            }
        } else {
            #[derive(Serialize)]
            struct MountRequest<'a> {
                #[serde(rename = "type")]
                mount_type: &'a str,
                options: MountOptionsRequest<'a>,
            }
            #[derive(Serialize)]
            struct MountOptionsRequest<'a> {
                version: &'a str,
            }
            self.post_action(
                &format!("sys/mounts/{mount}"),
                &MountRequest {
                    mount_type: "kv",
                    options: MountOptionsRequest { version: "2" },
                },
            )
            .await?;
        }
        Ok(())
    }

    /// Ensures `AppRole` auth is enabled.
    ///
    /// # Errors
    /// Returns an error if auth backends cannot be queried or enabling `AppRole`
    /// fails.
    pub async fn ensure_approle_auth(&self) -> Result<()> {
        let auths: AuthListResponse = self.get_json("sys/auth", true, None).await?;
        let has_approle = auths
            .data
            .as_object()
            .is_some_and(|map| map.keys().any(|key| key.starts_with("approle/")));
        if !has_approle {
            #[derive(Serialize)]
            struct AuthRequest<'a> {
                #[serde(rename = "type")]
                auth_type: &'a str,
            }
            self.post_action(
                "sys/auth/approle",
                &AuthRequest {
                    auth_type: "approle",
                },
            )
            .await?;
        }
        Ok(())
    }

    /// Verifies that a file-based audit backend is enabled.
    ///
    /// Queries `sys/audit` and checks that at least one `file`-type
    /// audit device is present. `OpenBao` >= 2.5 requires audit devices
    /// to be declared in the server configuration file (`openbao.hcl`)
    /// rather than enabled via the API.
    ///
    /// # Errors
    /// Returns an error if the audit state cannot be queried or no
    /// file audit backend is found.
    pub async fn verify_audit_file(&self) -> Result<()> {
        let response = self
            .send_authed(Method::GET, "sys/audit", None)
            .await
            .context("Failed to query audit backends")?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            anyhow::bail!("OpenBao audit query failed ({status}): {body}");
        }
        let text = response
            .text()
            .await
            .context("Failed to read audit response")?;
        let has_file = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| v.get("data")?.as_object().cloned())
            .is_some_and(|map| {
                map.values().any(|entry| {
                    entry
                        .get("type")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|t| t == "file")
                })
            });
        if has_file {
            return Ok(());
        }
        anyhow::bail!(
            "no file audit backend found; add an audit stanza \
             to openbao.hcl and restart the server"
        );
    }

    /// Writes an ACL policy.
    ///
    /// # Errors
    /// Returns an error if the policy cannot be written.
    pub async fn write_policy(&self, name: &str, policy: &str) -> Result<()> {
        #[derive(Serialize)]
        struct PolicyRequest<'a> {
            policy: &'a str,
        }
        self.post_action(
            &format!("sys/policies/acl/{name}"),
            &PolicyRequest { policy },
        )
        .await
    }

    /// Checks if a policy exists.
    ///
    /// # Errors
    /// Returns an error if the policy lookup fails for unexpected reasons.
    pub async fn policy_exists(&self, name: &str) -> Result<bool> {
        self.resource_exists(&format!("sys/policies/acl/{name}"))
            .await
    }

    /// Reads an ACL policy's body back, or `None` when it does not
    /// exist.
    ///
    /// The capture half of [`OpenBaoClient::write_policy`]: a caller
    /// about to overwrite a policy it did not create records the body it
    /// found here and writes exactly that back if the run it belongs to
    /// fails.
    ///
    /// # Errors
    /// Returns an error if the lookup fails for reasons other than a
    /// clean not-found, or if the policy exists but the response carries
    /// no body to restore from — a caller that cannot capture what it is
    /// about to replace must stop before replacing it, not proceed with
    /// no way back.
    pub async fn read_policy(&self, name: &str) -> Result<Option<String>> {
        let path = format!("sys/policies/acl/{name}");
        let response = self.send_authed(Method::GET, &path, None).await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if is_not_found(status, &text) {
            return Ok(None);
        }
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&text).context("Failed to parse OpenBao response")?;
        let body = parsed
            .get("data")
            .and_then(|data| data.get("policy"))
            .or_else(|| parsed.get("policy"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                anyhow::anyhow!("OpenBao returned policy {name} without a `policy` body")
            })?;
        Ok(Some(body.to_string()))
    }

    /// Deletes an ACL policy.
    ///
    /// # Errors
    /// Returns an error if the delete request fails.
    pub async fn delete_policy(&self, name: &str) -> Result<()> {
        self.delete_action(&format!("sys/policies/acl/{name}"))
            .await
    }

    /// Creates or updates an `AppRole` with the given settings.
    ///
    /// # Errors
    /// Returns an error if the `AppRole` cannot be created or updated.
    pub async fn create_approle(
        &self,
        name: &str,
        policies: &[&str],
        token_ttl: &str,
        secret_id_ttl: &str,
        token_renewable: bool,
    ) -> Result<()> {
        #[derive(Serialize)]
        struct AppRoleRequest<'a> {
            token_policies: &'a [&'a str],
            token_ttl: &'a str,
            token_max_ttl: &'a str,
            token_renewable: bool,
            secret_id_ttl: &'a str,
        }
        self.post_action(
            &format!("auth/approle/role/{name}"),
            &AppRoleRequest {
                token_policies: policies,
                token_ttl,
                token_max_ttl: token_ttl,
                token_renewable,
                secret_id_ttl,
            },
        )
        .await
    }

    /// Checks if an `AppRole` exists.
    ///
    /// # Errors
    /// Returns an error if the `AppRole` lookup fails for unexpected reasons.
    pub async fn approle_exists(&self, name: &str) -> Result<bool> {
        self.resource_exists(&format!("auth/approle/role/{name}"))
            .await
    }

    /// Deletes an `AppRole`.
    ///
    /// # Errors
    /// Returns an error if the delete request fails.
    pub async fn delete_approle(&self, name: &str) -> Result<()> {
        self.delete_action(&format!("auth/approle/role/{name}"))
            .await
    }

    /// Reads the `role_id` for an `AppRole`.
    ///
    /// # Errors
    /// Returns an error if the `role_id` cannot be fetched.
    pub async fn read_role_id(&self, name: &str) -> Result<String> {
        let response: RoleIdResponse = self
            .get_json(&format!("auth/approle/role/{name}/role-id"), true, None)
            .await?;
        Ok(response.data.role_id)
    }

    /// Creates a new `secret_id` for an `AppRole`.
    ///
    /// # Errors
    /// Returns an error if the `secret_id` cannot be created.
    pub async fn create_secret_id(&self, name: &str, options: &SecretIdOptions) -> Result<String> {
        let response: SecretIdResponse = self
            .post_json(
                &format!("auth/approle/role/{name}/secret-id"),
                options,
                None,
            )
            .await?;
        Ok(response.data.secret_id)
    }

    /// Creates a new `secret_id` with response wrapping, then immediately
    /// unwraps it to obtain the raw value.
    ///
    /// # Errors
    /// Returns an error if wrapping or unwrapping fails.
    pub async fn create_secret_id_wrapped(
        &self,
        name: &str,
        options: &SecretIdOptions,
        wrap_ttl: &str,
    ) -> Result<String> {
        let path = format!("auth/approle/role/{name}/secret-id");
        let wrap_info = self.post_json_wrapped(&path, options, wrap_ttl).await?;
        let response: SecretIdResponse = self.unwrap_secret(&wrap_info.token).await?;
        Ok(response.data.secret_id)
    }

    /// Creates a new `secret_id` with response wrapping and returns the
    /// [`WrapInfo`] without unwrapping.
    ///
    /// The caller is responsible for transporting the wrap token to the
    /// consumer who will call [`Self::unwrap_secret_id`].
    ///
    /// # Errors
    /// Returns an error if the wrapped creation request fails.
    pub async fn create_secret_id_wrap_only(
        &self,
        name: &str,
        options: &SecretIdOptions,
        wrap_ttl: &str,
    ) -> Result<WrapInfo> {
        let path = format!("auth/approle/role/{name}/secret-id");
        self.post_json_wrapped(&path, options, wrap_ttl).await
    }

    /// Unwraps a response-wrapped `secret_id` by consuming the given
    /// wrap token via `sys/wrapping/unwrap`.
    ///
    /// # Errors
    /// Returns an error if the token is expired, already consumed, or
    /// the response cannot be parsed.
    pub async fn unwrap_secret_id(&self, wrap_token: &str) -> Result<String> {
        let response: SecretIdResponse = self.unwrap_secret(wrap_token).await?;
        Ok(response.data.secret_id)
    }

    /// Logs in using an `AppRole` `role_id/secret_id` pair.
    ///
    /// # Errors
    /// Returns an error if the login request fails.
    pub async fn login_approle(&self, role_id: &str, secret_id: &str) -> Result<String> {
        self.login_approle_with_status(role_id, secret_id)
            .await
            .map_err(AppRoleLoginError::into_error)
    }

    /// Logs in using an `AppRole` `role_id/secret_id` pair, reporting
    /// the HTTP status of a failed login's response.
    ///
    /// Sends the same single request as [`Self::login_approle`] and
    /// fails with the same error, carried in an [`AppRoleLoginError`]
    /// together with the response status when a response arrived.
    ///
    /// # Errors
    /// Returns an error if the login request fails.
    pub async fn login_approle_with_status(
        &self,
        role_id: &str,
        secret_id: &str,
    ) -> std::result::Result<String, AppRoleLoginError> {
        let url = self.endpoint("auth/approle/login");
        let response = self
            .client
            .post(url)
            .json(&serde_json::json!({
                "role_id": role_id,
                "secret_id": secret_id
            }))
            .send()
            .await
            .map_err(|error| self.transport_error(error))
            .with_context(|| "OpenBao request failed: auth/approle/login")
            .map_err(|error| AppRoleLoginError {
                status: None,
                error,
            })?;
        let status = response.status().as_u16();
        let parsed: AppRoleLoginResponse = Self::parse_response(response)
            .await
            .context("OpenBao response parse failed: auth/approle/login")
            .map_err(|error| AppRoleLoginError {
                status: Some(status),
                error,
            })?;
        Ok(parsed.auth.client_token)
    }

    /// Writes a KV v2 secret.
    ///
    /// # Errors
    /// Returns an error if the write request fails.
    pub async fn write_kv(&self, mount: &str, path: &str, data: serde_json::Value) -> Result<()> {
        #[derive(Serialize)]
        struct KvRequest {
            data: serde_json::Value,
        }
        self.post_action(&format!("{mount}/data/{path}"), &KvRequest { data })
            .await
    }

    /// Writes a KV v2 secret and returns the version assigned by this
    /// write, parsed from the POST response body.
    ///
    /// `OpenBao`'s `POST /v1/<mount>/data/<path>` returns
    /// `{"data": {"version": N, ...}}`, where `N` is the version number
    /// this write produced. Callers that need to pin on "the version I
    /// just wrote" (e.g. `rotate force-reissue --wait`) must use this
    /// method rather than a follow-up GET, because another writer — for
    /// example the remote agent's completion write — can advance the
    /// KV metadata version between the POST and the GET and make the
    /// readback report a newer, unrelated version.
    ///
    /// Returns `Ok(None)` only when the response body has no
    /// `data.version` field (older `OpenBao`, or response stripped by a
    /// proxy); callers should treat that case as "version unknown" and
    /// fall back to timestamp-based comparison.
    ///
    /// # Errors
    /// Returns an error if the write request fails or the response body
    /// is not valid JSON.
    pub async fn write_kv_with_version(
        &self,
        mount: &str,
        path: &str,
        data: serde_json::Value,
    ) -> Result<Option<u64>> {
        #[derive(Serialize)]
        struct KvRequest {
            data: serde_json::Value,
        }
        #[derive(Deserialize)]
        struct KvWriteResponse {
            data: KvWriteResponseData,
        }
        #[derive(Deserialize)]
        struct KvWriteResponseData {
            #[serde(default)]
            version: Option<u64>,
        }
        let full_path = format!("{mount}/data/{path}");
        let response = self
            .send_authed_json(Method::POST, &full_path, &KvRequest { data }, None)
            .await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        if text.trim().is_empty() {
            return Ok(None);
        }
        let parsed: KvWriteResponse =
            serde_json::from_str(&text).context("Failed to parse OpenBao KV write response")?;
        Ok(parsed.data.version)
    }

    /// Creates a KV v2 secret **only if the path carries no version
    /// yet**, using the KV v2 check-and-set option `cas: 0`.
    ///
    /// This is the cross-process claim primitive: two writers racing to
    /// create the same path both send `{"options":{"cas":0}}`, `OpenBao`
    /// admits exactly one, and the loser is told so rather than
    /// overwriting. An in-process mutex cannot provide that guarantee,
    /// because another process — another registrar instance, an
    /// operator's CLI — can write the same namespace.
    ///
    /// Only the documented CAS-mismatch 400 response is reported as
    /// [`KvCreateIfAbsent::AlreadyExists`]. Every other 400, and every
    /// transport, protocol or parse failure, stays an error: a
    /// misconfigured mount and a lost race must not look alike to a
    /// caller that treats one of them as "somebody else won".
    ///
    /// # Errors
    ///
    /// Returns an error if the request fails, if the response is not the
    /// documented CAS-mismatch body for a 400, or if a successful
    /// response body is not valid JSON.
    pub async fn create_kv_if_absent(
        &self,
        mount: &str,
        path: &str,
        data: serde_json::Value,
    ) -> Result<KvCreateIfAbsent> {
        #[derive(Serialize)]
        struct KvCasRequest {
            options: KvCasOptions,
            data: serde_json::Value,
        }
        #[derive(Serialize)]
        struct KvCasOptions {
            cas: u64,
        }
        #[derive(Deserialize)]
        struct KvWriteResponse {
            data: KvWriteResponseData,
        }
        #[derive(Deserialize)]
        struct KvWriteResponseData {
            #[serde(default)]
            version: Option<u64>,
        }
        let full_path = format!("{mount}/data/{path}");
        let body = KvCasRequest {
            options: KvCasOptions {
                cas: KV_CREATE_IF_ABSENT_CAS,
            },
            data,
        };
        let response = self
            .send_authed_json(Method::POST, &full_path, &body, None)
            .await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if status == StatusCode::BAD_REQUEST && text.contains(KV_CAS_MISMATCH_MESSAGE) {
            return Ok(KvCreateIfAbsent::AlreadyExists);
        }
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        if text.trim().is_empty() {
            return Ok(KvCreateIfAbsent::Created(None));
        }
        let parsed: KvWriteResponse = serde_json::from_str(&text)
            .context("Failed to parse OpenBao KV create-if-absent response")?;
        Ok(KvCreateIfAbsent::Created(parsed.data.version))
    }

    /// Reads a KV v2 secret.
    ///
    /// # Errors
    /// Returns an error if the read request fails.
    pub async fn read_kv(&self, mount: &str, path: &str) -> Result<serde_json::Value> {
        #[derive(Deserialize)]
        struct KvResponse {
            data: KvResponseData,
        }
        #[derive(Deserialize)]
        struct KvResponseData {
            data: serde_json::Value,
        }
        self.get_json::<KvResponse>(&format!("{mount}/data/{path}"), true, None)
            .await
            .map(|response| response.data.data)
    }

    /// Reads a KV v2 secret together with its version metadata.
    ///
    /// The `version` field is the monotonically-increasing KV v2 revision
    /// number, which callers can use as an authoritative "has this changed"
    /// signal without depending on wall-clock timestamps.
    ///
    /// # Errors
    /// Returns an error if the read request fails or the response payload
    /// lacks the expected `metadata.version` field.
    pub async fn read_kv_with_version(&self, mount: &str, path: &str) -> Result<KvReadWithVersion> {
        let full_path = format!("{mount}/data/{path}");
        let response = self.send_authed(Method::GET, &full_path, None).await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        let parsed: KvVersionedResponse =
            serde_json::from_str(&text).context("Failed to parse OpenBao KV response")?;
        Ok(KvReadWithVersion {
            data: parsed.data.data,
            version: parsed.data.metadata.version,
        })
    }

    /// Reads a KV v2 secret with version metadata, treating a missing
    /// entry as `Ok(None)`.
    ///
    /// # Errors
    /// Returns an error for anything other than a clean not-found.
    pub async fn try_read_kv_with_version(
        &self,
        mount: &str,
        path: &str,
    ) -> Result<Option<KvReadWithVersion>> {
        let full_path = format!("{mount}/data/{path}");
        let response = self.send_authed(Method::GET, &full_path, None).await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if is_not_found(status, &text) {
            return Ok(None);
        }
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        let parsed: KvVersionedResponse =
            serde_json::from_str(&text).context("Failed to parse OpenBao KV response")?;
        Ok(Some(KvReadWithVersion {
            data: parsed.data.data,
            version: parsed.data.metadata.version,
        }))
    }

    /// Reads a KV v2 secret, treating a missing entry as `Ok(None)`.
    ///
    /// Returns `Ok(None)` when the resource is absent (HTTP 404 or the
    /// equivalent `No secret engine mount` 400 response). Any other
    /// failure — transport errors, 5xx responses, malformed payloads —
    /// is propagated as `Err`, matching the semantics of [`Self::read_kv`].
    ///
    /// # Errors
    /// Returns an error for anything other than a clean not-found.
    pub async fn try_read_kv(&self, mount: &str, path: &str) -> Result<Option<serde_json::Value>> {
        #[derive(Deserialize)]
        struct KvResponse {
            data: KvResponseData,
        }
        #[derive(Deserialize)]
        struct KvResponseData {
            data: serde_json::Value,
        }
        let full_path = format!("{mount}/data/{path}");
        let response = self.send_authed(Method::GET, &full_path, None).await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if is_not_found(status, &text) {
            return Ok(None);
        }
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        let parsed: KvResponse =
            serde_json::from_str(&text).context("Failed to parse OpenBao response")?;
        Ok(Some(parsed.data.data))
    }

    /// Lists the keys directly under a KV v2 path.
    ///
    /// Sends `GET /v1/<mount>/metadata/<path>?list=true` and returns
    /// `data.keys` exactly as `OpenBao` returns them, so a key naming a
    /// subtree keeps its trailing `/` and a leaf record has none. A path
    /// with nothing under it is a not-found to `OpenBao`, and returns an
    /// empty `Vec` here.
    ///
    /// # Errors
    /// Returns an error if the request fails, if `OpenBao` answers with
    /// any status other than success or a clean not-found (a 403 from a
    /// token lacking `list` included), or if a successful body does not
    /// carry `data.keys` as an array of strings.
    pub async fn list_kv(&self, mount: &str, path: &str) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct KvListResponse {
            data: KvListResponseData,
        }
        #[derive(Deserialize)]
        struct KvListResponseData {
            keys: Vec<String>,
        }
        let full_path = format!("{mount}/metadata/{path}?list=true");
        let response = self.send_authed(Method::GET, &full_path, None).await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if is_not_found(status, &text) {
            return Ok(Vec::new());
        }
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        let parsed: KvListResponse =
            serde_json::from_str(&text).context("Failed to parse OpenBao KV list response")?;
        Ok(parsed.data.keys)
    }

    /// Checks if a KV v2 secret exists.
    ///
    /// # Errors
    /// Returns an error if the lookup fails for unexpected reasons.
    pub async fn kv_exists(&self, mount: &str, path: &str) -> Result<bool> {
        self.resource_exists(&format!("{mount}/metadata/{path}"))
            .await
    }

    /// Checks the status of a KV v2 mount.
    ///
    /// # Errors
    /// Returns an error if the mount lookup fails unexpectedly.
    pub async fn kv_mount_status(&self, mount: &str) -> Result<KvMountStatus> {
        let Some(data) = self.get_mount(mount).await? else {
            return Ok(KvMountStatus::Missing);
        };
        if data.mount_type != "kv" {
            return Ok(KvMountStatus::NotKv);
        }
        let version = data.options.and_then(|opt| opt.version);
        if version.as_deref() != Some("2") {
            return Ok(KvMountStatus::NotV2);
        }
        Ok(KvMountStatus::Ok)
    }

    /// Deletes KV v2 secret metadata and all versions.
    ///
    /// # Errors
    /// Returns an error if the delete request fails.
    pub async fn delete_kv(&self, mount: &str, path: &str) -> Result<()> {
        self.delete_action(&format!("{mount}/metadata/{path}"))
            .await
    }

    /// Sends an authenticated POST with `X-Vault-Wrap-TTL` and returns
    /// the response-wrapping metadata.
    ///
    /// This is a convenience wrapper around `Self::post_json` that
    /// sets the wrap-TTL header and extracts the `wrap_info` envelope.
    ///
    /// # Errors
    /// Returns an error if the request fails or the wrapped response
    /// cannot be parsed.
    pub async fn post_json_wrapped<T: Serialize>(
        &self,
        path: &str,
        body: &T,
        wrap_ttl: &str,
    ) -> Result<WrapInfo> {
        let wrapped: WrappedResponse = self.post_json(path, body, Some(wrap_ttl)).await?;
        Ok(wrapped.wrap_info)
    }

    /// Unwraps a response-wrapped secret by consuming the given wrap
    /// token via `sys/wrapping/unwrap`.
    ///
    /// # Errors
    /// Returns an error if the unwrap request fails or the response
    /// cannot be parsed.
    pub async fn unwrap_secret<R: DeserializeOwned>(&self, wrap_token: &str) -> Result<R> {
        let path = "sys/wrapping/unwrap";
        let request = self
            .request_builder(Method::POST, path)
            .header(VAULT_TOKEN_HEADER, wrap_token);
        let response = self.send_request(request, path).await?;
        Self::parse_response(response)
            .await
            .with_context(|| format!("OpenBao response parse failed: {path}"))
    }

    /// Ensures the `cert` auth backend is mounted, and reports whether
    /// this call is what mounted it.
    ///
    /// The boolean is the rollback signal: a provisioning run that
    /// enabled the mount must be able to disable it again, while one
    /// that found it already there must leave it alone.
    ///
    /// The check and the enable cannot be one operation, so something
    /// else can mount the backend in between. That is not a failure —
    /// the postcondition is "mounted", and it holds — so the lost race
    /// converges to `false`: the mount is there, and this call is not
    /// what put it there, which is exactly what a rollback needs to be
    /// told.
    ///
    /// # Errors
    /// Returns an error if auth backends cannot be queried, or if
    /// enabling `cert` fails for any reason other than its already being
    /// mounted.
    pub async fn ensure_cert_auth(&self, mount: &str) -> Result<bool> {
        #[derive(Serialize)]
        struct AuthRequest<'a> {
            #[serde(rename = "type")]
            auth_type: &'a str,
        }
        let auths: AuthListResponse = self.get_json("sys/auth", true, None).await?;
        let prefix = format!("{mount}/");
        let present = auths
            .data
            .as_object()
            .is_some_and(|map| map.keys().any(|key| key == &prefix));
        if present {
            return Ok(false);
        }
        let path = format!("sys/auth/{mount}");
        let response = self
            .send_authed_json(
                Method::POST,
                &path,
                &AuthRequest { auth_type: "cert" },
                None,
            )
            .await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if status.is_success() {
            return Ok(true);
        }
        if is_mount_already_in_use(status, &text) {
            return Ok(false);
        }
        anyhow::bail!("OpenBao response failed: {path}: ({status}): {text}")
    }

    /// Disables an auth backend mount.
    ///
    /// # Errors
    /// Returns an error if the disable request fails.
    pub async fn disable_auth(&self, mount: &str) -> Result<()> {
        self.delete_action(&format!("sys/auth/{mount}")).await
    }

    /// Creates or converges the one `auth/cert` entry.
    ///
    /// `leaf_pem` is the one certificate the entry accepts: the internal
    /// leaf itself, alone, and not a CA. An entry whose `certificate` is
    /// a CA accepts every leaf that CA signs for the allowed name; one
    /// whose `certificate` is a non-CA certificate accepts exactly that
    /// certificate, and stops accepting it the moment the entry is
    /// rewritten with another. `allowed_dns` and its matching common
    /// name constrain it further to the one internal name, and
    /// `policies` is the exact token policy set.
    /// `token_no_default_policy` is set, so the issued token carries the
    /// allowlist and nothing else.
    ///
    /// # Errors
    /// Returns an error if the entry cannot be written.
    pub async fn write_cert_auth_entry(
        &self,
        mount: &str,
        name: &str,
        leaf_pem: &str,
        allowed_dns: &str,
        policies: &[&str],
        token_ttl: &str,
    ) -> Result<()> {
        #[derive(Serialize)]
        struct CertEntryRequest<'a> {
            certificate: &'a str,
            allowed_dns_sans: &'a str,
            allowed_common_names: &'a str,
            token_policies: &'a [&'a str],
            token_no_default_policy: bool,
            token_ttl: &'a str,
            token_max_ttl: &'a str,
            display_name: &'a str,
        }
        self.post_action(
            &format!("auth/{mount}/certs/{name}"),
            &CertEntryRequest {
                certificate: leaf_pem,
                allowed_dns_sans: allowed_dns,
                allowed_common_names: allowed_dns,
                token_policies: policies,
                token_no_default_policy: true,
                token_ttl,
                token_max_ttl: token_ttl,
                display_name: name,
            },
        )
        .await
    }

    /// Reads back one `auth/cert` entry's configuration.
    ///
    /// # Errors
    /// Returns an error if the lookup fails for reasons other than a
    /// clean not-found.
    pub async fn read_cert_auth_entry(
        &self,
        mount: &str,
        name: &str,
    ) -> Result<Option<serde_json::Value>> {
        let path = format!("auth/{mount}/certs/{name}");
        let response = self.send_authed(Method::GET, &path, None).await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if is_not_found(status, &text) {
            return Ok(None);
        }
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&text).context("Failed to parse OpenBao response")?;
        Ok(parsed.get("data").cloned())
    }

    /// Writes one `auth/cert` entry back from a body read off the
    /// server.
    ///
    /// The undo half of [`OpenBaoClient::write_cert_auth_entry`]: a
    /// caller that captured an entry with
    /// [`OpenBaoClient::read_cert_auth_entry`] before replacing it puts
    /// exactly that body back when the replacement could not be
    /// completed. The read surface and the write surface of this
    /// endpoint carry the same parameter names, so the captured object
    /// is posted as it was read rather than reassembled field by field
    /// — an entry that carried a setting this crate does not write
    /// still comes back with it.
    ///
    /// # Errors
    /// Returns an error if the write fails.
    pub async fn write_cert_auth_entry_raw(
        &self,
        mount: &str,
        name: &str,
        entry: &serde_json::Value,
    ) -> Result<()> {
        self.post_action(&format!("auth/{mount}/certs/{name}"), entry)
            .await
    }

    /// Deletes one `auth/cert` entry.
    ///
    /// # Errors
    /// Returns an error if the delete request fails.
    pub async fn delete_cert_auth_entry(&self, mount: &str, name: &str) -> Result<()> {
        self.delete_action(&format!("auth/{mount}/certs/{name}"))
            .await
    }

    /// Authenticates with the client certificate this client presents.
    ///
    /// No token is required to make this call and none is sent: the
    /// credential is the TLS client certificate itself, which is why
    /// this is the one login in the crate that reads neither a `role_id`
    /// nor a `secret_id`.
    ///
    /// # Errors
    /// Returns an error if the login request fails or `OpenBao` rejects
    /// the presented certificate.
    pub async fn login_cert(&self, mount: &str, name: &str) -> Result<CertLogin> {
        #[derive(Serialize)]
        struct CertLoginRequest<'a> {
            name: &'a str,
        }
        let path = format!("auth/{mount}/login");
        let request = self
            .request_builder(Method::POST, &path)
            .json(&CertLoginRequest { name });
        let response = self.send_request(request, &path).await?;
        let parsed: CertLoginResponse = Self::parse_response(response)
            .await
            .with_context(|| format!("OpenBao certificate login failed: {path}"))?;
        Ok(CertLogin {
            client_token: parsed.auth.client_token,
            lease_duration_secs: parsed.auth.lease_duration,
            policies: parsed.auth.policies,
        })
    }

    /// Returns the policies the currently-set token carries.
    ///
    /// The authority check every mutation of the internal credential
    /// runs first: a token that does not carry `root` is refused before
    /// anything is written, rather than discovered half-way through by a
    /// 403.
    ///
    /// # Errors
    /// Returns an error if the lookup fails.
    pub async fn token_self_policies(&self) -> Result<Vec<String>> {
        let parsed: TokenLookupResponse = self
            .get_json("auth/token/lookup-self", true, None)
            .await
            .context("OpenBao token self-lookup failed")?;
        Ok(parsed.data.policies)
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}/v1/{path}", self.base_url)
    }

    fn require_token(&self) -> Result<&str> {
        self.token
            .as_ref()
            .map(ClientToken::expose)
            .ok_or_else(|| anyhow::anyhow!("OpenBao token is not set"))
    }

    fn with_auth_header(&self, builder: RequestBuilder) -> Result<RequestBuilder> {
        let token = self.require_token()?;
        Ok(builder.header(VAULT_TOKEN_HEADER, token))
    }

    fn request_builder(&self, method: Method, path: &str) -> RequestBuilder {
        self.client.request(method, self.endpoint(path))
    }

    fn authed_request_builder(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        self.with_auth_header(self.request_builder(method, path))
    }

    fn transport_error(&self, error: reqwest::Error) -> anyhow::Error {
        match self.external_classical_allowed {
            Some(allowed) => crate::tls::external::classify_external_error(
                error,
                crate::tls::external::ExternalPeer::OpenBao,
                allowed,
            ),
            None => error.into(),
        }
    }

    async fn send_request(&self, request: RequestBuilder, path: &str) -> Result<Response> {
        request
            .send()
            .await
            .map_err(|error| self.transport_error(error))
            .with_context(|| format!("OpenBao request failed: {path}"))
    }

    async fn send_authed(
        &self,
        method: Method,
        path: &str,
        wrap_ttl: Option<&str>,
    ) -> Result<Response> {
        let mut request = self.authed_request_builder(method, path)?;
        if let Some(ttl) = wrap_ttl {
            request = request.header(VAULT_WRAP_TTL_HEADER, ttl);
        }
        self.send_request(request, path).await
    }

    async fn send_authed_json<T: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: &T,
        wrap_ttl: Option<&str>,
    ) -> Result<Response> {
        let mut request = self.authed_request_builder(method, path)?;
        if let Some(ttl) = wrap_ttl {
            request = request.header(VAULT_WRAP_TTL_HEADER, ttl);
        }
        let request = request.json(body);
        self.send_request(request, path).await
    }

    async fn get_mount(&self, mount: &str) -> Result<Option<MountData>> {
        let url = self.endpoint(&format!("sys/mounts/{mount}"));
        let mut request = self.client.get(url);
        if let Some(token) = &self.token {
            request = request.header(VAULT_TOKEN_HEADER, token.expose());
        }
        let response = request
            .send()
            .await
            .map_err(|error| self.transport_error(error))
            .context("Failed to query OpenBao mounts")?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao mount response")?;
        if is_not_found(status, &text) {
            return Ok(None);
        }
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        let parsed: MountResponse =
            serde_json::from_str(&text).context("Failed to parse mount response")?;
        Ok(Some(parsed.data))
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        use_token: bool,
        wrap_ttl: Option<&str>,
    ) -> Result<T> {
        let mut request = self.request_builder(Method::GET, path);
        if use_token {
            request = request.header(VAULT_TOKEN_HEADER, self.require_token()?);
        }
        if let Some(ttl) = wrap_ttl {
            request = request.header(VAULT_WRAP_TTL_HEADER, ttl);
        }
        let response = self.send_request(request, path).await?;
        Self::parse_response(response)
            .await
            .with_context(|| format!("OpenBao response parse failed: {path}"))
    }

    async fn resource_exists(&self, path: &str) -> Result<bool> {
        let response = self.send_authed(Method::GET, path, None).await?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if is_not_found(status, &text) {
            return Ok(false);
        }
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        Ok(true)
    }

    async fn post_json<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
        wrap_ttl: Option<&str>,
    ) -> Result<R> {
        let response = self
            .send_authed_json(Method::POST, path, body, wrap_ttl)
            .await?;
        Self::parse_response(response)
            .await
            .with_context(|| format!("OpenBao response parse failed: {path}"))
    }

    async fn post_action<T: Serialize>(&self, path: &str, body: &T) -> Result<()> {
        let response = self
            .send_authed_json(Method::POST, path, body, None)
            .await?;
        Self::ensure_success(response)
            .await
            .with_context(|| format!("OpenBao response failed: {path}"))
    }

    async fn delete_action(&self, path: &str) -> Result<()> {
        let response = self.send_authed(Method::DELETE, path, None).await?;
        Self::ensure_success(response)
            .await
            .with_context(|| format!("OpenBao response failed: {path}"))
    }

    async fn parse_response<T: DeserializeOwned>(response: reqwest::Response) -> Result<T> {
        let status = response.status();
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        if !status.is_success() {
            anyhow::bail!("OpenBao API error ({status}): {text}");
        }
        if text.trim().is_empty() {
            return serde_json::from_str("null").context("Failed to parse empty OpenBao response");
        }
        serde_json::from_str(&text).context("Failed to parse OpenBao response")
    }

    async fn ensure_success(response: reqwest::Response) -> Result<()> {
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let text = response
            .text()
            .await
            .context("Failed to read OpenBao response body")?;
        anyhow::bail!("OpenBao API error ({status}): {text}");
    }
}

/// Interval at which the `OpenBao` agent re-renders static secrets.
pub const STATIC_SECRET_RENDER_INTERVAL: &str = "30s";

/// HCL `perms` for secret-bearing rendered files (agent config,
/// responder HMAC, role/secret IDs, tokens, etc.).
pub const TEMPLATE_PERMS_SECRET: &str = "0600";
/// HCL `perms` for public trust material (the CA bundle).
pub const TEMPLATE_PERMS_PUBLIC: &str = "0644";

/// Source, destination, and rendered `perms` for one `template` block in
/// the generated `OpenBao` agent HCL.
///
/// Carrying `perms` per template lets a single agent config mix
/// secret-bearing files (kept at [`TEMPLATE_PERMS_SECRET`]) with public
/// trust material such as the CA bundle (widened to
/// [`TEMPLATE_PERMS_PUBLIC`]). The named fields make the intent explicit
/// at every call site and prevent a positional mistake that would
/// silently widen a secret file's mode.
pub struct TemplateSpec<'a> {
    /// Path to the consul-template source (`.ctmpl`).
    pub source: &'a str,
    /// Path the agent renders the template to.
    pub destination: &'a str,
    /// Octal `perms` string for the rendered file (e.g.
    /// [`TEMPLATE_PERMS_SECRET`] or [`TEMPLATE_PERMS_PUBLIC`]).
    pub perms: &'a str,
}

/// Parameters for [`build_agent_config`].
pub struct AgentConfigParams<'a> {
    /// Vault/`OpenBao` server address.
    pub openbao_addr: &'a str,
    /// Path to the `AppRole` role-ID file.
    pub role_id_path: &'a str,
    /// Path to the `AppRole` secret-ID file.
    pub secret_id_path: &'a str,
    /// Path where the agent writes its token.
    pub token_path: &'a str,
    /// Optional auth mount path (e.g. `"auth/approle"`).
    pub mount_path: Option<&'a str>,
    /// Value for `static_secret_render_interval`.
    pub render_interval: &'a str,
    /// Template blocks to render, each with its own `perms`.
    pub templates: &'a [TemplateSpec<'a>],
    /// Optional path to a CA certificate bundle for TLS verification of
    /// the `OpenBao` server.
    pub ca_cert: Option<&'a str>,
}

/// Builds an `OpenBao` agent HCL configuration string.
#[must_use]
pub fn build_agent_config(params: &AgentConfigParams<'_>) -> String {
    let mount_line = match params.mount_path {
        Some(mp) => format!("\n    mount_path = \"{mp}\""),
        None => String::new(),
    };
    let tls_line = match params.ca_cert {
        Some(path) => format!("\n  ca_cert = \"{path}\""),
        None => String::new(),
    };
    let openbao_addr = params.openbao_addr;
    let role_id_path = params.role_id_path;
    let secret_id_path = params.secret_id_path;
    let token_path = params.token_path;
    let render_interval = params.render_interval;
    let mut config = format!(
        r#"vault {{
  address = "{openbao_addr}"{tls_line}
}}

auto_auth {{
  method "approle" {{{mount_line}
    config = {{
      role_id_file_path = "{role_id_path}"
      secret_id_file_path = "{secret_id_path}"
      remove_secret_id_file_after_reading = false
    }}
  }}
  sink "file" {{
    config = {{
      path = "{token_path}"
    }}
  }}
}}

template_config {{
  static_secret_render_interval = "{render_interval}"
}}
"#
    );
    for spec in params.templates {
        let source_path = spec.source;
        let destination_path = spec.destination;
        let perms = spec.perms;
        write!(
            &mut config,
            r#"
template {{
  source = "{source_path}"
  destination = "{destination_path}"
  perms = "{perms}"
}}
"#
        )
        .expect("write template");
    }
    config
}

#[cfg(test)]
mod wrap_tests {
    use serde_json::json;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn client_with_token(server: &MockServer) -> OpenBaoClient {
        let mut client = OpenBaoClient::new(&server.uri()).expect("client init");
        client.set_token("root-token".to_string());
        client
    }

    #[tokio::test]
    async fn get_json_sends_wrap_ttl_header() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/v1/secret/data/test"))
            .and(header("X-Vault-Token", "root-token"))
            .and(header("X-Vault-Wrap-TTL", "90s"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "wrap_info": {
                    "token": "wrap-get-token",
                    "ttl": 90,
                    "creation_time": "2026-04-12T00:00:00Z",
                    "creation_path": "secret/data/test"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = client_with_token(&server);
        let info: WrappedResponse = client
            .get_json("secret/data/test", true, Some("90s"))
            .await
            .expect("get_json with wrap_ttl should succeed");
        assert_eq!(info.wrap_info.token, "wrap-get-token");
        assert_eq!(info.wrap_info.ttl, 90);
    }

    #[tokio::test]
    async fn create_secret_id_wrapped_sends_header_and_unwraps() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/auth/approle/role/svc-role/secret-id"))
            .and(header("X-Vault-Token", "root-token"))
            .and(header("X-Vault-Wrap-TTL", "30m"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "wrap_info": {
                    "token": "wrap-sid-token",
                    "ttl": 1800,
                    "creation_time": "2026-04-12T00:00:00Z",
                    "creation_path": "auth/approle/role/svc-role/secret-id"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/v1/sys/wrapping/unwrap"))
            .and(header("X-Vault-Token", "wrap-sid-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "secret_id": "unwrapped-secret-abc",
                    "secret_id_accessor": "acc"
                }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = client_with_token(&server);
        let opts = SecretIdOptions {
            num_uses: Some(1),
            ..Default::default()
        };
        let secret_id = client
            .create_secret_id_wrapped("svc-role", &opts, "30m")
            .await
            .expect("create_secret_id_wrapped should succeed");
        assert_eq!(secret_id, "unwrapped-secret-abc");
    }
}

/// Canned-response coverage for the KV v2 metadata listing: the request
/// envelope (a `GET` carrying `list=true`) and the classification of the
/// reply.
#[cfg(test)]
mod list_kv_tests {
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const LIST_PATH: &str = "/v1/secret/metadata/bootroot/services/";

    fn client_with_token(server: &MockServer) -> OpenBaoClient {
        let mut client = OpenBaoClient::new(&server.uri()).expect("client init");
        client.set_token("root-token".to_string());
        client
    }

    async fn mount_list(server: &MockServer, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path(LIST_PATH))
            .and(query_param("list", "true"))
            .and(header("X-Vault-Token", "root-token"))
            .respond_with(response)
            .expect(1)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn list_kv_returns_keys_verbatim_on_success() {
        let server = MockServer::start().await;
        mount_list(
            &server,
            ResponseTemplate::new(200).set_body_json(json!({
                "data": { "keys": ["a/", "b/", "leaf"] }
            })),
        )
        .await;

        let keys = client_with_token(&server)
            .list_kv("secret", "bootroot/services/")
            .await
            .expect("list should succeed");
        assert_eq!(keys, vec!["a/", "b/", "leaf"]);
    }

    #[tokio::test]
    async fn list_kv_returns_empty_on_not_found() {
        let server = MockServer::start().await;
        mount_list(
            &server,
            ResponseTemplate::new(404).set_body_json(json!({ "errors": [] })),
        )
        .await;

        let keys = client_with_token(&server)
            .list_kv("secret", "bootroot/services/")
            .await
            .expect("a not-found listing is empty, not an error");
        assert_eq!(keys, Vec::<String>::new());
    }

    #[tokio::test]
    async fn list_kv_errors_on_forbidden() {
        let server = MockServer::start().await;
        mount_list(
            &server,
            ResponseTemplate::new(403).set_body_json(json!({ "errors": ["permission denied"] })),
        )
        .await;

        let err = client_with_token(&server)
            .list_kv("secret", "bootroot/services/")
            .await
            .expect_err("a 403 must not read as an empty listing");
        assert!(err.to_string().contains("403"), "{err}");
    }

    #[tokio::test]
    async fn list_kv_errors_on_server_error() {
        let server = MockServer::start().await;
        mount_list(
            &server,
            ResponseTemplate::new(500).set_body_json(json!({ "errors": ["boom"] })),
        )
        .await;

        client_with_token(&server)
            .list_kv("secret", "bootroot/services/")
            .await
            .expect_err("a 500 must not read as an empty listing");
    }

    #[tokio::test]
    async fn list_kv_errors_on_body_without_keys() {
        let server = MockServer::start().await;
        mount_list(
            &server,
            ResponseTemplate::new(200).set_body_json(json!({ "data": {} })),
        )
        .await;

        client_with_token(&server)
            .list_kv("secret", "bootroot/services/")
            .await
            .expect_err("a body without data.keys must be an error");
    }
}

/// Canned-response coverage for the absent-only KV v2 create. Wiremock
/// keeps no `OpenBao` state here — each mock returns one fixed body, so
/// what is under test is the request envelope and the classification of
/// the reply, never a simulated CAS engine.
#[cfg(test)]
mod create_if_absent_tests {
    use serde_json::json;
    use wiremock::matchers::{body_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn client_with_token(server: &MockServer) -> OpenBaoClient {
        let mut client = OpenBaoClient::new(&server.uri()).expect("client init");
        client.set_token("root-token".to_string());
        client
    }

    #[tokio::test]
    async fn create_if_absent_sends_cas_zero_envelope_and_reports_the_version() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path(
                "/v1/secret/data/bootroot/services/h1-piglet-001/registrar_binding",
            ))
            .and(header("X-Vault-Token", "root-token"))
            .and(body_json(json!({
                "options": { "cas": 0 },
                "data": { "host": "h1" }
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "version": 1 }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = client_with_token(&server);
        let outcome = client
            .create_kv_if_absent(
                "secret",
                "bootroot/services/h1-piglet-001/registrar_binding",
                json!({ "host": "h1" }),
            )
            .await
            .expect("an absent-only create should succeed");
        assert_eq!(outcome, KvCreateIfAbsent::Created(Some(1)));
    }

    /// A success whose body carries no `data.version` is still a
    /// creation; the version is simply unknown.
    #[tokio::test]
    async fn create_if_absent_reports_created_without_a_version() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/secret/data/claim"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;

        let client = client_with_token(&server);
        let outcome = client
            .create_kv_if_absent("secret", "claim", json!({}))
            .await
            .expect("an empty success body should still be a creation");
        assert_eq!(outcome, KvCreateIfAbsent::Created(None));
    }

    #[tokio::test]
    async fn create_if_absent_classifies_the_exact_cas_mismatch_as_already_exists() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/secret/data/claim"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "errors": ["check-and-set parameter did not match the current version"]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = client_with_token(&server);
        let outcome = client
            .create_kv_if_absent("secret", "claim", json!({ "host": "h1" }))
            .await
            .expect("a CAS mismatch is a result, not an error");
        assert_eq!(outcome, KvCreateIfAbsent::AlreadyExists);
    }

    /// Every other 400 stays an error. A mount that is not KV v2 answers
    /// 400 too, and reading that as "another writer won" would hand a
    /// caller a claim it never made.
    #[tokio::test]
    async fn create_if_absent_preserves_a_different_bad_request_as_an_error() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/secret/data/claim"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "errors": ["check-and-set parameter required for this call"]
            })))
            .expect(1)
            .mount(&server)
            .await;

        let client = client_with_token(&server);
        let err = client
            .create_kv_if_absent("secret", "claim", json!({}))
            .await
            .expect_err("a non-CAS 400 must not be swallowed");
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("check-and-set parameter required"),
            "the underlying 400 must survive, got: {rendered}"
        );
    }
}

#[cfg(test)]
mod secret_id_options_tests {
    use super::*;

    #[test]
    fn default_serializes_to_empty_object() {
        let opts = SecretIdOptions::default();
        let json = serde_json::to_value(&opts).expect("serialize");
        assert_eq!(json, serde_json::json!({}));
    }

    #[test]
    fn serializes_ttl_only() {
        let opts = SecretIdOptions {
            ttl: Some("24h".to_string()),
            ..Default::default()
        };
        let json = serde_json::to_value(&opts).expect("serialize");
        assert_eq!(json, serde_json::json!({"ttl": "24h"}));
    }

    #[test]
    fn serializes_num_uses_only() {
        let opts = SecretIdOptions {
            num_uses: Some(1),
            ..Default::default()
        };
        let json = serde_json::to_value(&opts).expect("serialize");
        assert_eq!(json, serde_json::json!({"num_uses": 1}));
    }

    #[test]
    fn serializes_all_fields() {
        let opts = SecretIdOptions {
            ttl: Some("30m".to_string()),
            num_uses: Some(5),
            metadata: Some(r#"{"source":"rotate"}"#.to_string()),
            token_bound_cidrs: Some(vec!["10.0.0.0/24".to_string()]),
        };
        let json = serde_json::to_value(&opts).expect("serialize");
        assert_eq!(
            json,
            serde_json::json!({
                "ttl": "30m",
                "num_uses": 5,
                "metadata": "{\"source\":\"rotate\"}",
                "token_bound_cidrs": ["10.0.0.0/24"]
            })
        );
    }

    #[test]
    fn omits_none_fields() {
        let opts = SecretIdOptions {
            ttl: Some("1h".to_string()),
            num_uses: None,
            metadata: None,
            token_bound_cidrs: None,
        };
        let json = serde_json::to_value(&opts).expect("serialize");
        let obj = json.as_object().expect("object");
        assert!(obj.contains_key("ttl"));
        assert!(!obj.contains_key("num_uses"));
        assert!(!obj.contains_key("metadata"));
        assert!(!obj.contains_key("token_bound_cidrs"));
    }
}

#[cfg(test)]
mod agent_config_tests {
    use super::*;

    #[test]
    fn without_mount_path() {
        let hcl = build_agent_config(&AgentConfigParams {
            openbao_addr: "http://openbao:8200",
            role_id_path: "/role_id",
            secret_id_path: "/secret_id",
            token_path: "/token",
            mount_path: None,
            render_interval: "30s",
            templates: &[TemplateSpec {
                source: "/tpl.ctmpl",
                destination: "/out.toml",
                perms: TEMPLATE_PERMS_SECRET,
            }],
            ca_cert: None,
        });
        assert!(hcl.contains(r#"address = "http://openbao:8200""#));
        assert!(hcl.contains("role_id_file_path = \"/role_id\""));
        assert!(!hcl.contains("mount_path"));
        assert!(!hcl.contains("ca_cert"));
        assert!(hcl.contains(r#"static_secret_render_interval = "30s""#));
        assert!(hcl.contains(r#"source = "/tpl.ctmpl""#));
        assert!(hcl.contains(r#"perms = "0600""#));
    }

    #[test]
    fn with_mount_path() {
        let hcl = build_agent_config(&AgentConfigParams {
            openbao_addr: "http://openbao:8200",
            role_id_path: "/role_id",
            secret_id_path: "/secret_id",
            token_path: "/token",
            mount_path: Some("auth/approle"),
            render_interval: "30s",
            templates: &[TemplateSpec {
                source: "/tpl.ctmpl",
                destination: "/out.toml",
                perms: TEMPLATE_PERMS_SECRET,
            }],
            ca_cert: None,
        });
        assert!(hcl.contains(r#"mount_path = "auth/approle""#));
    }

    #[test]
    fn multiple_templates() {
        let hcl = build_agent_config(&AgentConfigParams {
            openbao_addr: "http://openbao:8200",
            role_id_path: "/role_id",
            secret_id_path: "/secret_id",
            token_path: "/token",
            mount_path: None,
            render_interval: "30s",
            templates: &[
                TemplateSpec {
                    source: "/a.ctmpl",
                    destination: "/a.out",
                    perms: TEMPLATE_PERMS_SECRET,
                },
                TemplateSpec {
                    source: "/b.ctmpl",
                    destination: "/b.out",
                    perms: TEMPLATE_PERMS_PUBLIC,
                },
            ],
            ca_cert: None,
        });
        assert!(hcl.contains(r#"source = "/a.ctmpl""#));
        assert!(hcl.contains(r#"source = "/b.ctmpl""#));
    }

    #[test]
    fn per_template_perms_vary_by_spec() {
        let hcl = build_agent_config(&AgentConfigParams {
            openbao_addr: "http://openbao:8200",
            role_id_path: "/role_id",
            secret_id_path: "/secret_id",
            token_path: "/token",
            mount_path: None,
            render_interval: "30s",
            templates: &[
                TemplateSpec {
                    source: "/agent.ctmpl",
                    destination: "/agent.toml",
                    perms: TEMPLATE_PERMS_SECRET,
                },
                TemplateSpec {
                    source: "/ca-bundle.ctmpl",
                    destination: "/ca-bundle.pem",
                    perms: TEMPLATE_PERMS_PUBLIC,
                },
            ],
            ca_cert: None,
        });
        // The secret-bearing agent config stays 0600.
        assert!(hcl.contains("  destination = \"/agent.toml\"\n  perms = \"0600\""));
        // The public CA bundle is widened to 0644 so non-root consumers
        // in separate containers can read the bind-mounted file.
        assert!(hcl.contains("  destination = \"/ca-bundle.pem\"\n  perms = \"0644\""));
    }

    #[test]
    fn with_ca_cert() {
        let hcl = build_agent_config(&AgentConfigParams {
            openbao_addr: "https://openbao:8200",
            role_id_path: "/role_id",
            secret_id_path: "/secret_id",
            token_path: "/token",
            mount_path: Some("auth/approle"),
            render_interval: "30s",
            templates: &[TemplateSpec {
                source: "/tpl.ctmpl",
                destination: "/out.toml",
                perms: TEMPLATE_PERMS_SECRET,
            }],
            ca_cert: Some("/certs/ca-bundle.pem"),
        });
        assert!(hcl.contains(r#"address = "https://openbao:8200""#));
        assert!(hcl.contains(r#"ca_cert = "/certs/ca-bundle.pem""#));
    }

    #[test]
    fn without_ca_cert() {
        let hcl = build_agent_config(&AgentConfigParams {
            openbao_addr: "http://openbao:8200",
            role_id_path: "/role_id",
            secret_id_path: "/secret_id",
            token_path: "/token",
            mount_path: None,
            render_interval: "30s",
            templates: &[TemplateSpec {
                source: "/tpl.ctmpl",
                destination: "/out.toml",
                perms: TEMPLATE_PERMS_SECRET,
            }],
            ca_cert: None,
        });
        assert!(!hcl.contains("ca_cert"));
    }
}

/// End-to-end HTTPS tests proving that [`OpenBaoClient::with_pem_trust`]
/// verifies against the artifact-embedded CA and rejects unknown CAs.
#[cfg(test)]
mod tls_integration_tests {
    use std::sync::{Arc, Mutex};

    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
    use rustls::NamedGroup;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    struct TestCa {
        cert: rcgen::Certificate,
        issuer: Issuer<'static, KeyPair>,
    }

    impl TestCa {
        fn generate() -> Self {
            let key = KeyPair::generate().expect("generate CA key");
            let mut params = CertificateParams::new(Vec::new()).expect("cert params");
            params
                .distinguished_name
                .push(DnType::CommonName, "Test CA");
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let cert = params.self_signed(&key).expect("self-signed CA");
            let issuer = Issuer::new(params, key);
            Self { cert, issuer }
        }

        fn pem(&self) -> String {
            self.cert.pem()
        }

        fn sign_server_cert(&self) -> ServerCert {
            let key = KeyPair::generate().expect("generate server key");
            let mut params =
                CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
            params
                .distinguished_name
                .push(DnType::CommonName, "localhost");
            params.is_ca = IsCa::NoCa;
            let cert = params
                .signed_by(&key, &self.issuer)
                .expect("signed server cert");
            ServerCert {
                cert_der: cert.der().to_vec(),
                key_der: key.serialize_der(),
            }
        }

        fn sign_intermediate(&self, common_name: &str) -> TestIntermediate {
            let key = KeyPair::generate().expect("generate intermediate key");
            let mut params = CertificateParams::new(Vec::new()).expect("cert params");
            params
                .distinguished_name
                .push(DnType::CommonName, common_name);
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let cert = params
                .signed_by(&key, &self.issuer)
                .expect("signed intermediate cert");
            let issuer = Issuer::new(params, key);
            TestIntermediate { cert, issuer }
        }
    }

    /// CA-issued intermediate used to simulate the step-ca topology:
    /// the `OpenBao` server cert is signed by this intermediate, not
    /// directly by the root.
    struct TestIntermediate {
        cert: rcgen::Certificate,
        issuer: Issuer<'static, KeyPair>,
    }

    impl TestIntermediate {
        fn pem(&self) -> String {
            self.cert.pem()
        }

        fn sign_server_cert(&self) -> ServerCert {
            let key = KeyPair::generate().expect("generate server key");
            let mut params =
                CertificateParams::new(vec!["localhost".to_string()]).expect("cert params");
            params
                .distinguished_name
                .push(DnType::CommonName, "localhost");
            params.is_ca = IsCa::NoCa;
            let cert = params
                .signed_by(&key, &self.issuer)
                .expect("signed server cert");
            ServerCert {
                cert_der: cert.der().to_vec(),
                key_der: key.serialize_der(),
            }
        }
    }

    struct ServerCert {
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
    }

    /// Starts a minimal HTTPS server that returns `200 OK` for every
    /// request. Returns the port on `127.0.0.1`.
    async fn start_tls_server(server: ServerCert) -> u16 {
        start_recording_tls_server(server).await.0
    }

    /// [`start_tls_server`], also returning the key exchange group each
    /// completed handshake negotiated, in order.
    async fn start_recording_tls_server(
        server: ServerCert,
    ) -> (u16, Arc<Mutex<Vec<Option<NamedGroup>>>>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert = CertificateDer::from(server.cert_der);
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server.key_der));

        let config = rustls::ServerConfig::builder_with_provider(Arc::clone(
            rustls::crypto::CryptoProvider::get_default()
                .expect("the process-default CryptoProvider is installed"),
        ))
        .with_safe_default_protocol_versions()
        .expect("the process-default provider supports the default protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server TLS config");

        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local addr").port();
        let groups = Arc::new(Mutex::new(Vec::new()));

        let recorded = Arc::clone(&groups);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let recorded = Arc::clone(&recorded);
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    recorded.lock().expect("group log").push(
                        tls.get_ref()
                            .1
                            .negotiated_key_exchange_group()
                            .map(rustls::crypto::SupportedKxGroup::name),
                    );
                    let mut buf = vec![0u8; 4096];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 200 OK\r\n\
                              Content-Length: 0\r\n\
                              Connection: close\r\n\r\n",
                        )
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        (port, groups)
    }

    #[tokio::test]
    async fn with_pem_trust_validates_against_artifact_ca() {
        let ca = TestCa::generate();
        let server_cert = ca.sign_server_cert();
        let (port, groups) = start_recording_tls_server(server_cert).await;

        let client =
            OpenBaoClient::with_pem_trust(&format!("https://localhost:{port}"), &ca.pem(), &[])
                .expect("client with correct CA");

        client
            .health_check()
            .await
            .expect("health check should pass with artifact CA");

        // The handshake negotiated the hybrid post-quantum key exchange.
        assert_eq!(
            *groups.lock().expect("group log"),
            [Some(NamedGroup::X25519MLKEM768)]
        );
    }

    #[tokio::test]
    async fn with_pem_trust_rejects_unknown_ca() {
        let ca = TestCa::generate();
        let wrong_ca = TestCa::generate();
        let server_cert = ca.sign_server_cert();
        let port = start_tls_server(server_cert).await;

        let client = OpenBaoClient::with_pem_trust(
            &format!("https://localhost:{port}"),
            &wrong_ca.pem(),
            &[],
        )
        .expect("client with wrong CA");

        client
            .health_check()
            .await
            .expect_err("health check should fail with wrong CA");
    }

    /// Proves `with_local_trust` reads the step-ca root bundle from
    /// `<secrets_dir>/certs/root_ca.crt` so HTTPS verification succeeds
    /// against a server cert signed by that same CA — the path post-init
    /// `service add` and reinit's second `init` pass take when `openbao_url`
    /// is `https://...`.
    #[tokio::test]
    async fn with_local_trust_loads_step_ca_bundle_for_https() {
        let ca = TestCa::generate();
        let server_cert = ca.sign_server_cert();
        let port = start_tls_server(server_cert).await;

        let secrets_dir = tempfile::tempdir().expect("tempdir");
        let certs_dir = secrets_dir.path().join("certs");
        std::fs::create_dir_all(&certs_dir).expect("create certs dir");
        std::fs::write(certs_dir.join("root_ca.crt"), ca.pem()).expect("write root_ca.crt");

        let client = OpenBaoClient::with_local_trust(
            &format!("https://localhost:{port}"),
            secrets_dir.path(),
            false,
        )
        .expect("client with local trust");

        client
            .health_check()
            .await
            .expect("health check should pass with step-ca root from secrets_dir");
    }

    /// Proves `with_local_trust` also picks up `intermediate_ca.crt` so
    /// a leaf-only server cert (the form `step certificate create` writes
    /// for `OpenBao`'s TLS) verifies against a trust store that anchors on
    /// the step-ca intermediate.  Anchoring on the root alone would leave
    /// rustls unable to bridge leaf → intermediate when the server does
    /// not present a chain.
    #[tokio::test]
    async fn with_local_trust_accepts_leaf_signed_by_intermediate_with_leaf_only_server() {
        let root = TestCa::generate();
        let intermediate = root.sign_intermediate("Test Intermediate");
        let server_cert = intermediate.sign_server_cert();
        let port = start_tls_server(server_cert).await;

        let secrets_dir = tempfile::tempdir().expect("tempdir");
        let certs_dir = secrets_dir.path().join("certs");
        std::fs::create_dir_all(&certs_dir).expect("create certs dir");
        std::fs::write(certs_dir.join("root_ca.crt"), root.pem()).expect("write root_ca.crt");
        std::fs::write(certs_dir.join("intermediate_ca.crt"), intermediate.pem())
            .expect("write intermediate_ca.crt");

        let client = OpenBaoClient::with_local_trust(
            &format!("https://localhost:{port}"),
            secrets_dir.path(),
            false,
        )
        .expect("client with local trust");

        client
            .health_check()
            .await
            .expect("health check should pass when intermediate is in the trust store");
    }

    /// Proves the helper degrades gracefully when no bundle exists: the
    /// HTTP path (loopback before TLS is enabled) and the externally-
    /// trusted HTTPS path keep using the default client.
    #[tokio::test]
    async fn with_local_trust_falls_back_to_default_when_bundle_missing() {
        let secrets_dir = tempfile::tempdir().expect("tempdir");

        // HTTP URL: always uses the default client.
        let plain =
            OpenBaoClient::with_local_trust("http://127.0.0.1:1", secrets_dir.path(), false)
                .expect("http client");
        assert_eq!(plain.base_url, "http://127.0.0.1:1");

        // HTTPS URL with no bundle: still constructs (system roots), so
        // an externally-trusted endpoint keeps working.  We don't drive a
        // request here — just prove construction succeeds.
        let external =
            OpenBaoClient::with_local_trust("https://example.invalid", secrets_dir.path(), false)
                .expect("https client with no bundle still constructs");
        assert_eq!(external.base_url, "https://example.invalid");
    }
}

#[cfg(test)]
mod timeout_tests {
    use std::time::Duration;

    use tokio::net::TcpListener;

    use super::*;

    /// A stalling server: accepts the connection and holds every socket
    /// open forever without ever writing a response, so a client with no
    /// request timeout would hang indefinitely.
    async fn spawn_stalling_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalling listener");
        let addr = listener.local_addr().expect("stalling listener addr");
        tokio::spawn(async move {
            // Retain each accepted stream so the connection stays open (a
            // dropped stream would send RST and unblock the client early);
            // the loop ends when accept() errors.
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        format!("http://{addr}")
    }

    /// Confirms the request timeout constant is wired into the client: a
    /// read against a server that accepts and stalls fails within the
    /// bound instead of hanging. Runs under paused time so the virtual
    /// clock auto-advances to the timeout without a real 30s wait.
    #[tokio::test(start_paused = true)]
    async fn read_fails_within_request_timeout_when_server_stalls() {
        let url = spawn_stalling_server().await;
        let mut client = OpenBaoClient::new(&url).expect("client init");
        client.set_token("token".to_string());

        let start = tokio::time::Instant::now();
        let result = client.try_read_kv("secret", "bootroot/stall").await;
        let elapsed = start.elapsed();

        assert!(result.is_err(), "a stalled read must fail rather than hang");
        assert!(
            elapsed <= crate::tls::OPENBAO_REQUEST_TIMEOUT + Duration::from_secs(1),
            "read should time out within the request bound, took {elapsed:?}"
        );
    }
}

/// The `auth/cert` surface the bootroot-internal registrar credential
/// authenticates through.
#[cfg(test)]
mod cert_auth_tests {
    use serde_json::json;
    use wiremock::matchers::{header_exists, method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    use super::{CertLogin, OpenBaoClient, VAULT_TOKEN_HEADER};

    const MOUNT: &str = "cert";
    const ENTRY: &str = "bootroot-registrar-internal";
    const LEAF_PEM: &str = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n";
    const SAN: &str = "001.bootroot-registrar-internal.h1.example.internal";

    fn root_client(server: &MockServer) -> OpenBaoClient {
        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token("root-token".to_string());
        client
    }

    /// The entry binds the one leaf, the one fixed SAN and the one
    /// exact-allowlist policy — and nothing else. `certificate` is the
    /// leaf it was handed, verbatim: a CA there would accept every leaf
    /// of that CA carrying the SAN. `token_no_default_policy` is what
    /// keeps the issued token off `default`, so the allowlist really is
    /// the whole grant.
    #[tokio::test]
    async fn the_entry_binds_the_leaf_the_san_and_one_policy() {
        let server = MockServer::start().await;
        let captured = std::sync::Arc::new(std::sync::Mutex::new(None));
        let sink = std::sync::Arc::clone(&captured);
        Mock::given(method("POST"))
            .and(path(format!("/v1/auth/{MOUNT}/certs/{ENTRY}")))
            .respond_with(move |request: &Request| {
                *sink.lock().expect("capture") =
                    Some(serde_json::from_slice::<serde_json::Value>(&request.body).expect("json"));
                ResponseTemplate::new(204)
            })
            .mount(&server)
            .await;

        root_client(&server)
            .write_cert_auth_entry(MOUNT, ENTRY, LEAF_PEM, SAN, &[ENTRY], "1h")
            .await
            .expect("the entry must be written");

        let body = captured.lock().expect("capture").clone().expect("a body");
        assert_eq!(body["certificate"], LEAF_PEM);
        // Every field the entry carries, and no other: pinning the leaf
        // adds none and removes none.
        let mut fields: Vec<&str> = body
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            [
                "allowed_common_names",
                "allowed_dns_sans",
                "certificate",
                "display_name",
                "token_max_ttl",
                "token_no_default_policy",
                "token_policies",
                "token_ttl",
            ]
        );
        assert_eq!(body["allowed_dns_sans"], SAN);
        assert_eq!(body["allowed_common_names"], SAN);
        assert_eq!(body["token_policies"], json!([ENTRY]));
        assert_eq!(body["token_no_default_policy"], json!(true));
        assert_eq!(body["token_ttl"], "1h");
        assert_eq!(body["token_max_ttl"], "1h");
        // Nothing that would widen the entry beyond the one name.
        for widened in [
            "allowed_organizational_units",
            "allowed_uri_sans",
            "allowed_email_sans",
            "required_extensions",
            "token_bound_cidrs",
        ] {
            assert!(body.get(widened).is_none(), "{widened}");
        }
    }

    /// The mount is enabled only when it is absent, and the return value
    /// is what tells a rollback whether it may disable it again.
    #[tokio::test]
    async fn the_mount_is_enabled_only_when_absent() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/sys/auth"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "approle/": { "type": "approle" } }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sys/auth/cert"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        assert!(
            root_client(&server)
                .ensure_cert_auth(MOUNT)
                .await
                .expect("enable")
        );

        let present = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/sys/auth"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "cert/": { "type": "cert" } }
            })))
            .mount(&present)
            .await;
        assert!(
            !root_client(&present)
                .ensure_cert_auth(MOUNT)
                .await
                .expect("already mounted")
        );
    }

    /// The check and the enable are two requests, so another actor can
    /// mount the backend in between. The postcondition — that `cert` is
    /// mounted — still holds, so the lost race converges to `false`
    /// rather than aborting a provisioning run: the mount is there, and
    /// this call is not what put it there, which is what a rollback has
    /// to be told so it leaves the backend alone.
    #[tokio::test]
    async fn a_lost_mount_race_converges_rather_than_failing() {
        let server = MockServer::start().await;
        // The listing this call sees is the one taken before the other
        // actor mounted it.
        Mock::given(method("GET"))
            .and(path("/v1/sys/auth"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": { "approle/": { "type": "approle" } }
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sys/auth/cert"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "errors": ["path is already in use at cert/"]
            })))
            .mount(&server)
            .await;
        assert!(
            !root_client(&server)
                .ensure_cert_auth(MOUNT)
                .await
                .expect("a lost race is not a failure")
        );
    }

    /// Any other rejection is still a failure: only the already-mounted
    /// body is tolerated, so a genuine refusal is not read as success.
    #[tokio::test]
    async fn another_enable_rejection_still_fails() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/sys/auth"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": {} })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/sys/auth/cert"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "errors": ["permission denied"]
            })))
            .mount(&server)
            .await;
        let err = root_client(&server)
            .ensure_cert_auth(MOUNT)
            .await
            .expect_err("a refused enable must fail");
        assert!(format!("{err:#}").contains("403"), "{err:#}");
    }

    /// The login carries no bearer token: the credential is the TLS
    /// client certificate, and sending a token here would defeat the
    /// point of the whole mechanism.
    #[tokio::test]
    async fn the_certificate_login_sends_no_token_header() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/auth/{MOUNT}/login")))
            .and(header_exists(VAULT_TOKEN_HEADER))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/auth/{MOUNT}/login")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "auth": { "client_token": "s.tok", "lease_duration": 900 }
            })))
            .mount(&server)
            .await;

        // A client that *does* hold a token still must not send it.
        let login = root_client(&server)
            .login_cert(MOUNT, ENTRY)
            .await
            .expect("certificate login");
        assert_eq!(login.client_token.expose(), "s.tok");
        assert_eq!(login.lease_duration_secs, 900);
        assert!(!format!("{login:?}").contains("s.tok"));
    }

    /// The token never becomes a bare `String` between the wire and
    /// `set_token`, so a derived `Debug` on anything holding the login —
    /// or on the client the token was set into — cannot print it.
    #[tokio::test]
    async fn a_derived_debug_cannot_reveal_a_certificate_login_token() {
        #[derive(Debug)]
        struct Holder {
            // Read only through the `Debug` this test is about.
            #[allow(dead_code)]
            login: CertLogin,
        }

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/v1/auth/{MOUNT}/login")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "auth": { "client_token": "s.secret-cert-token", "lease_duration": 900 }
            })))
            .mount(&server)
            .await;

        let login = OpenBaoClient::new(&server.uri())
            .expect("client")
            .login_cert(MOUNT, ENTRY)
            .await
            .expect("certificate login");

        let mut client = OpenBaoClient::new(&server.uri()).expect("client");
        client.set_token(login.client_token.clone());
        let client_rendered = format!("{client:?}");
        assert!(
            !client_rendered.contains("s.secret-cert-token"),
            "{client_rendered}"
        );
        assert!(client_rendered.contains("<redacted>"), "{client_rendered}");

        let rendered = format!("{:?}", Holder { login });
        assert!(!rendered.contains("s.secret-cert-token"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
    }
}

/// The status a failed `AppRole` login reports beside its unchanged
/// error.
#[cfg(test)]
mod approle_login_status_tests {
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::OpenBaoClient;

    async fn server_answering(status: u16, body: &str) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/approle/login"))
            .respond_with(ResponseTemplate::new(status).set_body_string(body))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn a_refused_login_reports_its_status_and_keeps_the_error_text() {
        let body = r#"{"errors":["invalid role or secret ID"]}"#;
        let server = server_answering(400, body).await;
        let client = OpenBaoClient::new(&server.uri()).expect("client");

        let failure = client
            .login_approle_with_status("role", "secret")
            .await
            .expect_err("a 400 must fail the login");
        assert_eq!(failure.status(), Some(400));
        let plain = client
            .login_approle("role", "secret")
            .await
            .expect_err("a 400 must fail the login");
        let reported = failure.into_error();
        assert_eq!(format!("{reported:#}"), format!("{plain:#}"));
        assert_eq!(
            reported.chain().last().map(ToString::to_string).as_deref(),
            Some(format!("OpenBao API error (400 Bad Request): {body}").as_str())
        );
    }

    #[tokio::test]
    async fn a_sealed_answer_reports_503() {
        let server = server_answering(503, r#"{"errors":["Vault is sealed"]}"#).await;
        let client = OpenBaoClient::new(&server.uri()).expect("client");

        let failure = client
            .login_approle_with_status("role", "secret")
            .await
            .expect_err("a 503 must fail the login");
        assert_eq!(failure.status(), Some(503));
    }

    #[tokio::test]
    async fn an_unparseable_success_reports_its_2xx_status() {
        let server = server_answering(200, "not json").await;
        let client = OpenBaoClient::new(&server.uri()).expect("client");

        let failure = client
            .login_approle_with_status("role", "secret")
            .await
            .expect_err("an unparseable body must fail the login");
        assert_eq!(failure.status(), Some(200));
    }

    #[tokio::test]
    async fn a_login_with_no_response_reports_no_status() {
        // Bound and released, so nothing is listening on the port.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let client = OpenBaoClient::new(&format!("http://{addr}")).expect("client");

        let failure = client
            .login_approle_with_status("role", "secret")
            .await
            .expect_err("a refused connection must fail the login");
        assert_eq!(failure.status(), None);
        assert_eq!(
            failure.into_error().to_string(),
            "OpenBao request failed: auth/approle/login"
        );
    }

    #[tokio::test]
    async fn a_successful_login_returns_the_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/auth/approle/login"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "auth": { "client_token": "s.token" }
            })))
            .mount(&server)
            .await;
        let client = OpenBaoClient::new(&server.uri()).expect("client");

        let token = client
            .login_approle_with_status("role", "secret")
            .await
            .expect("login");
        assert_eq!(token, "s.token");
    }
}
