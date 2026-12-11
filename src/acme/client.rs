use anyhow::{Context, Result};
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use aws_lc_rs::hmac;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::acme::types::{Authorization, Order};
use crate::config::{AcmeSettings, TrustSettings};
use crate::eab::EabCredentials;
use crate::fs_util::{self, RootedOwner, SecretsTree};
use crate::tls::{build_bootstrap_client_config, build_http_client};

const ALG_ES256: &str = "ES256";
const ALG_HS256: &str = "HS256";
const CRV_P256: &str = "P-256";
const KTY_EC: &str = "EC";
const CONTENT_TYPE_JOSE_JSON: &str = "application/jose+json";
const HEADER_REPLAY_NONCE: &str = "replay-nonce";
const SCHEME_HTTP: &str = "http";
const SCHEME_HTTPS: &str = "https";

/// Length of an uncompressed P-256 public key: 1-byte prefix + two
/// 32-byte coordinates.
const EC_P256_UNCOMPRESSED_LEN: usize = 65;
/// Prefix byte indicating an uncompressed EC point (SEC 1, §2.3.3).
const EC_UNCOMPRESSED_PREFIX: u8 = 0x04;
/// Length of a single P-256 coordinate (32 bytes for a 256-bit curve).
const EC_P256_COORD_LEN: usize = 32;
/// JSON field the persisted ACME account key is stored under.
const ACCOUNT_KEY_FIELD: &str = "account_key_pkcs8";

/// Decodes the PKCS#8 key out of a persisted ACME account key's
/// contents.
///
/// `None` for anything that is not the JSON object this module writes,
/// with the key under [`ACCOUNT_KEY_FIELD`] in standard base64. Never
/// quotes the contents.
fn decode_account_key(contents: &str) -> Option<Vec<u8>> {
    let parsed: serde_json::Value = serde_json::from_str(contents).ok()?;
    let encoded = parsed.get(ACCOUNT_KEY_FIELD)?.as_str()?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
}

/// Reports whether `contents` is a persisted ACME account key in the
/// form this module writes and reads back.
///
/// The check a caller carrying an existing account key into a new set
/// makes before it does: a file that would be refused at the next order
/// is one to replace, not to keep.
#[must_use]
pub fn is_account_key(contents: &str) -> bool {
    decode_account_key(contents).is_some()
}

/// Generates a fresh ACME account key and returns it in its persisted
/// form.
///
/// Returns the file contents with the key's PKCS#8 bytes, so the one
/// routine that knows the format serves both the client that creates its
/// own key on first use and a provisioning step that stages one ahead
/// of it. Nothing is registered with the CA here: an account is
/// registered by the first order placed under the key.
///
/// # Errors
///
/// Returns an error if the key cannot be generated or serialized.
fn generate_account_key(rng: &SystemRandom) -> Result<(String, Vec<u8>)> {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, rng)
        .map_err(|_| anyhow::anyhow!("Failed to generate account key"))?;
    let payload = serde_json::to_string_pretty(&serde_json::json!({
        ACCOUNT_KEY_FIELD: base64::engine::general_purpose::STANDARD.encode(pkcs8.as_ref()),
    }))
    .context("serializing the ACME account key")?;
    Ok((payload, pkcs8.as_ref().to_vec()))
}

/// Creates a new persistent ACME account key, in the form
/// `account_key_path` holds.
///
/// The contents are a secret: write them at `0600` and nowhere else.
///
/// # Errors
///
/// Returns an error if the key cannot be generated or serialized.
pub fn create_account_key() -> Result<String> {
    generate_account_key(&SystemRandom::new()).map(|(contents, _)| contents)
}

/// Loads the persistent ACME account key at `path`, creating it once if
/// it is not there yet.
///
/// The file is written atomically at `0600` before it is ever read back,
/// so the key is never observable at the final path under a wider mode.
/// A profile that sets `account_key_path` keeps one ACME account across
/// renewals; one that does not keeps the ephemeral-key behaviour it has
/// always had.
///
/// With `tree` rooted and `path` below its anchor — the registrar
/// endpoint daemon run as root over a `secrets/` another account owns —
/// the key is read and created through the handle, following no name:
/// the read replaces the existence probe (`NotFound` creates the key),
/// and the creation publishes into the existing directory, creating
/// none, with the mode, owner and flush the path-based write gives it.
///
/// # Errors
///
/// Returns an error if the key cannot be generated, written, read, or
/// decoded. The error never quotes the file's contents.
fn load_or_create_account_key(
    path: &std::path::Path,
    rng: &SystemRandom,
    tree: Option<&SecretsTree>,
) -> Result<Vec<u8>> {
    if let Some(tree) = tree.filter(|tree| fs_util::takes_rooted_branch(tree, path)) {
        return load_or_create_account_key_in(tree, path, rng);
    }
    if path.exists() {
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("reading the ACME account key at {}", path.display()))?;
        return parse_account_key_file(&contents, path);
    }

    let (payload, pkcs8) = generate_account_key(rng)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    fs_util::atomic_write_blocking(
        fs_util::Destination::bootroot_owned(path),
        payload.as_bytes(),
        fs_util::StagedMode::Policy(fs_util::KEY_FILE_MODE),
    )
    .with_context(|| format!("writing the ACME account key at {}", path.display()))?;
    Ok(pkcs8)
}

/// The rooted half of [`load_or_create_account_key`]. Blocking.
fn load_or_create_account_key_in(
    tree: &SecretsTree,
    path: &std::path::Path,
    rng: &SystemRandom,
) -> Result<Vec<u8>> {
    match tree.read(path) {
        Ok(bytes) => {
            let contents = String::from_utf8(bytes).map_err(|_| {
                anyhow::anyhow!(
                    "reading the ACME account key at {}: it is not UTF-8",
                    path.display()
                )
            })?;
            return parse_account_key_file(&contents, path);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(anyhow::Error::new(err))
                .with_context(|| format!("reading the ACME account key at {}", path.display()));
        }
    }
    let (payload, pkcs8) = generate_account_key(rng)?;
    tree.publish(
        fs_util::Destination::bootroot_owned(path),
        payload.as_bytes(),
        fs_util::StagedMode::Policy(fs_util::KEY_FILE_MODE),
        RootedOwner::Destination,
        fs_util::StagedDurability::FlushDirectory,
    )
    .with_context(|| format!("writing the ACME account key at {}", path.display()))?;
    Ok(pkcs8)
}

/// Decodes the PKCS#8 key out of the persisted account key read from
/// `path`, naming `path` and never quoting the contents.
fn parse_account_key_file(contents: &str, path: &std::path::Path) -> Result<Vec<u8>> {
    let parsed: serde_json::Value = serde_json::from_str(contents)
        .with_context(|| format!("parsing the ACME account key at {}", path.display()))?;
    let encoded = parsed
        .get(ACCOUNT_KEY_FIELD)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "the ACME account key at {} carries no `{ACCOUNT_KEY_FIELD}` field",
                path.display()
            )
        })?;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .with_context(|| format!("decoding the ACME account key at {}", path.display()))
}

#[derive(Debug, Deserialize, Clone)]
struct Directory {
    #[serde(rename = "newNonce")]
    nonce: String,
    #[serde(rename = "newAccount")]
    account: String,
    #[serde(rename = "newOrder")]
    order: String,
}

pub(crate) struct AcmeClient {
    client: Client,
    external_classical_allowed: Option<bool>,
    directory_url: String,
    directory: Option<Directory>,
    key_pair: EcdsaKeyPair,
    key_id: Option<String>,
    nonce: Option<String>,
    directory_fetch_attempts: u64,
    directory_fetch_base_delay_secs: u64,
    directory_fetch_max_delay_secs: u64,
}

impl AcmeClient {
    /// Creates a new `AcmeClient` instance.
    ///
    /// # Errors
    /// Returns error if account key generation fails or HTTP client build fails.
    #[cfg(test)]
    pub(crate) fn new(
        directory_url: String,
        settings: &AcmeSettings,
        trust: &TrustSettings,
    ) -> Result<Self> {
        Self::new_with_bootstrap(directory_url, settings, trust, None, None)
    }

    /// Creates an ACME client for the registrar bundle-repair path.
    ///
    /// `bootstrap_pins` is used only while the configured output bundle is
    /// absent or has no parseable certificates.  It never reads that bundle.
    ///
    /// `tree` is the registrar endpoint daemon's handle on the secrets
    /// directory, through which a rooted daemon reads and creates the
    /// account key below it; `None` for every other caller.
    pub(crate) fn new_with_bootstrap(
        directory_url: String,
        settings: &AcmeSettings,
        trust: &TrustSettings,
        bootstrap_pins: Option<&[String]>,
        tree: Option<&SecretsTree>,
    ) -> Result<Self> {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = match settings.account_key_path.as_deref() {
            Some(path) => load_or_create_account_key(path, &rng, tree)?,
            None => EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|_| anyhow::anyhow!("Failed to generate account key"))?
                .as_ref()
                .to_vec(),
        };
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8)
            .map_err(|_| anyhow::anyhow!("Failed to parse the ACME account key"))?;
        let client = match bootstrap_pins {
            Some(pins) => Client::builder()
                .use_preconfigured_tls(build_bootstrap_client_config(pins)?)
                .build()
                .context("Failed to build bootstrap HTTP client")?,
            None => build_http_client(trust)?,
        };

        Ok(Self {
            external_classical_allowed: (bootstrap_pins.is_none()
                && trust.ca_bundle_path.is_none())
            .then_some(trust.allow_classical_key_exchange),
            client,
            directory_url,
            directory: None,
            key_pair,
            key_id: None,
            nonce: None,
            directory_fetch_attempts: settings.directory_fetch_attempts,
            directory_fetch_base_delay_secs: settings.directory_fetch_base_delay_secs,
            directory_fetch_max_delay_secs: settings.directory_fetch_max_delay_secs,
        })
    }

    fn transport_error(&self, error: reqwest::Error) -> anyhow::Error {
        match self.external_classical_allowed {
            Some(allowed) => crate::tls::external::classify_external_error(
                error,
                crate::tls::external::ExternalPeer::Acme,
                allowed,
            ),
            None => error.into(),
        }
    }

    fn b64(data: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
    }

    /// Fetches the ACME directory and caches it.
    ///
    /// # Errors
    /// Returns error if the directory fetch or JSON parsing fails.
    pub(crate) async fn fetch_directory(&mut self) -> Result<()> {
        if self.directory.is_some() {
            return Ok(());
        }
        let directory_url = Self::enforce_https(&self.directory_url)?;
        info!("Fetching ACME directory from {}", directory_url);
        let mut last_err = None;
        let mut delay_secs = self.directory_fetch_base_delay_secs;
        for attempt in 1..=self.directory_fetch_attempts {
            let resp = self
                .client
                .get(directory_url.clone())
                .send()
                .await
                .map_err(|error| self.transport_error(error));
            match resp {
                Ok(resp) => match resp.json::<Directory>().await {
                    Ok(dir) => {
                        self.directory = Some(dir);
                        return Ok(());
                    }
                    Err(err) => {
                        last_err = Some(err.into());
                    }
                },
                Err(err) => {
                    if crate::tls::external::is_identified_handshake_failure(&err) {
                        return Err(err);
                    }
                    last_err = Some(err);
                }
            }

            if attempt < self.directory_fetch_attempts {
                warn!(
                    "ACME directory fetch failed (attempt {}/{}), retrying in {}s...",
                    attempt, self.directory_fetch_attempts, delay_secs
                );
                tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
                delay_secs = delay_secs
                    .saturating_mul(2)
                    .min(self.directory_fetch_max_delay_secs);
            }
        }

        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("Directory fetch failed")))
    }

    /// Fetches a nonce for JWS requests.
    ///
    /// # Errors
    /// Returns error if the nonce request fails or the response is missing a nonce.
    pub(crate) async fn get_nonce(&mut self) -> Result<String> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }

        self.fetch_directory().await?;
        let dir = self
            .directory
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Directory not loaded"))?;

        let nonce_url = Self::enforce_https(&dir.nonce)?;
        let resp = self
            .client
            .head(nonce_url)
            .send()
            .await
            .map_err(|error| self.transport_error(error))?;
        let nonce = resp
            .headers()
            .get(HEADER_REPLAY_NONCE)
            .context("Missing Replay-Nonce header")?
            .to_str()?
            .to_string();
        Ok(nonce)
    }

    /// Registers a new account with the ACME server.
    ///
    /// # Errors
    /// Returns error if ACME API fails or EAB data is invalid.
    pub(crate) async fn register_account(
        &mut self,
        contact: &[String],
        eab_creds: Option<&EabCredentials>,
    ) -> Result<()> {
        self.fetch_directory().await?;
        let url = self
            .directory
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Directory not loaded"))?
            .account
            .clone();

        let mut payload = serde_json::json!({
            "termsOfServiceAgreed": true,
            "contact": contact
        });

        if let Some(creds) = eab_creds {
            let binding = self.external_account_binding(&url, creds)?;
            payload["externalAccountBinding"] = binding;
        }

        info!("Registering account...");
        let resp = self.signed_post(&url, Some(&payload)).await?;
        let resp = check_response(resp, "Account registration").await?;

        let kid = resp
            .headers()
            .get("Location")
            .ok_or_else(|| anyhow::anyhow!("Missing Location header in account registration"))?
            .to_str()?
            .to_string();

        info!("Account registered: {}", kid);
        self.key_id = Some(kid);

        Ok(())
    }

    /// Creates a new order for the given domains.
    ///
    /// # Errors
    /// Returns error if ACME API fails.
    pub(crate) async fn create_order(&mut self, domains: &[String]) -> Result<Order> {
        self.fetch_directory().await?;
        let url = self
            .directory
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Directory not loaded"))?
            .order
            .clone();

        let identifiers: Vec<serde_json::Value> = domains
            .iter()
            .map(|d| {
                let r#type = if d.parse::<std::net::IpAddr>().is_ok() {
                    "ip"
                } else {
                    "dns"
                };
                serde_json::json!({ "type": r#type, "value": d })
            })
            .collect();

        let payload = serde_json::json!({
            "identifiers": identifiers
        });

        info!("Creating new order for domains: {:?}", domains);
        let resp = self.signed_post(&url, Some(&payload)).await?;
        let resp = check_response(resp, "Order creation").await?;

        let order_url = resp
            .headers()
            .get("location")
            .and_then(|h| h.to_str().ok())
            .map(ToString::to_string);

        let mut order: Order = resp.json().await?;
        order.url = order_url;
        Ok(order)
    }

    /// Fetches the authorization object from the URL.
    ///
    /// # Errors
    /// Returns error if network fails or status is not success.
    pub(crate) async fn fetch_authorization(&mut self, url: &str) -> Result<Authorization> {
        let resp = self.signed_post::<()>(url, None).await?;
        let resp = check_response(resp, "Fetch authorization").await?;
        let authz: Authorization = resp.json().await?;
        Ok(authz)
    }

    /// Computes the Key Authorization for a token.
    ///
    /// # Errors
    /// Returns error if JWK construction or serialization fails.
    pub(crate) fn compute_key_authorization(&self, token: &str) -> Result<String> {
        let jwk = self.jwk()?;

        let mut map = std::collections::BTreeMap::new();
        map.insert("crv", jwk.crv);
        map.insert("kty", jwk.kty);
        map.insert("x", jwk.x);
        map.insert("y", jwk.y);

        let json = serde_json::to_string(&map)?;
        debug!("Thumbprint Canonical JSON: {}", json);

        let mut context = DigestContext::new(&SHA256);
        context.update(json.as_bytes());
        let digest = context.finish();

        let thumbprint = Self::b64(digest.as_ref());
        Ok(format!("{token}.{thumbprint}"))
    }

    /// Triggers the challenge validation on the server.
    ///
    /// # Errors
    /// Returns error if network fails.
    pub(crate) async fn trigger_challenge(&mut self, url: &str) -> Result<()> {
        info!("Triggering challenge at {}", url);
        let payload = serde_json::json!({});
        let resp = self.signed_post(url, Some(&payload)).await?;
        check_response(resp, "Trigger challenge").await?;
        Ok(())
    }

    /// Finalizes the order with a CSR.
    ///
    /// # Errors
    /// Returns error if finalize call fails.
    pub(crate) async fn finalize_order(&mut self, url: &str, csr_der: &[u8]) -> Result<Order> {
        let csr_b64 = Self::b64(csr_der);
        let payload = serde_json::json!({
            "csr": csr_b64
        });

        info!("Finalizing order...");
        let resp = self.signed_post(url, Some(&payload)).await?;
        let resp = check_response(resp, "Finalize order").await?;
        let order: Order = resp.json().await?;
        Ok(order)
    }

    /// Downloads the issued certificate.
    ///
    /// # Errors
    /// Returns error if download fails.
    pub(crate) async fn download_certificate(&mut self, url: &str) -> Result<String> {
        let resp = self.signed_post::<()>(url, None).await?;
        let resp = check_response(resp, "Download certificate").await?;
        let cert_pem = resp.text().await?;
        Ok(cert_pem)
    }

    /// Polls the order status.
    ///
    /// # Errors
    /// Returns error if poll request fails.
    pub(crate) async fn poll_order(&mut self, url: &str) -> Result<Order> {
        let resp = self.signed_post::<()>(url, None).await?;
        let resp = check_response(resp, "Poll order").await?;
        let order: Order = resp.json().await?;
        Ok(order)
    }

    fn jwk(&self) -> Result<Jwk> {
        let pk = self.key_pair.public_key();
        let pk_bytes = pk.as_ref();

        if pk_bytes.len() != EC_P256_UNCOMPRESSED_LEN || pk_bytes[0] != EC_UNCOMPRESSED_PREFIX {
            return Err(anyhow::anyhow!("Unexpected public key format"));
        }

        let x = &pk_bytes[1..=EC_P256_COORD_LEN];
        let y = &pk_bytes[1 + EC_P256_COORD_LEN..EC_P256_UNCOMPRESSED_LEN];

        Ok(Jwk {
            kty: KTY_EC.to_string(),
            crv: CRV_P256.to_string(),
            x: Self::b64(x),
            y: Self::b64(y),
        })
    }

    fn external_account_binding(
        &self,
        url: &str,
        creds: &EabCredentials,
    ) -> Result<serde_json::Value> {
        let jwk = self.jwk()?;
        let protected = serde_json::json!({
            "alg": ALG_HS256,
            "kid": creds.kid,
            "url": url,
        });

        let protected_json = serde_json::to_string(&protected)?;
        let payload_json = serde_json::to_string(&jwk)?;
        let protected_b64 = Self::b64(protected_json.as_bytes());
        let payload_b64 = Self::b64(payload_json.as_bytes());

        let key_bytes = decode_eab_key(creds.hmac.expose())?;
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
        let signature = hmac::sign(&key, signing_input.as_bytes());
        let signature_b64 = Self::b64(signature.as_ref());

        Ok(serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64,
        }))
    }

    async fn sign_request<T: Serialize + ?Sized>(
        &mut self,
        url: &Url,
        payload: Option<&T>,
    ) -> Result<serde_json::Value> {
        let nonce = self.get_nonce().await?;
        let url_value = url.as_str().to_string();

        let header = if let Some(kid) = &self.key_id {
            JwsHeader {
                alg: ALG_ES256.to_string(),
                nonce,
                url: url_value.clone(),
                jwk: None,
                kid: Some(kid.clone()),
            }
        } else {
            JwsHeader {
                alg: ALG_ES256.to_string(),
                nonce,
                url: url_value,
                jwk: Some(self.jwk()?),
                kid: None,
            }
        };

        let protected_json = serde_json::to_string(&header)?;
        let protected_b64 = Self::b64(protected_json.as_bytes());

        let payload_json = if let Some(p) = payload {
            serde_json::to_string(p)?
        } else {
            String::new()
        };
        let payload_b64 = if payload.is_some() {
            Self::b64(payload_json.as_bytes())
        } else {
            String::new()
        };

        let signing_input = format!("{protected_b64}.{payload_b64}");

        let rng = SystemRandom::new();
        let signature = self
            .key_pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| anyhow::anyhow!("Failed to sign request"))?;

        let signature_b64 = Self::b64(signature.as_ref());

        let jws_body = serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64
        });

        Ok(jws_body)
    }

    async fn signed_post<T: Serialize + ?Sized>(
        &mut self,
        url: &str,
        payload: Option<&T>,
    ) -> Result<reqwest::Response> {
        let url = Self::enforce_https(url)?;
        let body = self.sign_request(&url, payload).await?;
        let label = if payload.is_some() {
            "POST"
        } else {
            "POST-as-GET"
        };
        debug!("{label} {url} body: {body}");
        let resp = self
            .client
            .post(url)
            .header("Content-Type", CONTENT_TYPE_JOSE_JSON)
            .json(&body)
            .send()
            .await
            .map_err(|error| self.transport_error(error))?;
        Ok(resp)
    }

    fn enforce_https(url: &str) -> Result<Url> {
        let parsed = Url::parse(url).context("Invalid ACME URL")?;
        if parsed.scheme() == SCHEME_HTTPS {
            return Ok(parsed);
        }
        if parsed.scheme() == SCHEME_HTTP && cfg!(test) {
            warn!("Allowing non-HTTPS ACME URL in tests: {}", parsed);
            return Ok(parsed);
        }
        Err(anyhow::anyhow!(
            "Refusing to send ACME request over non-HTTPS URL: {parsed}"
        ))
    }
}

/// Checks an HTTP response status and returns the response on success.
///
/// # Errors
/// Returns error with context message if the response status is not
/// successful.
async fn check_response(resp: reqwest::Response, context: &str) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let text = resp.text().await?;
    Err(anyhow::anyhow!("{context} failed: {status} - {text}"))
}

fn decode_eab_key(encoded: &str) -> Result<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(encoded))
        .map_err(|e| anyhow::anyhow!("Failed to decode EAB key: {e}"))
}

#[derive(Debug, Serialize, Clone)]
struct Jwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
}

#[derive(Debug, Serialize)]
struct JwsHeader {
    alg: String,
    nonce: String,
    url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwk: Option<Jwk>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use wiremock::matchers::{body_string_contains, header, method, path};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use super::*;

    fn test_settings() -> AcmeSettings {
        AcmeSettings {
            directory_fetch_attempts: 3,
            directory_fetch_base_delay_secs: 0,
            directory_fetch_max_delay_secs: 0,
            poll_attempts: 15,
            poll_interval_secs: 2,
            account_key_path: None,
            http_responder_url: "http://localhost:8080".to_string(),
            http_responder_hmac: "dev-hmac".into(),
            http_responder_timeout_secs: 5,
            http_responder_token_ttl_secs: 300,
        }
    }

    fn test_trust() -> TrustSettings {
        TrustSettings::default()
    }

    #[test]
    fn test_client_initialization() {
        let client = AcmeClient::new(
            "http://example.com".to_string(),
            &test_settings(),
            &test_trust(),
        );
        assert!(client.is_ok());
    }

    #[test]
    fn test_compute_key_authorization() {
        let client = AcmeClient::new(
            "http://example.com".to_string(),
            &test_settings(),
            &test_trust(),
        )
        .unwrap();
        let token = "test_token_123_xyz";
        let ka = client.compute_key_authorization(token).unwrap();
        assert!(ka.starts_with(token));
        let parts: Vec<&str> = ka.split('.').collect();
        assert_eq!(
            parts.len(),
            2,
            "Key Authorization should have 2 parts separated by ."
        );
        let thumbprint = parts[1];
        assert_ne!(thumbprint, "");
        assert!(!thumbprint.contains('='));
        assert!(!thumbprint.contains('+'));
        assert!(!thumbprint.contains('/'));
    }

    // A throwaway P-256 account key generated by ring 0.17.14, the
    // provider the previous release used. It is deliberately public test
    // material: it controls no account anywhere.
    const PREVIOUS_RELEASE_ACCOUNT_KEY_PKCS8: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgUFGIYH23Wj5TOcoGLpTuUlqhnrmCu8wf1E1UrE5KJS6hRANCAATwQqt5YWrPrOFLnrTH5hqGrMKbkNPqC9nnkadzm1VODmU1GVvElJ42LeCAXsqR9Cw195E2hMFnPabh455RbZrE";
    const PREVIOUS_RELEASE_KEY_AUTHORIZATION: &str =
        "tok.Q0e0QA5ynC2kjWTEGxRvIoKN6BhCTeFcq6hHL9Z1Cbg";

    #[test]
    fn test_account_key_from_previous_release_loads_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("account.json");
        let contents = serde_json::to_string_pretty(&serde_json::json!({
            ACCOUNT_KEY_FIELD: PREVIOUS_RELEASE_ACCOUNT_KEY_PKCS8,
        }))
        .unwrap();
        std::fs::write(&path, &contents).unwrap();

        let mut settings = test_settings();
        settings.account_key_path = Some(path.clone());
        let client =
            AcmeClient::new("http://example.com".to_string(), &settings, &test_trust()).unwrap();

        assert_eq!(
            client.compute_key_authorization("tok").unwrap(),
            PREVIOUS_RELEASE_KEY_AUTHORIZATION
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), contents);
    }

    /// The account key below `registrar-internal/`, through a rooted
    /// handle: a link at the directory or at the key is refused naming
    /// it, and nothing outside `secrets/` is read, created or written.
    #[test]
    fn a_rooted_account_key_refuses_a_swapped_level_or_leaf() {
        use crate::test_swap::{SwapRoot, assert_error_names};

        for (level, existing) in [
            ("registrar-internal", false),
            ("registrar-internal", true),
            ("registrar-internal/acme-account.json", true),
        ] {
            let root = SwapRoot::new();
            std::fs::create_dir(root.secrets.join("registrar-internal")).unwrap();
            let path = root.secrets.join("registrar-internal/acme-account.json");
            if existing {
                std::fs::write(
                    root.outside.join("acme-account.json"),
                    create_account_key().unwrap(),
                )
                .unwrap();
            }
            let tree = root.rooted();
            let before = root.outside_snapshot();
            let target = if level == "registrar-internal/acme-account.json" {
                root.outside.join("acme-account.json")
            } else {
                root.outside.clone()
            };
            let link = root.swap(level, &target);

            let err = load_or_create_account_key(&path, &SystemRandom::new(), Some(&*tree))
                .expect_err("a link below secrets/ is refused");
            assert_error_names(&err, &link);
            assert_eq!(root.outside_snapshot(), before, "{level}");
        }
    }

    /// Over a tree the test owns, the rooted account key is created with
    /// the mode and owner the path-based one gets, and read back as the
    /// same key.
    #[test]
    fn a_rooted_account_key_matches_the_path_based_one() {
        use crate::test_swap::{SwapRoot, mode_and_owner};

        let mut results = Vec::new();
        for rooted in [false, true] {
            let root = SwapRoot::new();
            std::fs::create_dir(root.secrets.join("registrar-internal")).unwrap();
            let path = root.secrets.join("registrar-internal/acme-account.json");
            let tree = if rooted {
                root.rooted()
            } else {
                root.path_based()
            };
            let rng = SystemRandom::new();
            let created = load_or_create_account_key(&path, &rng, Some(&*tree)).unwrap();
            let read = load_or_create_account_key(&path, &rng, Some(&*tree)).unwrap();
            assert_eq!(created, read, "the key is read back, not recreated");
            assert!(is_account_key(&std::fs::read_to_string(&path).unwrap()));
            results.push(mode_and_owner(&path));
        }
        assert_eq!(results.first(), results.get(1));
        assert_eq!(
            results.first().map(|(mode, ..)| *mode),
            Some(fs_util::KEY_FILE_MODE)
        );
    }

    /// An account key the path-based branch created is the key the
    /// rooted handle reads back: the same PKCS#8 bytes, and the file is
    /// left as it was — bytes, mode and owner — rather than recreated.
    #[test]
    fn a_path_based_account_key_is_read_back_through_the_rooted_handle() {
        use crate::test_swap::{SwapRoot, mode_and_owner};

        let root = SwapRoot::new();
        std::fs::create_dir(root.secrets.join("registrar-internal")).unwrap();
        let path = root.secrets.join("registrar-internal/acme-account.json");
        let rng = SystemRandom::new();
        let created = load_or_create_account_key(&path, &rng, None).unwrap();
        let persisted = (std::fs::read(&path).unwrap(), mode_and_owner(&path));

        let tree = root.rooted();
        assert!(
            fs_util::takes_rooted_branch(&tree, &path),
            "the key is read through the handle"
        );
        let read = load_or_create_account_key(&path, &rng, Some(&*tree)).unwrap();
        assert_eq!(read, created, "the rooted read returns the created key");
        assert_eq!(
            (std::fs::read(&path).unwrap(), mode_and_owner(&path)),
            persisted,
            "the persisted key is neither rewritten nor re-owned"
        );
    }

    /// A rooted handle does not reach an account key the operator named
    /// outside its anchor: that one stays path-based.
    #[test]
    fn an_account_key_outside_the_anchor_stays_path_based() {
        let root = crate::test_swap::SwapRoot::new();
        let tree = root.rooted();
        let path = root.outside.join("operator").join("acme-account.json");
        let rng = SystemRandom::new();
        let created = load_or_create_account_key(&path, &rng, Some(&*tree)).unwrap();
        assert_eq!(
            load_or_create_account_key(&path, &rng, None).unwrap(),
            created
        );
    }

    #[test]
    fn test_external_account_binding_structure() {
        let client = AcmeClient::new(
            "http://example.com".to_string(),
            &test_settings(),
            &test_trust(),
        )
        .unwrap();
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"test-secret");
        let creds = EabCredentials {
            kid: "kid-123".to_string(),
            hmac: key.into(),
        };

        let binding = client
            .external_account_binding("http://example.com/newAccount", &creds)
            .unwrap();

        let protected_b64 = binding["protected"].as_str().unwrap();
        let payload_b64 = binding["payload"].as_str().unwrap();
        let protected_json = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(protected_b64)
            .unwrap();
        let payload_json = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .unwrap();

        let protected: serde_json::Value = serde_json::from_slice(&protected_json).unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&payload_json).unwrap();
        let jwk = client.jwk().unwrap();
        let jwk_value = serde_json::to_value(jwk).unwrap();

        assert_eq!(protected["alg"], ALG_HS256);
        assert_eq!(protected["kid"], "kid-123");
        assert_eq!(protected["url"], "http://example.com/newAccount");
        assert_eq!(payload, jwk_value);
        assert!(binding["signature"].as_str().unwrap().len() > 10);
    }

    #[tokio::test]
    async fn test_create_order_payload_uses_dns_or_ip_only() {
        let server = MockServer::start().await;
        let directory_body = serde_json::json!({
            "newNonce": format!("{}/nonce", server.uri()),
            "newAccount": format!("{}/account", server.uri()),
            "newOrder": format!("{}/order", server.uri()),
        });

        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&directory_body))
            .mount(&server)
            .await;

        Mock::given(method("HEAD"))
            .and(path("/nonce"))
            .respond_with(ResponseTemplate::new(200).insert_header("replay-nonce", "nonce-123"))
            .mount(&server)
            .await;

        let order_body = serde_json::json!({
            "status": "pending",
            "finalize": format!("{}/finalize", server.uri()),
            "authorizations": [],
            "certificate": null
        });

        Mock::given(method("POST"))
            .and(path("/order"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(&order_body)
                    .insert_header("Location", format!("{}/order/1", server.uri())),
            )
            .mount(&server)
            .await;

        let mut client = AcmeClient::new(
            format!("{}/directory", server.uri()),
            &test_settings(),
            &test_trust(),
        )
        .unwrap();
        client
            .create_order(&["example.internal".to_string(), "192.0.2.10".to_string()])
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        let order_request = requests
            .iter()
            .find(|request| request.url.path() == "/order")
            .expect("Expected order request");
        let body: serde_json::Value = serde_json::from_slice(&order_request.body).unwrap();
        let payload_b64 = body["payload"].as_str().unwrap();
        let payload_json = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .unwrap();
        let payload: serde_json::Value = serde_json::from_slice(&payload_json).unwrap();
        let identifiers = payload["identifiers"].as_array().unwrap();

        assert_eq!(identifiers.len(), 2);

        let mut found_dns = false;
        let mut found_ip = false;
        for identifier in identifiers {
            let id_type = identifier["type"].as_str().unwrap();
            let value = identifier["value"].as_str().unwrap();
            match id_type {
                "dns" => {
                    assert_eq!(value, "example.internal");
                    found_dns = true;
                }
                "ip" => {
                    assert_eq!(value, "192.0.2.10");
                    found_ip = true;
                }
                unexpected => panic!("Unexpected identifier type: {unexpected}"),
            }
        }

        assert!(found_dns);
        assert!(found_ip);
    }

    struct DirectoryResponder {
        calls: Arc<AtomicUsize>,
        directory_body: serde_json::Value,
    }

    impl Respond for DirectoryResponder {
        fn respond(&self, _request: &Request) -> ResponseTemplate {
            let attempt = self.calls.fetch_add(1, Ordering::SeqCst);
            if attempt < 2 {
                ResponseTemplate::new(500)
            } else {
                ResponseTemplate::new(200).set_body_json(&self.directory_body)
            }
        }
    }

    #[tokio::test]
    async fn test_fetch_directory_retries_then_succeeds() {
        let server = MockServer::start().await;
        let calls = Arc::new(AtomicUsize::new(0));
        let directory_body = serde_json::json!({
            "newNonce": format!("{}/nonce", server.uri()),
            "newAccount": format!("{}/account", server.uri()),
            "newOrder": format!("{}/order", server.uri()),
        });

        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(DirectoryResponder {
                calls: Arc::clone(&calls),
                directory_body,
            })
            .mount(&server)
            .await;

        let mut client = AcmeClient::new(
            format!("{}/directory", server.uri()),
            &test_settings(),
            &test_trust(),
        )
        .unwrap();
        client.fetch_directory().await.unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn test_get_nonce_reads_replay_nonce_header() {
        let server = MockServer::start().await;
        let directory_body = serde_json::json!({
            "newNonce": format!("{}/nonce", server.uri()),
            "newAccount": format!("{}/account", server.uri()),
            "newOrder": format!("{}/order", server.uri()),
        });

        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&directory_body))
            .mount(&server)
            .await;

        Mock::given(method("HEAD"))
            .and(path("/nonce"))
            .respond_with(ResponseTemplate::new(200).insert_header("replay-nonce", "nonce-123"))
            .mount(&server)
            .await;

        let mut client = AcmeClient::new(
            format!("{}/directory", server.uri()),
            &test_settings(),
            &test_trust(),
        )
        .unwrap();
        let nonce = client.get_nonce().await.unwrap();

        assert_eq!(nonce, "nonce-123");
    }

    #[tokio::test]
    async fn test_post_as_get_sends_empty_payload() {
        let server = MockServer::start().await;
        let directory_body = serde_json::json!({
            "newNonce": format!("{}/nonce", server.uri()),
            "newAccount": format!("{}/account", server.uri()),
            "newOrder": format!("{}/order", server.uri()),
        });

        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&directory_body))
            .mount(&server)
            .await;

        Mock::given(method("HEAD"))
            .and(path("/nonce"))
            .respond_with(ResponseTemplate::new(200).insert_header("replay-nonce", "nonce-abc"))
            .mount(&server)
            .await;

        let order_body = serde_json::json!({
            "status": "pending",
            "finalize": format!("{}/finalize", server.uri()),
            "authorizations": [],
            "certificate": null
        });

        Mock::given(method("POST"))
            .and(path("/order/1"))
            .and(header("content-type", CONTENT_TYPE_JOSE_JSON))
            .and(body_string_contains("\"payload\":\"\""))
            .and(body_string_contains("\"signature\""))
            .respond_with(ResponseTemplate::new(200).set_body_json(&order_body))
            .mount(&server)
            .await;

        let mut client = AcmeClient::new(
            format!("{}/directory", server.uri()),
            &test_settings(),
            &test_trust(),
        )
        .unwrap();
        let order = client
            .poll_order(&format!("{}/order/1", server.uri()))
            .await
            .unwrap();

        assert_eq!(order.status, crate::acme::types::OrderStatus::Pending);
    }

    #[tokio::test]
    async fn test_fetch_directory_fails_after_retries() {
        let server = MockServer::start().await;
        let calls = Arc::new(AtomicUsize::new(0));

        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(DirectoryResponder {
                calls: Arc::clone(&calls),
                directory_body: serde_json::json!({"not": "used"}),
            })
            .mount(&server)
            .await;

        let mut client = AcmeClient::new(
            format!("{}/directory", server.uri()),
            &test_settings(),
            &test_trust(),
        )
        .unwrap();
        let err = client.fetch_directory().await.unwrap_err();

        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_ne!(err.to_string(), "");
    }

    #[tokio::test]
    async fn test_get_nonce_missing_header() {
        let server = MockServer::start().await;
        let directory_body = serde_json::json!({
            "newNonce": format!("{}/nonce", server.uri()),
            "newAccount": format!("{}/account", server.uri()),
            "newOrder": format!("{}/order", server.uri()),
        });

        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&directory_body))
            .mount(&server)
            .await;

        Mock::given(method("HEAD"))
            .and(path("/nonce"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let mut client = AcmeClient::new(
            format!("{}/directory", server.uri()),
            &test_settings(),
            &test_trust(),
        )
        .unwrap();
        let err = client.get_nonce().await.unwrap_err();

        assert!(err.to_string().contains("Missing Replay-Nonce header"));
    }

    #[tokio::test]
    async fn test_post_as_get_non_success_status() {
        let server = MockServer::start().await;
        let directory_body = serde_json::json!({
            "newNonce": format!("{}/nonce", server.uri()),
            "newAccount": format!("{}/account", server.uri()),
            "newOrder": format!("{}/order", server.uri()),
        });

        Mock::given(method("GET"))
            .and(path("/directory"))
            .respond_with(ResponseTemplate::new(200).set_body_json(&directory_body))
            .mount(&server)
            .await;

        Mock::given(method("HEAD"))
            .and(path("/nonce"))
            .respond_with(ResponseTemplate::new(200).insert_header("replay-nonce", "nonce-xyz"))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/order/2"))
            .respond_with(ResponseTemplate::new(400).set_body_string("bad request"))
            .mount(&server)
            .await;

        let mut client = AcmeClient::new(
            format!("{}/directory", server.uri()),
            &test_settings(),
            &test_trust(),
        )
        .unwrap();
        let err = client
            .poll_order(&format!("{}/order/2", server.uri()))
            .await
            .unwrap_err();

        assert!(err.to_string().contains("Poll order failed"));
    }

    #[tokio::test]
    async fn test_check_response_returns_response_on_success() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/ok"))
            .respond_with(ResponseTemplate::new(200).set_body_string("all good"))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{}/ok", server.uri()))
            .send()
            .await
            .unwrap();
        let resp = check_response(resp, "test ok").await.unwrap();
        assert_eq!(resp.text().await.unwrap(), "all good");
    }

    #[tokio::test]
    async fn test_check_response_returns_error_on_failure() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/fail"))
            .respond_with(ResponseTemplate::new(403).set_body_string("forbidden"))
            .mount(&server)
            .await;

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("{}/fail", server.uri()))
            .send()
            .await
            .unwrap();
        let err = check_response(resp, "test fail").await.unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("test fail failed"));
        assert!(msg.contains("403"));
        assert!(msg.contains("forbidden"));
    }

    mod trust {
        use std::net::SocketAddr;
        use std::path::PathBuf;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use anyhow::{Context, Result};
        use rcgen::generate_simple_self_signed;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::task::JoinHandle;
        use tokio_rustls::TlsAcceptor;

        use super::*;

        struct TlsTestServer {
            addr: SocketAddr,
            cert_der: Vec<u8>,
            cert_pem: String,
            requests: Arc<AtomicUsize>,
            handle: JoinHandle<()>,
        }

        impl TlsTestServer {
            fn url(&self) -> String {
                format!("https://localhost:{}", self.addr.port())
            }
        }

        async fn start_tls_server() -> Result<TlsTestServer> {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let rcgen::CertifiedKey { cert, signing_key } =
                generate_simple_self_signed(vec!["localhost".to_string()])
                    .context("generate self-signed cert")?;
            let cert_der = cert.der().to_vec();
            let cert_pem = cert.pem();
            let key_der = signing_key.serialize_der();

            let config = rustls::ServerConfig::builder_with_provider(Arc::clone(
                rustls::crypto::CryptoProvider::get_default()
                    .expect("the process-default CryptoProvider is installed"),
            ))
            .with_safe_default_protocol_versions()
            .expect("the process-default provider supports the default protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::from(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
                ),
            )
            .context("build tls config")?;

            let listener = TcpListener::bind("127.0.0.1:0").await.context("bind tcp")?;
            let addr = listener.local_addr().context("local addr")?;
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let requests = Arc::new(AtomicUsize::new(0));
            let observed_requests = Arc::clone(&requests);

            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let acceptor = acceptor.clone();
                    let observed_requests = Arc::clone(&observed_requests);
                    tokio::spawn(async move {
                        let Ok(mut stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        observed_requests.fetch_add(1, Ordering::Relaxed);
                        let mut buffer = [0u8; 4096];
                        let read = match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(value) => value,
                        };
                        let request = String::from_utf8_lossy(&buffer[..read]);
                        let path = request
                            .lines()
                            .next()
                            .and_then(|line| line.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let body = if path == "/directory" {
                            let base = format!("https://localhost:{}", addr.port());
                            format!(
                                r#"{{"newNonce":"{base}/nonce","newAccount":"{base}/account","newOrder":"{base}/order"}}"#
                            )
                        } else {
                            String::new()
                        };
                        let status = if path == "/directory" {
                            "200 OK"
                        } else {
                            "404 Not Found"
                        };
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            });

            Ok(TlsTestServer {
                addr,
                cert_der,
                cert_pem,
                requests,
                handle,
            })
        }

        fn trust_test_settings() -> AcmeSettings {
            AcmeSettings {
                directory_fetch_attempts: 1,
                directory_fetch_base_delay_secs: 0,
                directory_fetch_max_delay_secs: 0,
                poll_attempts: 1,
                poll_interval_secs: 1,
                account_key_path: None,
                http_responder_url: "http://localhost:8080".to_string(),
                http_responder_hmac: "dev-hmac".into(),
                http_responder_timeout_secs: 5,
                http_responder_token_ttl_secs: 300,
            }
        }

        fn sha256_hex(bytes: &[u8]) -> String {
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes);
            let mut output = String::with_capacity(digest.as_ref().len() * 2);
            for byte in digest.as_ref() {
                use std::fmt::Write;
                write!(output, "{byte:02x}").expect("hex write");
            }
            output
        }

        fn write_ca_bundle(cert_pem: &str, dir: &tempfile::TempDir) -> Result<PathBuf> {
            let path = dir.path().join("ca-bundle.pem");
            std::fs::write(&path, cert_pem).context("write bundle")?;
            Ok(path)
        }

        #[tokio::test]
        async fn rejects_self_signed_without_trust() -> Result<()> {
            let server = start_tls_server().await?;
            let trust = TrustSettings::default();
            let mut client = AcmeClient::new(
                format!("{}/directory", server.url()),
                &trust_test_settings(),
                &trust,
            )?;
            assert!(client.fetch_directory().await.is_err());
            assert_eq!(
                server.requests.load(Ordering::Relaxed),
                0,
                "a pin mismatch must fail during TLS before any ACME request"
            );
            server.handle.abort();
            Ok(())
        }

        #[tokio::test]
        async fn accepts_bundle_and_pin() -> Result<()> {
            let server = start_tls_server().await?;
            let dir = tempfile::tempdir().context("tempdir")?;
            let bundle_path = write_ca_bundle(&server.cert_pem, &dir)?;
            let trust = TrustSettings {
                allow_classical_key_exchange: false,
                ca_bundle_path: Some(bundle_path),
                trusted_ca_sha256: vec![sha256_hex(&server.cert_der)],
            };

            let mut client = AcmeClient::new(
                format!("{}/directory", server.url()),
                &trust_test_settings(),
                &trust,
            )?;
            client.fetch_directory().await?;
            server.handle.abort();
            Ok(())
        }

        #[tokio::test]
        async fn bootstrap_accepts_a_presented_pinned_anchor() -> Result<()> {
            let server = start_tls_server().await?;
            let trust = TrustSettings {
                allow_classical_key_exchange: false,
                ca_bundle_path: Some("/not/read/by/bootstrap.pem".into()),
                trusted_ca_sha256: vec![sha256_hex(&server.cert_der)],
            };

            let mut client = AcmeClient::new_with_bootstrap(
                format!("{}/directory", server.url()),
                &trust_test_settings(),
                &trust,
                Some(&trust.trusted_ca_sha256),
                None,
            )?;
            client.fetch_directory().await?;
            server.handle.abort();
            Ok(())
        }

        #[tokio::test]
        async fn bootstrap_rejects_an_unpinned_presented_chain() -> Result<()> {
            let server = start_tls_server().await?;
            let trust = TrustSettings::default();
            let pins = vec!["00".repeat(32)];

            let mut client = AcmeClient::new_with_bootstrap(
                format!("{}/directory", server.url()),
                &trust_test_settings(),
                &trust,
                Some(&pins),
                None,
            )?;
            assert!(client.fetch_directory().await.is_err());
            server.handle.abort();
            Ok(())
        }

        #[test]
        fn bootstrap_rejects_an_empty_pin_set() {
            let trust = TrustSettings::default();
            let result = AcmeClient::new_with_bootstrap(
                "https://localhost/directory".to_string(),
                &trust_test_settings(),
                &trust,
                Some(&[]),
                None,
            );
            let Err(error) = result else {
                panic!("empty pins must not create a bootstrap client");
            };
            assert!(
                error
                    .to_string()
                    .contains("trusted_ca_sha256 must not be empty")
            );
        }

        #[tokio::test]
        async fn rejects_pin_mismatch() -> Result<()> {
            let server = start_tls_server().await?;
            let dir = tempfile::tempdir().context("tempdir")?;
            let bundle_path = write_ca_bundle(&server.cert_pem, &dir)?;
            let trust = TrustSettings {
                allow_classical_key_exchange: false,
                ca_bundle_path: Some(bundle_path),
                trusted_ca_sha256: vec!["00".repeat(32)],
            };

            let mut client = AcmeClient::new(
                format!("{}/directory", server.url()),
                &trust_test_settings(),
                &trust,
            )?;
            assert!(client.fetch_directory().await.is_err());
            server.handle.abort();
            Ok(())
        }
    }
}

#[cfg(test)]
mod external_retry_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn settings() -> AcmeSettings {
        AcmeSettings {
            directory_fetch_attempts: 4,
            directory_fetch_base_delay_secs: 1,
            directory_fetch_max_delay_secs: 1,
            poll_attempts: 1,
            poll_interval_secs: 1,
            account_key_path: None,
            http_responder_url: "http://localhost".to_owned(),
            http_responder_hmac: "fixture".into(),
            http_responder_timeout_secs: 1,
            http_responder_token_ttl_secs: 1,
        }
    }

    #[tokio::test]
    async fn identified_handshake_failure_stops_directory_fetch() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let fixture = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![fixture.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(fixture.signing_key.serialize_der())
                    .into(),
            )
            .unwrap();
        let task = tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                assert!(acceptor.accept(stream).await.is_err());
            }
        });
        let mut client = AcmeClient::new(url, &settings(), &TrustSettings::default()).unwrap();
        let error = client.fetch_directory().await.unwrap_err();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(
            crate::tls::external::is_identified_handshake_failure(&error),
            "{error:?}"
        );
        assert_eq!(connections.load(Ordering::SeqCst), 1);
    }

    // Use real time: a paused Tokio clock can fire the connect timeout before
    // the OS delivers ECONNREFUSED, changing the classified cause under test.
    #[tokio::test]
    async fn tcp_failure_keeps_directory_retries() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        drop(listener);
        let mut client = AcmeClient::new(url, &settings(), &TrustSettings::default()).unwrap();
        let start = tokio::time::Instant::now();
        let error = client.fetch_directory().await.unwrap_err();
        assert_eq!(
            crate::tls::external::external_tls_failure(&error)
                .unwrap()
                .cause(),
            crate::tls::external::ExternalTlsCause::Connect
        );
        assert!(start.elapsed() >= std::time::Duration::from_secs(3));
    }
}
