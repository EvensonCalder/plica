pub use plica_relay_client::transport::{
    RELAY_ALPN, RELAY_EXPORTER_LABEL, TransportError, cert_sha256_pin, configure_tcp_keepalive,
    export_connection_context, relay_crypto_provider, verify_alpn, write_secret_file_0600,
};
use rustls::ServerConfig;
use rustls::server::NoServerSessionStorage;
use rustls::version::TLS13;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::path::Path;
use std::sync::Arc;

/// Validated Relay V1 TLS 1.3 server configuration wrapper.
///
/// Can ONLY be constructed via [`build_server_config`], which enforces TLS 1.3,
/// `X25519MLKEM768` + `TLS_AES_256_GCM_SHA384`, ALPN `relay/1`, disabled 0-RTT, and disabled
/// PSK session resumption so library callers of `start_relay` cannot bypass V1 TLS policy.
#[derive(Clone)]
pub struct RelayServerTlsConfig {
    inner: Arc<ServerConfig>,
}

impl RelayServerTlsConfig {
    /// Access the underlying `Arc<ServerConfig>` (e.g. for `TlsAcceptor::from(...)`).
    pub fn into_inner(self) -> Arc<ServerConfig> {
        self.inner
    }

    pub fn as_arc(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.inner)
    }
}

/// Build the Relay TLS 1.3 `RelayServerTlsConfig` (no 0-RTT, no PSK session resumption, ALPN `relay/1`).
pub fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<RelayServerTlsConfig, TransportError> {
    let mut cfg = ServerConfig::builder_with_provider(relay_crypto_provider())
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![RELAY_ALPN.to_vec()];
    cfg.max_early_data_size = 0; // Disable TLS 0-RTT
    cfg.session_storage = Arc::new(NoServerSessionStorage {}); // Disable PSK resumption
    Ok(RelayServerTlsConfig {
        inner: Arc::new(cfg),
    })
}

/// Load PEM certificate chain and private key from disk via `rustls-pki-types`.
pub fn load_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> Result<
    (
        Vec<CertificateDer<'static>>,
        PrivateKeyDer<'static>,
        [u8; 32],
    ),
    TransportError,
> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| TransportError::Cert(e.to_string()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TransportError::Cert(e.to_string()))?;
    if certs.is_empty() {
        return Err(TransportError::Cert("no certificates found in PEM".into()));
    }
    let pin = cert_sha256_pin(certs[0].as_ref());

    let key =
        PrivateKeyDer::from_pem_file(key_path).map_err(|e| TransportError::Cert(e.to_string()))?;

    Ok((certs, key, pin))
}

pub type GeneratedSelfSignedCert = (
    Vec<CertificateDer<'static>>,
    PrivateKeyDer<'static>,
    [u8; 32],
    String,
    String,
);

/// Generate a self-signed ECDSA P-256 certificate for local/pinned Relay operation.
pub fn generate_self_signed_cert(
    subject_alt_names: Vec<String>,
) -> Result<GeneratedSelfSignedCert, TransportError> {
    let certified = rcgen::generate_simple_self_signed(subject_alt_names)
        .map_err(|e| TransportError::Cert(e.to_string()))?;
    let cert_der = certified.cert.der().clone();
    let pin = cert_sha256_pin(cert_der.as_ref());
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let key_der = PrivateKeyDer::try_from(certified.signing_key.serialize_der())
        .map_err(|e| TransportError::Cert(e.to_string()))?;
    Ok((vec![cert_der], key_der, pin, cert_pem, key_pem))
}
