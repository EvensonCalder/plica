pub mod client;
pub mod shared_config;
pub mod transport;
pub mod wire;

pub use client::{RelayClientError, RelayConnection, TransferBudget, build_client_tls_config};
pub use shared_config::{
    RelayEndpointConfig, SharedConfigError, SharedRelayDefaults, plica_home_dir,
};
pub use transport::{
    RELAY_ALPN, RELAY_EXPORTER_LABEL, TransportError, cert_sha256_pin, configure_tcp_keepalive,
    decode_u64_sortable, encode_u64_sortable, export_connection_context, normalize_relay_endpoint,
    normalize_relay_pin_map, parse_duration_secs, parse_pin_hex, relay_crypto_provider,
    resolve_effective_pin, split_relay_and_pin, sync_parent_dir, verify_alpn,
    write_secret_file_0600,
};
