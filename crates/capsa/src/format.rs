use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

pub const CAPSA_URI_SCHEME: &str = "capsa://";
pub const CAPSA_VERSION: u8 = 0x01;
pub const KIND_DATA: u8 = 0x01;
pub const KIND_MANIFEST: u8 = 0x02;
pub const RECORD_HEADER_LEN: usize = 10; // version(1) + kind(1) + chunk_index(8)
pub const GCM_TAG_LEN: usize = 16;
pub const RECORD_OVERHEAD: usize = RECORD_HEADER_LEN + GCM_TAG_LEN;
pub const MAX_FILENAME_BYTES: usize = 255;
/// 32 raw key bytes encoded with RFC 4648 base64url (no padding) is always exactly 43 ASCII chars.
pub const KEY_B64_LEN: usize = 43;
/// Single-key AES-256-GCM chunk limit (<= 16,384 chunks / <= ~16 GiB per random key).
/// Keeps even the largest per-chunk-hashed Manifest (`50 + 255 + 16384*32 = 524,593 B`)
/// comfortably inside the default 1 MiB Relay record limit.
pub const MAX_CHUNKS_PER_DROP: u64 = 16_384;
/// Maximum legal Capsa V1 encrypted chunk record payload size (1 MiB).
pub const MAX_CHUNK_RECORD_BYTES: usize = 1024 * 1024;
/// Maximum legal plaintext bytes per Capsa V1 drop (`MAX_CHUNKS_PER_DROP * (1 MiB - 26 B)`).
pub const MAX_DROP_TOTAL_BYTES: u64 =
    MAX_CHUNKS_PER_DROP * (MAX_CHUNK_RECORD_BYTES - RECORD_OVERHEAD) as u64;
/// Maximum possible encoded wire size of a `KIND_MANIFEST` record (including 26B Capsa AEAD
/// overhead and 20B Relay Record header).
pub const MAX_MANIFEST_WIRE_BYTES: u32 =
    (50 + MAX_FILENAME_BYTES + (MAX_CHUNKS_PER_DROP as usize) * 32 + RECORD_OVERHEAD + 20) as u32;

#[derive(Debug, Error)]
pub enum CapsaError {
    #[error("invalid capsa URI: {0}")]
    InvalidUri(String),
    #[error("invalid filename: {0}")]
    InvalidFilename(String),
    #[error(
        "certificate pin conflict for relay '{relay}': local config pin {local_pin} does not match URI pin {uri_pin}"
    )]
    PinConflict {
        relay: String,
        local_pin: String,
        uri_pin: String,
    },
    #[error("cryptographic failure")]
    Crypto,
    #[error("single-key AES-GCM chunk/size limit exceeded: {0}")]
    LimitExceeded(String),
    #[error("corrupted capsa manifest: {0}")]
    InvalidManifest(String),
    #[error("missing chunk: expected index {expected}, got {got}")]
    MissingChunk { expected: u64, got: u64 },
    #[error("incomplete or expired capsa drop: {0}")]
    Incomplete(String),
    #[error("integrity verification failed: {0}")]
    Integrity(String),
    #[error("relay limit incompatible: {0}")]
    RelayLimit(String),
    #[error("target file already exists (use --force to overwrite): {0}")]
    FileExists(String),
    #[error(
        "target file '{path}' was published, but syncing the parent directory failed (crash durability unconfirmed): {source}"
    )]
    PostCommitSyncFailed {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("relay client error: {0}")]
    Relay(#[from] plica_relay_client::RelayClientError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Resolve the effective TLS certificate pin with strict local-config authority
/// (delegates directly to shared `plica_relay_client::resolve_effective_pin`).
pub fn resolve_effective_pin(
    relay: &str,
    local_pin: Option<[u8; 32]>,
    uri_pin: Option<[u8; 32]>,
) -> Result<Option<[u8; 32]>, CapsaError> {
    plica_relay_client::resolve_effective_pin(relay, local_pin, uri_pin).map_err(|_| {
        CapsaError::PinConflict {
            relay: relay.to_string(),
            local_pin: local_pin.map(hex::encode).unwrap_or_default(),
            uri_pin: uri_pin.map(hex::encode).unwrap_or_default(),
        }
    })
}

/// Self-contained `capsa://<host:port>/<43-char-key32>.<43-char-manifest-sha256>[#<64-hex-pin>]` URI.
/// The 256-bit random key encrypts chunks & derives the Relay locator; `manifest_hash` commits
/// cryptographically to the exact encoded Manifest (whole-file SHA-256, byte length, chunk count,
/// and filename), so another URI holder cannot forge or hijack the attachment via a competing Manifest.
#[derive(Debug, Clone)]
pub struct CapsaUri {
    pub relay: String,
    pub key: Zeroizing<[u8; 32]>,
    pub manifest_hash: [u8; 32],
    pub pin: Option<[u8; 32]>,
}

impl PartialEq for CapsaUri {
    fn eq(&self, other: &Self) -> bool {
        self.relay == other.relay
            && *self.key == *other.key
            && self.manifest_hash == other.manifest_hash
            && self.pin == other.pin
    }
}
impl Eq for CapsaUri {}

fn decode_b64url_32(raw: &str, label: &'static str) -> Result<[u8; 32], CapsaError> {
    if raw.len() != KEY_B64_LEN {
        return Err(CapsaError::InvalidUri(format!(
            "{label} must be exactly {KEY_B64_LEN} base64url chars"
        )));
    }
    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(raw)
            .map_err(|_| CapsaError::InvalidUri(format!("invalid base64url {label}")))?,
    );
    if decoded.len() != 32 {
        return Err(CapsaError::InvalidUri(format!(
            "decoded {label} must be 32 bytes"
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

impl CapsaUri {
    pub fn generate(
        relay: String,
        manifest_hash: [u8; 32],
        pin: Option<[u8; 32]>,
    ) -> Result<Self, CapsaError> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut()).map_err(|_| CapsaError::Crypto)?;
        validate_relay_authority(&relay)?;
        let canonical =
            plica_relay_client::normalize_relay_endpoint(&relay).map_err(CapsaError::InvalidUri)?;
        Ok(Self {
            relay: canonical,
            key,
            manifest_hash,
            pin,
        })
    }

    pub fn to_uri_string(&self) -> String {
        let k = URL_SAFE_NO_PAD.encode(*self.key);
        let mh = URL_SAFE_NO_PAD.encode(self.manifest_hash);
        match self.pin {
            Some(p) => format!(
                "{CAPSA_URI_SCHEME}{}/{k}.{mh}#{}",
                self.relay,
                hex::encode(p)
            ),
            None => format!("{CAPSA_URI_SCHEME}{}/{k}.{mh}", self.relay),
        }
    }

    pub fn parse(input: &str) -> Result<Self, CapsaError> {
        let s = input.trim();
        // Reject internal whitespace/control characters anywhere inside the URI (including `#pin`)
        // so direct parsing and stream scanning (`extract_capsa_uris`) have identical strictness!
        if s.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(CapsaError::InvalidUri(
                "URI must not contain whitespace or control characters".into(),
            ));
        }
        let rest = s
            .strip_prefix(CAPSA_URI_SCHEME)
            .ok_or_else(|| CapsaError::InvalidUri("must start with capsa://".into()))?;
        let (before_pin, pin) = match rest.split_once('#') {
            Some((left, pin_hex)) => {
                let pin =
                    plica_relay_client::parse_pin_hex(pin_hex).map_err(CapsaError::InvalidUri)?;
                (left, Some(pin))
            }
            None => (rest, None),
        };
        let (relay, path_part) = before_pin.split_once('/').ok_or_else(|| {
            CapsaError::InvalidUri("missing '/<key>.<manifest_hash>' path".into())
        })?;
        let canonical_relay =
            plica_relay_client::normalize_relay_endpoint(relay).map_err(CapsaError::InvalidUri)?;
        let (key_b64, mh_b64) = path_part.split_once('.').ok_or_else(|| {
            CapsaError::InvalidUri("missing '.<manifest_hash>' content commitment".into())
        })?;
        let key = Zeroizing::new(decode_b64url_32(key_b64, "key")?);
        let manifest_hash = decode_b64url_32(mh_b64, "manifest_hash")?;
        Ok(Self {
            relay: canonical_relay,
            key,
            manifest_hash,
            pin,
        })
    }

    pub fn derive_keys(&self) -> CapsaKeys {
        CapsaKeys::derive(&self.key)
    }
}

/// Strictly validate `<host:port>` by delegating to the single canonical validator in
/// `plica_relay_client::normalize_relay_endpoint`.
pub fn validate_relay_authority(relay: &str) -> Result<(), CapsaError> {
    if relay.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CapsaError::InvalidUri(format!(
            "invalid relay endpoint '{relay}'"
        )));
    }
    plica_relay_client::normalize_relay_endpoint(relay)
        .map(|_| ())
        .map_err(CapsaError::InvalidUri)
}

fn is_uri_boundary_char(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(
            ch,
            '\\' | '"' | '\'' | '`' | '<' | '>' | '(' | ')' | '{' | '}' | ',' | ';'
        )
}

/// Scan arbitrary UTF-8 text (such as `plica log` 5-column TSV output) in a single O(N) pass
/// and extract all valid `capsa://...` URIs in order of appearance.
/// Splits strictly on delimiter characters once and reuses `CapsaUri::parse` directly so stream
/// scanning and direct URI parsing have identical acceptance and rejection rules with zero
/// quadratic rescanning on long delimiter-less lines.
pub fn extract_capsa_uris(text: &str) -> Vec<CapsaUri> {
    let mut out = Vec::new();
    for token in text.split(is_uri_boundary_char) {
        if token.len() < CAPSA_URI_SCHEME.len() {
            continue;
        }
        if let Some(pos) = token.find(CAPSA_URI_SCHEME)
            && let Ok(uri) = CapsaUri::parse(token[pos..].trim_end_matches(']'))
        {
            out.push(uri);
        }
    }
    out
}

/// Domain-separated keys derived strictly from the 256-bit random `master_key`.
/// The Relay ONLY observes `locator`; it never learns `aead_key` or `nonce_prefix`.
pub struct CapsaKeys {
    pub locator: [u8; 32],
    aead_key: Zeroizing<[u8; 32]>,
    nonce_prefix: [u8; 4],
}

impl CapsaKeys {
    pub fn derive(master_key: &[u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(b"capsa/1/locator");
        h.update(master_key);
        let locator: [u8; 32] = h.finalize().into();

        let mut h = Sha256::new();
        h.update(b"capsa/1/aead-key");
        h.update(master_key);
        let aead_key = Zeroizing::new(h.finalize().into());

        let mut h = Sha256::new();
        h.update(b"capsa/1/nonce-prefix");
        h.update(master_key);
        let digest: [u8; 32] = h.finalize().into();
        let mut nonce_prefix = [0u8; 4];
        nonce_prefix.copy_from_slice(&digest[..4]);

        Self {
            locator,
            aead_key,
            nonce_prefix,
        }
    }

    fn chunk_nonce(&self, chunk_index: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(&self.nonce_prefix);
        n[4..12].copy_from_slice(&chunk_index.to_be_bytes());
        n
    }

    fn chunk_aad(&self, kind: u8, chunk_index: u64) -> [u8; 53] {
        let mut aad = [0u8; 53];
        aad[0..11].copy_from_slice(b"capsa/1/aad");
        aad[11..43].copy_from_slice(&self.locator);
        aad[43] = CAPSA_VERSION;
        aad[44] = kind;
        aad[45..53].copy_from_slice(&chunk_index.to_be_bytes());
        aad
    }

    /// Seal a data or manifest chunk into a Relay record payload:
    /// `version(1) || kind(1) || chunk_index(8) || AES-256-GCM(plaintext, AAD)`.
    /// Restricted to `pub(crate)` so external callers MUST go through `ChunkSealer`, preventing
    /// accidental AES-GCM nonce reuse under a single random key.
    pub(crate) fn seal_chunk(
        &self,
        kind: u8,
        chunk_index: u64,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CapsaError> {
        if chunk_index > MAX_CHUNKS_PER_DROP {
            return Err(CapsaError::LimitExceeded(format!(
                "chunk index {chunk_index} exceeds single-key safety cap {MAX_CHUNKS_PER_DROP}"
            )));
        }
        if RECORD_OVERHEAD.saturating_add(plaintext.len()) > MAX_CHUNK_RECORD_BYTES {
            return Err(CapsaError::LimitExceeded(format!(
                "chunk size {} exceeds max record size {MAX_CHUNK_RECORD_BYTES}",
                RECORD_OVERHEAD.saturating_add(plaintext.len())
            )));
        }
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*self.aead_key));
        let nonce_bytes = self.chunk_nonce(chunk_index);
        let nonce = Nonce::from(nonce_bytes);
        let aad = self.chunk_aad(kind, chunk_index);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CapsaError::Crypto)?;

        let mut out = Vec::with_capacity(RECORD_HEADER_LEN + ct.len());
        out.push(CAPSA_VERSION);
        out.push(kind);
        out.extend_from_slice(&chunk_index.to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Open and authenticate a Relay record payload. Returns `(kind, chunk_index, plaintext)`.
    /// Strictly enforces Capsa V1 record size (`<= 1 MiB`) and chunk index (`<= MAX_CHUNKS_PER_DROP`)
    /// BEFORE invoking AEAD decryption.
    pub fn open_chunk(&self, record: &[u8]) -> Result<(u8, u64, Vec<u8>), CapsaError> {
        if record.len() < RECORD_OVERHEAD || record.len() > MAX_CHUNK_RECORD_BYTES {
            return Err(CapsaError::Crypto);
        }
        let version = record[0];
        let kind = record[1];
        if version != CAPSA_VERSION || !matches!(kind, KIND_DATA | KIND_MANIFEST) {
            return Err(CapsaError::Crypto);
        }
        let chunk_index = u64::from_be_bytes(record[2..10].try_into().unwrap());
        if chunk_index > MAX_CHUNKS_PER_DROP {
            return Err(CapsaError::Crypto);
        }
        if kind == KIND_DATA && chunk_index >= MAX_CHUNKS_PER_DROP {
            return Err(CapsaError::Crypto);
        }
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*self.aead_key));
        let nonce_bytes = self.chunk_nonce(chunk_index);
        let nonce = Nonce::from(nonce_bytes);
        let aad = self.chunk_aad(kind, chunk_index);
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &record[RECORD_HEADER_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| CapsaError::Crypto)?;
        if kind == KIND_DATA && pt.is_empty() {
            return Err(CapsaError::Crypto);
        }
        Ok((kind, chunk_index, pt))
    }
}

/// Monotonic chunk sealer guaranteeing unique strictly-increasing `chunk_index` nonces
/// for a single freshly generated random `master_key` (enforces NIST SP 800-38D single-key cap),
/// and producing the content-committed `CapsaUri` (`key + manifest_hash`) upon finalizing Manifest.
pub struct ChunkSealer {
    relay: String,
    pin: Option<[u8; 32]>,
    key: Zeroizing<[u8; 32]>,
    keys: CapsaKeys,
    next_index: u64,
    finished: bool,
}

impl ChunkSealer {
    /// Generate a brand-new 256-bit random single-use `ChunkSealer` for `relay`.
    /// Because external callers cannot construct a `ChunkSealer` from an existing key, AES-GCM
    /// nonce reuse across two sealers is prevented by construction.
    pub fn create_drop(relay: String, pin: Option<[u8; 32]>) -> Result<Self, CapsaError> {
        validate_relay_authority(&relay)?;
        let canonical =
            plica_relay_client::normalize_relay_endpoint(&relay).map_err(CapsaError::InvalidUri)?;
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut()).map_err(|_| CapsaError::Crypto)?;
        let keys = CapsaKeys::derive(&key);
        Ok(Self {
            relay: canonical,
            pin,
            key,
            keys,
            next_index: 0,
            finished: false,
        })
    }

    /// Build a `CapsaUri` bound to a specific `manifest_hash` (used internally and in truncation tests).
    pub fn uri_for_manifest_hash(&self, manifest_hash: [u8; 32]) -> CapsaUri {
        CapsaUri {
            relay: self.relay.clone(),
            key: self.key.clone(),
            manifest_hash,
            pin: self.pin,
        }
    }

    pub fn locator(&self) -> [u8; 32] {
        self.keys.locator
    }

    pub fn data_chunks_sealed(&self) -> u64 {
        self.next_index
    }

    pub fn seal_next_data(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, CapsaError> {
        if self.finished {
            return Err(CapsaError::LimitExceeded(
                "cannot seal data chunk after final manifest or poisoned sealer state".into(),
            ));
        }
        if self.next_index >= MAX_CHUNKS_PER_DROP {
            return Err(CapsaError::LimitExceeded(format!(
                "exceeded maximum {MAX_CHUNKS_PER_DROP} data chunks per single-key drop"
            )));
        }
        if plaintext.is_empty() {
            return Err(CapsaError::InvalidManifest(
                "data chunk plaintext must be non-empty (>= 1 byte); empty files must use 0 chunks"
                    .into(),
            ));
        }
        let max_plain = MAX_CHUNK_RECORD_BYTES - RECORD_OVERHEAD;
        if plaintext.len() > max_plain {
            return Err(CapsaError::LimitExceeded(format!(
                "data chunk plaintext ({} bytes) exceeds V1 max {max_plain} bytes",
                plaintext.len()
            )));
        }
        let idx = self.next_index;
        match self.keys.seal_chunk(KIND_DATA, idx, plaintext) {
            Ok(sealed) => {
                self.next_index += 1;
                Ok(sealed)
            }
            Err(e) => {
                // Seal/poison this single-key instance on cryptographic error so nonce state
                // can never become ambiguous.
                self.finished = true;
                Err(e)
            }
        }
    }

    /// Seal the final Manifest and return `(sealed_manifest_record, content_committed_uri)`.
    pub fn seal_final_manifest(
        &mut self,
        manifest: &CapsaManifest,
    ) -> Result<(Vec<u8>, CapsaUri), CapsaError> {
        if self.finished {
            return Err(CapsaError::LimitExceeded(
                "final manifest already sealed".into(),
            ));
        }
        if manifest.total_chunks != self.next_index {
            return Err(CapsaError::InvalidManifest(format!(
                "manifest total_chunks ({}) does not match sealed data chunks ({})",
                manifest.total_chunks, self.next_index
            )));
        }
        let bytes = manifest.encode()?;
        let manifest_hash: [u8; 32] = Sha256::digest(&bytes).into();
        let sealed = self
            .keys
            .seal_chunk(KIND_MANIFEST, self.next_index, &bytes)?;
        self.finished = true;
        let uri = self.uri_for_manifest_hash(manifest_hash);
        Ok((sealed, uri))
    }
}

/// Encrypted final manifest verifying total byte length, chunk count, whole-file SHA-256,
/// optional sanitized basename, and per-chunk plaintext SHA-256 hashes (allowing `capsa get`
/// to verify every chunk against the URI-committed `manifest_hash` BEFORE writing 1 byte to STDOUT).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsaManifest {
    pub total_bytes: u64,
    pub total_chunks: u64,
    pub sha256: [u8; 32],
    pub filename: Option<String>,
    /// Ordered SHA-256 digests of each data chunk's plaintext (`len == total_chunks`).
    pub chunk_hashes: Vec<[u8; 32]>,
}

impl CapsaManifest {
    /// Shared structural invariants enforced symmetrically by BOTH [`Self::encode`] and [`Self::decode`].
    pub fn validate(&self) -> Result<Vec<u8>, CapsaError> {
        if self.total_chunks > MAX_CHUNKS_PER_DROP {
            return Err(CapsaError::InvalidManifest(format!(
                "total_chunks {} exceeds V1 cap {MAX_CHUNKS_PER_DROP}",
                self.total_chunks
            )));
        }
        if self.chunk_hashes.len() as u64 != self.total_chunks {
            return Err(CapsaError::InvalidManifest(format!(
                "chunk_hashes length {} does not match total_chunks {}",
                self.chunk_hashes.len(),
                self.total_chunks
            )));
        }
        let max_chunk_plain = (MAX_CHUNK_RECORD_BYTES - RECORD_OVERHEAD) as u64;
        let max_possible_bytes = self
            .total_chunks
            .saturating_mul(max_chunk_plain)
            .min(MAX_DROP_TOTAL_BYTES);
        if self.total_bytes > max_possible_bytes {
            return Err(CapsaError::InvalidManifest(format!(
                "manifest total_bytes ({}) is impossible for total_chunks ({}, max {max_possible_bytes} bytes)",
                self.total_bytes, self.total_chunks
            )));
        }
        if self.total_bytes < self.total_chunks {
            return Err(CapsaError::InvalidManifest(format!(
                "manifest total_bytes ({}) cannot be smaller than total_chunks ({}); every data chunk must be >= 1 byte and empty files must have 0 chunks",
                self.total_bytes, self.total_chunks
            )));
        }
        if self.total_chunks == 0 {
            let empty_sha: [u8; 32] = Sha256::digest([]).into();
            if self.total_bytes != 0 || self.sha256 != empty_sha {
                return Err(CapsaError::InvalidManifest(
                    "zero-chunk manifest must have total_bytes == 0 and empty SHA-256".into(),
                ));
            }
        }
        let name_bytes = match self.filename {
            Some(ref raw) => {
                let clean = sanitize_filename(raw)
                    .ok_or_else(|| CapsaError::InvalidFilename(raw.clone()))?;
                clean.into_bytes()
            }
            None => Vec::new(),
        };
        if name_bytes.len() > MAX_FILENAME_BYTES {
            return Err(CapsaError::InvalidFilename(
                "filename exceeds 255 UTF-8 bytes".into(),
            ));
        }
        Ok(name_bytes)
    }

    /// Produce the canonical unencrypted `encoded_manifest` byte representation whose
    /// `SHA-256` is committed inside `capsa://<host:port>/<key>.<manifest_hash>`.
    pub fn encode(&self) -> Result<Vec<u8>, CapsaError> {
        let name_bytes = self.validate()?;
        let hashes_len = self.chunk_hashes.len().saturating_mul(32);
        let mut out = Vec::with_capacity(50 + name_bytes.len() + hashes_len);
        out.extend_from_slice(&self.total_bytes.to_be_bytes());
        out.extend_from_slice(&self.total_chunks.to_be_bytes());
        out.extend_from_slice(&self.sha256);
        out.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(&name_bytes);
        for h in &self.chunk_hashes {
            out.extend_from_slice(h);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CapsaError> {
        if bytes.len() < 50 {
            return Err(CapsaError::InvalidManifest("manifest too short".into()));
        }
        let total_bytes = u64::from_be_bytes(bytes[0..8].try_into().unwrap());
        let total_chunks = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        if total_chunks > MAX_CHUNKS_PER_DROP {
            return Err(CapsaError::InvalidManifest(format!(
                "total_chunks {total_chunks} exceeds V1 cap {MAX_CHUNKS_PER_DROP}"
            )));
        }
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(&bytes[16..48]);
        let name_len = u16::from_be_bytes(bytes[48..50].try_into().unwrap()) as usize;
        let expected_len = 50usize
            .checked_add(name_len)
            .and_then(|v| v.checked_add((total_chunks as usize).checked_mul(32)?))
            .ok_or_else(|| CapsaError::InvalidManifest("manifest size overflow".into()))?;
        if name_len > MAX_FILENAME_BYTES || bytes.len() != expected_len {
            return Err(CapsaError::InvalidManifest(
                "invalid manifest length or chunk_hashes section".into(),
            ));
        }
        let filename = if name_len == 0 {
            None
        } else {
            let s = std::str::from_utf8(&bytes[50..50 + name_len])
                .map_err(|_| CapsaError::InvalidManifest("filename is not valid UTF-8".into()))?;
            let clean = sanitize_filename(s)
                .ok_or_else(|| CapsaError::InvalidManifest("unsafe filename in manifest".into()))?;
            Some(clean)
        };
        let hashes_start = 50 + name_len;
        let mut chunk_hashes = Vec::with_capacity(total_chunks as usize);
        for i in 0..(total_chunks as usize) {
            let off = hashes_start + i * 32;
            let mut h = [0u8; 32];
            h.copy_from_slice(&bytes[off..off + 32]);
            chunk_hashes.push(h);
        }
        let manifest = Self {
            total_bytes,
            total_chunks,
            sha256,
            filename,
            chunk_hashes,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

fn is_bidi_control(c: char) -> bool {
    let cp = c as u32;
    cp == 0x061C
        || (0x200E..=0x200F).contains(&cp)
        || (0x202A..=0x202E).contains(&cp)
        || (0x2066..=0x2069).contains(&cp)
}

/// Strictly sanitize a filename down to a safe cross-platform single-segment basename:
/// - Rejects path separators (`/`, `\`), drive letters/streams (`:`), Windows forbidden chars
///   (`<`, `>`, `"`, `|`, `?`, `*`), NUL/control chars, Unicode BiDi override characters (preventing
///   extension spoofing in terminals/GUIs), trailing dots/spaces, `.` / `..`,
///   and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`,
///   including superscript digit variants).
/// - Verifies `std::path::Path` parses it as strictly a single `Component::Normal` segment.
pub fn sanitize_filename(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.len() > MAX_FILENAME_BYTES
        || raw == "."
        || raw == ".."
        || raw.ends_with('.')
        || raw.chars().any(|c| {
            c.is_control()
                || is_bidi_control(c)
                || matches!(
                    c,
                    '/' | '\\' | ':' | '\0' | '<' | '>' | '"' | '|' | '?' | '*'
                )
        })
    {
        return None;
    }
    let trimmed = raw;
    // Reject Windows reserved device names (bare, superscript digit variants COM¹-³, LPT¹-³,
    // or with any extension like `CON.txt`).
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    ) {
        return None;
    }
    let mut comps = std::path::Path::new(trimmed).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Some(trimmed.to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_roundtrip_strict_authority_and_malformed_pin_rejection() {
        let pin = [0xABu8; 32];
        let mh = [0xCDu8; 32];
        let u1 = CapsaUri::generate("relay.example.com:7443".into(), mh, None).unwrap();
        let u2 = CapsaUri::generate("127.0.0.1:7443".into(), mh, Some(pin)).unwrap();
        let u3 = CapsaUri::generate("[::1]:7443".into(), mh, None).unwrap();

        let s1 = u1.to_uri_string();
        let s2 = u2.to_uri_string();
        let s3 = u3.to_uri_string();
        assert_eq!(CapsaUri::parse(&s1).unwrap(), u1);
        assert_eq!(CapsaUri::parse(&s2).unwrap(), u2);
        assert_eq!(CapsaUri::parse(&s3).unwrap(), u3);

        assert_eq!(
            extract_capsa_uris(&format!("[{s1}] [{s2}] [{s3}]")),
            vec![u1.clone(), u2.clone(), u3.clone()]
        );
        // Invalid authorities rejected
        assert!(validate_relay_authority("foo:notaport").is_err());
        assert!(validate_relay_authority("foo:0").is_err());
        assert!(validate_relay_authority("[::1:7443").is_err());
        assert!(validate_relay_authority("bad..host:7443").is_err());

        // Malformed `#pin` MUST NOT be silently downgraded to an unpinned URI by the extractor!
        let malformed_pin_uri = format!("{s1}#deadbeef");
        assert!(extract_capsa_uris(&malformed_pin_uri).is_empty());
        let overlong_pin_uri = format!("{s2}aa");
        assert!(extract_capsa_uris(&overlong_pin_uri).is_empty());

        // Simulate real `plica log` 5-column TSV where `\n` is literally escaped as `\\n` right after the URI!
        let tsv = format!(
            "1700000000\t1700000001\tBob\tdeadbeef\tHere is file 1: {s1}\\nNext line\n\
             1700000002\t1700000003\tAlice\tcafebabe\t{s2}\\twith note\n"
        );
        let found = extract_capsa_uris(&tsv);
        assert_eq!(found, vec![u1, u2]);

        // Local Pin precedence & conflict rejection
        let local = [0x11u8; 32];
        let other = [0x22u8; 32];
        assert_eq!(
            resolve_effective_pin("r:7443", Some(local), None).unwrap(),
            Some(local)
        );
        assert_eq!(
            resolve_effective_pin("r:7443", Some(local), Some(local)).unwrap(),
            Some(local)
        );
        assert!(matches!(
            resolve_effective_pin("r:7443", Some(local), Some(other)),
            Err(CapsaError::PinConflict { .. })
        ));
    }

    #[test]
    fn chunk_aead_and_manifest_security() {
        let uri = CapsaUri::generate("127.0.0.1:7443".into(), [0x11u8; 32], None).unwrap();
        let keys = uri.derive_keys();

        let sealed = keys.seal_chunk(KIND_DATA, 0, b"hello capsa").unwrap();
        let (k, idx, pt) = keys.open_chunk(&sealed).unwrap();
        assert_eq!(
            (k, idx, pt.as_slice()),
            (KIND_DATA, 0, b"hello capsa".as_slice())
        );

        // Tampering chunk_index header fails AAD verification
        let mut tampered = sealed.clone();
        tampered[9] ^= 1;
        assert!(keys.open_chunk(&tampered).is_err());

        // Tampering kind fails AAD verification
        let mut tampered_kind = sealed.clone();
        tampered_kind[1] = KIND_MANIFEST;
        assert!(keys.open_chunk(&tampered_kind).is_err());

        // Manifest roundtrip + path traversal rejection
        let m = CapsaManifest {
            total_bytes: 12345,
            total_chunks: 2,
            sha256: [0x42; 32],
            filename: Some("photo.png".into()),
            chunk_hashes: vec![[0x11; 32], [0x22; 32]],
        };
        assert_eq!(CapsaManifest::decode(&m.encode().unwrap()).unwrap(), m);
        // Mismatched chunk_hashes length rejected
        let bad_m = CapsaManifest {
            total_bytes: 12345,
            total_chunks: 2,
            sha256: [0x42; 32],
            filename: Some("photo.png".into()),
            chunk_hashes: vec![[0x11; 32]],
        };
        assert!(bad_m.encode().is_err());
        assert!(sanitize_filename("../etc/passwd").is_none());
        assert!(sanitize_filename("a/b.txt").is_none());
        assert!(sanitize_filename("..").is_none());
        assert!(sanitize_filename("ok-file_1.tar.gz").is_some());
    }

    #[test]
    fn capsa_v1_deterministic_test_vector() {
        let master_key = [0x01u8; 32];
        let keys = CapsaKeys::derive(&master_key);
        let chunk_pt = b"hello capsa";
        let chunk_sha: [u8; 32] = Sha256::digest(chunk_pt).into();
        let manifest = CapsaManifest {
            total_bytes: chunk_pt.len() as u64,
            total_chunks: 1,
            sha256: chunk_sha,
            filename: Some("hello.txt".into()),
            chunk_hashes: vec![chunk_sha],
        };
        let encoded_manifest = manifest.encode().unwrap();
        let manifest_hash: [u8; 32] = Sha256::digest(&encoded_manifest).into();
        let uri = CapsaUri {
            relay: "relay.example.com:7443".into(),
            key: Zeroizing::new(master_key),
            manifest_hash,
            pin: None,
        };
        let data_aad = keys.chunk_aad(KIND_DATA, 0);
        let sealed_data = keys.seal_chunk(KIND_DATA, 0, chunk_pt).unwrap();
        let sealed_manifest = keys
            .seal_chunk(KIND_MANIFEST, 1, &encoded_manifest)
            .unwrap();

        // Cross-check roundtrip opening & URI parsing
        assert_eq!(CapsaUri::parse(&uri.to_uri_string()).unwrap(), uri);
        assert_eq!(
            keys.open_chunk(&sealed_data).unwrap(),
            (KIND_DATA, 0, chunk_pt.to_vec())
        );
        assert_eq!(
            keys.open_chunk(&sealed_manifest).unwrap(),
            (KIND_MANIFEST, 1, encoded_manifest.clone())
        );

        // Lock exact deterministic test vector independently cross-checked against OpenSSL 3
        // (mirrored verbatim in CAPSA.md Appendix A)
        assert_eq!(
            uri.to_uri_string(),
            "capsa://relay.example.com:7443/AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE.BkTOj6lk35_Misk2FGpOyb3namw4Z-63Ea-G-hRG7js"
        );
        assert_eq!(
            hex::encode(keys.locator),
            "b530e4ef3015ea975cb32111df5c4076cd51cc07f1906a94a8c68cb7e2cae307"
        );
        assert_eq!(
            hex::encode(&encoded_manifest),
            "000000000000000b0000000000000001afd8482d0dacf1fa3fbed0fc84691bc05200a82668891ce6359024b4f8e0d909000968656c6c6f2e747874afd8482d0dacf1fa3fbed0fc84691bc05200a82668891ce6359024b4f8e0d909"
        );
        assert_eq!(
            hex::encode(manifest_hash),
            "0644ce8fa964df9fcc8ac936146a4ec9bde76a6c3867eeb711af86fa1446ee3b"
        );
        assert_eq!(
            hex::encode(data_aad),
            "63617073612f312f616164b530e4ef3015ea975cb32111df5c4076cd51cc07f1906a94a8c68cb7e2cae30701010000000000000000"
        );
        assert_eq!(
            hex::encode(&sealed_data),
            "01010000000000000000f04c303c30a2c0f34db2b8d8d45e92ce9a79117993c5693dcc5616"
        );
        assert_eq!(
            hex::encode(&sealed_manifest),
            "0102000000000000000146d1aad0f09ae1930367e9780941031aca509577a714982bf3ac6b48e82af59ce464464743f5b98df4d224b95e009a4492b0785f78ac0c9ed3967d372b619666ddfacd389193a09b6918d31b20ea9c49f10f63662f647acdf97c004309c6412332f4952574d37cd961b64b"
        );
    }
}
