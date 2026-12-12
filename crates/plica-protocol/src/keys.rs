use crate::hpke_pq::{
    HpkeError, ML_KEM_768_PK_LEN, ML_KEM_768_SEED_LEN, ml_kem_768_dk_from_seed,
    ml_kem_768_pk_from_seed, parse_ml_kem_768_ek,
};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Keypair, MlDsa65, Seed as MlDsaSeed,
    Signature, SigningKey, VerifyingKey,
};
use ml_kem::{DecapsulationKey, KeyExport, MlKem768};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const ML_DSA_65_PK_LEN: usize = 1952;
pub const ML_DSA_65_SEED_LEN: usize = 32;
pub const ML_DSA_65_SIG_LEN: usize = 3309;

pub const IDENTITY_PRIVATE_SEED_LEN: usize = ML_DSA_65_SEED_LEN + ML_KEM_768_SEED_LEN; // 96
pub const IDENTITY_PUBLIC_CARD_LEN: usize =
    ML_DSA_65_PK_LEN + ML_KEM_768_PK_LEN + ML_DSA_65_SIG_LEN; // 6445

pub const INBOX_BINDING_CTX: &[u8] = b"Plica/1/identity-inbox";
pub const PLICA_VERSION_1: u8 = 0x01;

#[derive(Debug, Error)]
pub enum KeyError {
    #[error("OS CSPRNG failure")]
    RngFailed,
    #[error("invalid public key encoding")]
    InvalidPublicKey,
    #[error("invalid signature encoding")]
    InvalidSignature,
    #[error("invalid identity inbox binding signature")]
    InvalidInboxBinding,
    #[error("ML-DSA signing failure")]
    SigningFailed,
    #[error("invalid key material length: expected {expected}, got {got}")]
    InvalidLength { expected: usize, got: usize },
    #[error(transparent)]
    Hpke(#[from] HpkeError),
}

/// 32-byte SHA-256 fingerprint of an ML-DSA-65 signing public key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityId(pub [u8; 32]);

impl IdentityId {
    pub fn from_sign_pk(sign_pk: &[u8; ML_DSA_65_PK_LEN]) -> Self {
        Self(Sha256::digest(sign_pk).into())
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Fixed 12-char lowercase hex short fingerprint per PLICA.md Section 14.2.
    pub fn short_hex(&self) -> String {
        self.to_hex()[..12].to_string()
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let bytes = hex::decode(s).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(Self(arr))
    }
}

impl std::fmt::Debug for IdentityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IdentityId({})", self.short_hex())
    }
}

impl std::fmt::Display for IdentityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 32-byte SHA-256 fingerprint of an ML-KEM-768 Room public key (also used raw as Relay Locator).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RoomId(pub [u8; 32]);

impl RoomId {
    pub fn from_room_pk(room_pk: &[u8; ML_KEM_768_PK_LEN]) -> Self {
        Self(Sha256::digest(room_pk).into())
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn short_hex(&self) -> String {
        self.to_hex()[..12].to_string()
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        let bytes = hex::decode(s).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(Self(arr))
    }
}

impl std::fmt::Debug for RoomId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RoomId({})", self.short_hex())
    }
}

impl std::fmt::Display for RoomId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

pub(crate) fn inbox_binding_bytes(
    sign_pk: &[u8; ML_DSA_65_PK_LEN],
    inbox_pk: &[u8; ML_KEM_768_PK_LEN],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + ML_DSA_65_PK_LEN + ML_KEM_768_PK_LEN);
    out.push(PLICA_VERSION_1);
    out.extend_from_slice(sign_pk);
    out.extend_from_slice(inbox_pk);
    out
}

/// Deterministic FIPS 204 ML-DSA-65 signing (`rnd = 0^32`, test vectors only).
#[cfg(test)]
pub(crate) fn ml_dsa_65_sign_deterministic_for_test(
    expanded: &ExpandedSigningKey<MlDsa65>,
    data: &[u8],
    ctx: &[u8],
) -> Result<[u8; ML_DSA_65_SIG_LEN], KeyError> {
    let sig = expanded
        .sign_deterministic(data, ctx)
        .map_err(|_| KeyError::SigningFailed)?;
    let enc = sig.encode();
    let mut out = [0u8; ML_DSA_65_SIG_LEN];
    out.copy_from_slice(enc.as_slice());
    Ok(out)
}

/// Sign `data` using a pre-expanded ML-DSA-65 signing key (avoids per-message keygen).
pub(crate) fn ml_dsa_65_sign_expanded(
    expanded: &ExpandedSigningKey<MlDsa65>,
    data: &[u8],
    ctx: &[u8],
) -> Result<[u8; ML_DSA_65_SIG_LEN], KeyError> {
    let mut rng = getrandom::SysRng;
    let sig = expanded
        .sign_randomized(data, ctx, &mut rng)
        .map_err(|_| KeyError::SigningFailed)?;
    let enc = sig.encode();
    let mut out = [0u8; ML_DSA_65_SIG_LEN];
    out.copy_from_slice(enc.as_slice());
    Ok(out)
}

/// Verify an ML-DSA-65 signature over `data` with FIPS 204 context `ctx`.
pub(crate) fn ml_dsa_65_verify(
    sign_pk: &[u8; ML_DSA_65_PK_LEN],
    data: &[u8],
    ctx: &[u8],
    signature: &[u8; ML_DSA_65_SIG_LEN],
) -> Result<bool, KeyError> {
    let vk_arr = EncodedVerifyingKey::<MlDsa65>::try_from(sign_pk.as_slice())
        .map_err(|_| KeyError::InvalidPublicKey)?;
    let vk = VerifyingKey::<MlDsa65>::decode(&vk_arr);
    let sig_arr = EncodedSignature::<MlDsa65>::try_from(signature.as_slice())
        .map_err(|_| KeyError::InvalidSignature)?;
    let Some(sig) = Signature::<MlDsa65>::decode(&sig_arr) else {
        return Ok(false);
    };
    Ok(vk.verify_with_context(data, ctx, &sig))
}

/// Derive the 1952-byte ML-DSA-65 public key from a 32-byte FIPS 204 seed `xi`.
pub fn ml_dsa_65_pk_from_seed(sign_seed: &[u8; ML_DSA_65_SEED_LEN]) -> [u8; ML_DSA_65_PK_LEN] {
    let mut seed = MlDsaSeed::default();
    seed.copy_from_slice(sign_seed);
    let sk = SigningKey::<MlDsa65>::from_seed(&seed);
    seed.zeroize();
    let vk = sk.verifying_key();
    let enc = vk.encode();
    let mut out = [0u8; ML_DSA_65_PK_LEN];
    out.copy_from_slice(enc.as_slice());
    out
}

/// Full private Identity: independent ML-DSA-65 signing seed (32B) + ML-KEM-768 personal inbox seed (64B).
/// Caches the expanded ML-DSA signing key so sending multiple messages does not re-run key generation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Identity {
    sign_private_seed: [u8; ML_DSA_65_SEED_LEN],
    inbox_private_seed: [u8; ML_KEM_768_SEED_LEN],
    #[zeroize(skip)]
    expanded_sign_key: Arc<ExpandedSigningKey<MlDsa65>>,
    #[zeroize(skip)]
    sign_public_key: [u8; ML_DSA_65_PK_LEN],
    #[zeroize(skip)]
    inbox_public_key: [u8; ML_KEM_768_PK_LEN],
    #[zeroize(skip)]
    id: IdentityId,
    #[zeroize(skip)]
    inbox_room_id: RoomId,
}

impl Identity {
    /// Generate a new Identity with two independent CSPRNG seeds.
    pub fn generate() -> Result<Self, KeyError> {
        let mut sign_seed = [0u8; ML_DSA_65_SEED_LEN];
        let mut inbox_seed = [0u8; ML_KEM_768_SEED_LEN];
        getrandom::fill(&mut sign_seed).map_err(|_| KeyError::RngFailed)?;
        getrandom::fill(&mut inbox_seed).map_err(|_| KeyError::RngFailed)?;
        let res = Self::from_seeds(sign_seed, inbox_seed);
        sign_seed.zeroize();
        inbox_seed.zeroize();
        Ok(res)
    }

    pub fn from_seeds(
        sign_private_seed: [u8; ML_DSA_65_SEED_LEN],
        inbox_private_seed: [u8; ML_KEM_768_SEED_LEN],
    ) -> Self {
        let mut dsa_seed = MlDsaSeed::default();
        dsa_seed.copy_from_slice(&sign_private_seed);
        let sk = SigningKey::<MlDsa65>::from_seed(&dsa_seed);
        dsa_seed.zeroize();
        let vk_enc = sk.verifying_key().encode();
        let mut sign_public_key = [0u8; ML_DSA_65_PK_LEN];
        sign_public_key.copy_from_slice(vk_enc.as_slice());
        let expanded_sign_key = Arc::new(sk.expanded_key().clone());

        let inbox_public_key = ml_kem_768_pk_from_seed(&inbox_private_seed);
        let id = IdentityId::from_sign_pk(&sign_public_key);
        let inbox_room_id = RoomId::from_room_pk(&inbox_public_key);
        Self {
            sign_private_seed,
            inbox_private_seed,
            expanded_sign_key,
            sign_public_key,
            inbox_public_key,
            id,
            inbox_room_id,
        }
    }

    pub fn from_combined_seed(bytes: &[u8; IDENTITY_PRIVATE_SEED_LEN]) -> Self {
        let mut sign_seed = [0u8; ML_DSA_65_SEED_LEN];
        let mut inbox_seed = [0u8; ML_KEM_768_SEED_LEN];
        sign_seed.copy_from_slice(&bytes[..ML_DSA_65_SEED_LEN]);
        inbox_seed.copy_from_slice(&bytes[ML_DSA_65_SEED_LEN..]);
        let res = Self::from_seeds(sign_seed, inbox_seed);
        sign_seed.zeroize();
        inbox_seed.zeroize();
        res
    }

    pub fn to_combined_seed(&self) -> [u8; IDENTITY_PRIVATE_SEED_LEN] {
        let mut out = [0u8; IDENTITY_PRIVATE_SEED_LEN];
        out[..ML_DSA_65_SEED_LEN].copy_from_slice(&self.sign_private_seed);
        out[ML_DSA_65_SEED_LEN..].copy_from_slice(&self.inbox_private_seed);
        out
    }

    pub fn id(&self) -> IdentityId {
        self.id
    }

    pub fn inbox_room_id(&self) -> RoomId {
        self.inbox_room_id
    }

    pub fn sign_public_key(&self) -> &[u8; ML_DSA_65_PK_LEN] {
        &self.sign_public_key
    }

    pub fn inbox_public_key(&self) -> &[u8; ML_KEM_768_PK_LEN] {
        &self.inbox_public_key
    }

    pub(crate) fn expanded_sign_key(&self) -> &ExpandedSigningKey<MlDsa65> {
        &self.expanded_sign_key
    }

    /// Return the personal inbox as a `Room` handle for decrypting inbox messages.
    pub fn inbox_room(&self) -> Room {
        Room::from_seed(self.inbox_private_seed)
    }

    /// Export a verified public Identity card (`sign_pk || inbox_pk || inbox_binding_sig`).
    pub fn to_public_card(&self) -> Result<IdentityPublic, KeyError> {
        let binding_input = inbox_binding_bytes(&self.sign_public_key, &self.inbox_public_key);
        let binding_sig =
            ml_dsa_65_sign_expanded(&self.expanded_sign_key, &binding_input, INBOX_BINDING_CTX)?;
        Ok(IdentityPublic {
            sign_public_key: self.sign_public_key,
            inbox_public_key: self.inbox_public_key,
            inbox_binding_sig: binding_sig,
            id: self.id,
            inbox_room_id: self.inbox_room_id,
        })
    }
}

/// Public Identity card: ML-DSA-65 signing pubkey + ML-KEM-768 personal inbox pubkey + self-signed binding.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityPublic {
    sign_public_key: [u8; ML_DSA_65_PK_LEN],
    inbox_public_key: [u8; ML_KEM_768_PK_LEN],
    inbox_binding_sig: [u8; ML_DSA_65_SIG_LEN],
    id: IdentityId,
    inbox_room_id: RoomId,
}

impl IdentityPublic {
    /// Parse and strictly verify a 6445-byte Identity public card.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != IDENTITY_PUBLIC_CARD_LEN {
            return Err(KeyError::InvalidLength {
                expected: IDENTITY_PUBLIC_CARD_LEN,
                got: bytes.len(),
            });
        }
        let mut sign_public_key = [0u8; ML_DSA_65_PK_LEN];
        let mut inbox_public_key = [0u8; ML_KEM_768_PK_LEN];
        let mut inbox_binding_sig = [0u8; ML_DSA_65_SIG_LEN];
        sign_public_key.copy_from_slice(&bytes[0..ML_DSA_65_PK_LEN]);
        inbox_public_key
            .copy_from_slice(&bytes[ML_DSA_65_PK_LEN..ML_DSA_65_PK_LEN + ML_KEM_768_PK_LEN]);
        inbox_binding_sig.copy_from_slice(&bytes[ML_DSA_65_PK_LEN + ML_KEM_768_PK_LEN..]);

        // Validate ML-KEM-768 public key encapsulation encoding
        parse_ml_kem_768_ek(&inbox_public_key)?;

        // Verify self-signed inbox binding
        let binding_input = inbox_binding_bytes(&sign_public_key, &inbox_public_key);
        if !ml_dsa_65_verify(
            &sign_public_key,
            &binding_input,
            INBOX_BINDING_CTX,
            &inbox_binding_sig,
        )? {
            return Err(KeyError::InvalidInboxBinding);
        }

        let id = IdentityId::from_sign_pk(&sign_public_key);
        let inbox_room_id = RoomId::from_room_pk(&inbox_public_key);
        Ok(Self {
            sign_public_key,
            inbox_public_key,
            inbox_binding_sig,
            id,
            inbox_room_id,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(IDENTITY_PUBLIC_CARD_LEN);
        out.extend_from_slice(&self.sign_public_key);
        out.extend_from_slice(&self.inbox_public_key);
        out.extend_from_slice(&self.inbox_binding_sig);
        out
    }

    pub fn id(&self) -> IdentityId {
        self.id
    }

    pub fn inbox_room_id(&self) -> RoomId {
        self.inbox_room_id
    }

    pub fn sign_public_key(&self) -> &[u8; ML_DSA_65_PK_LEN] {
        &self.sign_public_key
    }

    pub fn inbox_public_key(&self) -> &[u8; ML_KEM_768_PK_LEN] {
        &self.inbox_public_key
    }

    pub fn inbox_room_public(&self) -> RoomPublic {
        RoomPublic {
            public_key: self.inbox_public_key,
            id: self.inbox_room_id,
        }
    }
}

/// Full private Room (ML-KEM-768 64-byte seed `d || z`).
/// Caches the expanded `DecapsulationKey` to avoid re-running key generation on every candidate Envelope.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Room {
    private_seed: [u8; ML_KEM_768_SEED_LEN],
    #[zeroize(skip)]
    decapsulation_key: Arc<DecapsulationKey<MlKem768>>,
    #[zeroize(skip)]
    public_key: [u8; ML_KEM_768_PK_LEN],
    #[zeroize(skip)]
    id: RoomId,
}

impl Room {
    pub fn generate() -> Result<Self, KeyError> {
        let mut seed = [0u8; ML_KEM_768_SEED_LEN];
        getrandom::fill(&mut seed).map_err(|_| KeyError::RngFailed)?;
        let room = Self::from_seed(seed);
        seed.zeroize();
        Ok(room)
    }

    pub fn from_seed(private_seed: [u8; ML_KEM_768_SEED_LEN]) -> Self {
        let dk = ml_kem_768_dk_from_seed(&private_seed);
        let ek_bytes = dk.encapsulation_key().to_bytes();
        let mut public_key = [0u8; ML_KEM_768_PK_LEN];
        public_key.copy_from_slice(ek_bytes.as_slice());
        let id = RoomId::from_room_pk(&public_key);
        Self {
            private_seed,
            decapsulation_key: Arc::new(dk),
            public_key,
            id,
        }
    }

    pub fn id(&self) -> RoomId {
        self.id
    }

    pub fn public_key(&self) -> &[u8; ML_KEM_768_PK_LEN] {
        &self.public_key
    }

    pub fn private_seed(&self) -> &[u8; ML_KEM_768_SEED_LEN] {
        &self.private_seed
    }

    pub(crate) fn decapsulation_key(&self) -> &DecapsulationKey<MlKem768> {
        &self.decapsulation_key
    }

    pub fn to_public(&self) -> RoomPublic {
        RoomPublic {
            public_key: self.public_key,
            id: self.id,
        }
    }
}

/// Public-only Room (ML-KEM-768 encapsulation key, 1184 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct RoomPublic {
    public_key: [u8; ML_KEM_768_PK_LEN],
    id: RoomId,
}

impl RoomPublic {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        if bytes.len() != ML_KEM_768_PK_LEN {
            return Err(KeyError::InvalidLength {
                expected: ML_KEM_768_PK_LEN,
                got: bytes.len(),
            });
        }
        let mut public_key = [0u8; ML_KEM_768_PK_LEN];
        public_key.copy_from_slice(bytes);
        parse_ml_kem_768_ek(&public_key)?;
        let id = RoomId::from_room_pk(&public_key);
        Ok(Self { public_key, id })
    }

    pub fn id(&self) -> RoomId {
        self.id
    }

    pub fn public_key(&self) -> &[u8; ML_KEM_768_PK_LEN] {
        &self.public_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_card_binding_and_tamper_rejection() {
        let id = Identity::generate().unwrap();
        let card = id.to_public_card().unwrap();
        let bytes = card.to_bytes();
        assert_eq!(bytes.len(), IDENTITY_PUBLIC_CARD_LEN);

        let parsed = IdentityPublic::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.id(), id.id());
        assert_eq!(parsed.inbox_room_id(), id.inbox_room_id());

        // Swapping inbox_pk with another Room's public key must fail binding verification
        let attacker_room = Room::generate().unwrap();
        let mut tampered = bytes.clone();
        tampered[ML_DSA_65_PK_LEN..ML_DSA_65_PK_LEN + ML_KEM_768_PK_LEN]
            .copy_from_slice(attacker_room.public_key());
        assert!(matches!(
            IdentityPublic::from_bytes(&tampered),
            Err(KeyError::InvalidInboxBinding)
        ));
    }

    #[test]
    fn seed_roundtrip_reconstructs_identical_keys() {
        let id = Identity::generate().unwrap();
        let seed = id.to_combined_seed();
        let id2 = Identity::from_combined_seed(&seed);
        assert_eq!(id.id(), id2.id());
        assert_eq!(id.inbox_room_id(), id2.inbox_room_id());
        assert_eq!(id.sign_public_key(), id2.sign_public_key());
        assert_eq!(id.inbox_public_key(), id2.inbox_public_key());

        let room = Room::generate().unwrap();
        let room2 = Room::from_seed(*room.private_seed());
        assert_eq!(room.id(), room2.id());
        assert_eq!(room.public_key(), room2.public_key());
    }
}
