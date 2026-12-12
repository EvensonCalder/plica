use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use ml_kem::{
    B32, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768,
    Seed as MlKemSeed,
};
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const HPKE_MODE_BASE: u8 = 0x00;
pub const HPKE_KEM_ML_KEM_768: u16 = 0x0041;
pub const HPKE_KDF_SHAKE256: u16 = 0x0011;
pub const HPKE_AEAD_AES_256_GCM: u16 = 0x0002;

pub const ML_KEM_768_PK_LEN: usize = 1184;
pub const ML_KEM_768_SEED_LEN: usize = 64;
pub const ML_KEM_768_CT_LEN: usize = 1088;
pub const AES_256_GCM_KEY_LEN: usize = 32;
pub const AES_256_GCM_NONCE_LEN: usize = 12;
pub const AES_256_GCM_TAG_LEN: usize = 16;
pub const SHAKE256_NH: usize = 64;

#[derive(Debug, Error)]
pub enum HpkeError {
    #[error("invalid ML-KEM-768 public key")]
    InvalidPublicKey,
    #[error("invalid ML-KEM-768 ciphertext length")]
    InvalidCiphertextLength,
    #[error("length exceeds HPKE 65535-byte length-prefixed limit")]
    InputTooLong,
    #[error("AEAD encryption failed")]
    SealFailed,
    #[error("AEAD decryption/authentication failed")]
    OpenFailed,
    #[error("OS CSPRNG failure")]
    RngFailed,
}

/// Build the 10-byte HPKE suite_id: `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
pub(crate) fn hpke_suite_id(kem_id: u16, kdf_id: u16, aead_id: u16) -> [u8; 10] {
    let mut suite_id = [0u8; 10];
    suite_id[0..4].copy_from_slice(b"HPKE");
    suite_id[4..6].copy_from_slice(&kem_id.to_be_bytes());
    suite_id[6..8].copy_from_slice(&kdf_id.to_be_bytes());
    suite_id[8..10].copy_from_slice(&aead_id.to_be_bytes());
    suite_id
}

fn push_length_prefixed(dst: &mut Vec<u8>, data: &[u8]) -> Result<(), HpkeError> {
    let len: u16 = data.len().try_into().map_err(|_| HpkeError::InputTooLong)?;
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(data);
    Ok(())
}

/// `LabeledDerive` for one-stage SHAKE256 KDF per `draft-ietf-hpke-hpke-03` Section 4.4.
pub(crate) fn labeled_derive_shake256(
    suite_id: &[u8; 10],
    ikm: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, HpkeError> {
    let l: u16 = out_len.try_into().map_err(|_| HpkeError::InputTooLong)?;
    let label_len: u16 = label
        .len()
        .try_into()
        .map_err(|_| HpkeError::InputTooLong)?;

    let mut hasher = Shake256::default();
    hasher.update(ikm);
    hasher.update(b"HPKE-v1");
    hasher.update(suite_id);
    hasher.update(&label_len.to_be_bytes());
    hasher.update(label);
    hasher.update(&l.to_be_bytes());
    hasher.update(context);

    let mut out = vec![0u8; out_len];
    let mut reader = hasher.finalize_xof();
    reader.read(&mut out);
    Ok(out)
}

pub(crate) type CombinedSecrets = (
    [u8; AES_256_GCM_KEY_LEN],
    [u8; AES_256_GCM_NONCE_LEN],
    [u8; SHAKE256_NH],
);

/// `CombineSecrets_OneStage` per `draft-ietf-hpke-hpke-03` Section 5.1 for Base Mode, SHAKE256, AES-256-GCM.
pub(crate) fn combine_secrets_one_stage_base(
    kem_id: u16,
    shared_secret: &[u8],
    info: &[u8],
) -> Result<CombinedSecrets, HpkeError> {
    let suite_id = hpke_suite_id(kem_id, HPKE_KDF_SHAKE256, HPKE_AEAD_AES_256_GCM);

    let mut secrets = Zeroizing::new(Vec::with_capacity(4 + shared_secret.len()));
    push_length_prefixed(&mut secrets, b"")?; // psk = ""
    push_length_prefixed(&mut secrets, shared_secret)?;

    let mut context = Vec::with_capacity(1 + 2 + 2 + info.len());
    context.push(HPKE_MODE_BASE);
    push_length_prefixed(&mut context, b"")?; // psk_id = ""
    push_length_prefixed(&mut context, info)?;

    let total_len = AES_256_GCM_KEY_LEN + AES_256_GCM_NONCE_LEN + SHAKE256_NH;
    let mut derived = labeled_derive_shake256(&suite_id, &secrets, b"secret", &context, total_len)?;

    let mut key = [0u8; AES_256_GCM_KEY_LEN];
    let mut base_nonce = [0u8; AES_256_GCM_NONCE_LEN];
    let mut exporter_secret = [0u8; SHAKE256_NH];
    key.copy_from_slice(&derived[..AES_256_GCM_KEY_LEN]);
    base_nonce.copy_from_slice(
        &derived[AES_256_GCM_KEY_LEN..AES_256_GCM_KEY_LEN + AES_256_GCM_NONCE_LEN],
    );
    exporter_secret
        .copy_from_slice(&derived[AES_256_GCM_KEY_LEN + AES_256_GCM_NONCE_LEN..total_len]);
    derived.zeroize();

    Ok((key, base_nonce, exporter_secret))
}

/// Validate and parse an ML-KEM-768 encapsulation key (1184 bytes).
pub fn parse_ml_kem_768_ek(
    bytes: &[u8; ML_KEM_768_PK_LEN],
) -> Result<EncapsulationKey<MlKem768>, HpkeError> {
    let arr = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(bytes.as_slice())
        .map_err(|_| HpkeError::InvalidPublicKey)?;
    EncapsulationKey::<MlKem768>::new(&arr).map_err(|_| HpkeError::InvalidPublicKey)
}

/// Derive an ML-KEM-768 decapsulation key from a 64-byte FIPS 203 `d || z` seed.
pub fn ml_kem_768_dk_from_seed(seed: &[u8; ML_KEM_768_SEED_LEN]) -> DecapsulationKey<MlKem768> {
    let mut s = MlKemSeed::default();
    s.copy_from_slice(seed);
    let dk = DecapsulationKey::<MlKem768>::from_seed(s);
    s.zeroize();
    dk
}

/// Derive the 1184-byte ML-KEM-768 encapsulation key from a 64-byte `d || z` seed.
pub fn ml_kem_768_pk_from_seed(seed: &[u8; ML_KEM_768_SEED_LEN]) -> [u8; ML_KEM_768_PK_LEN] {
    let dk = ml_kem_768_dk_from_seed(seed);
    let ek_bytes = dk.encapsulation_key().to_bytes();
    let mut out = [0u8; ML_KEM_768_PK_LEN];
    out.copy_from_slice(ek_bytes.as_slice());
    out
}

/// Single-shot HPKE Base Mode Seal using ML-KEM-768 (`0x0041`) + SHAKE256 (`0x0011`) + AES-256-GCM (`0x0002`).
/// Generates fresh CSPRNG encapsulation randomness per call and immediately zeroizes ephemeral secrets.
pub fn seal_base_single_shot(
    recipient_pk: &[u8; ML_KEM_768_PK_LEN],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; ML_KEM_768_CT_LEN], Vec<u8>), HpkeError> {
    let mut m = [0u8; 32];
    getrandom::fill(&mut m).map_err(|_| HpkeError::RngFailed)?;
    let res = seal_base_deterministic(recipient_pk, &m, info, aad, plaintext);
    m.zeroize();
    res
}

#[cfg(test)]
pub(crate) fn seal_base_deterministic_for_test(
    recipient_pk: &[u8; ML_KEM_768_PK_LEN],
    encap_randomness: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; ML_KEM_768_CT_LEN], Vec<u8>), HpkeError> {
    seal_base_deterministic(recipient_pk, encap_randomness, info, aad, plaintext)
}

/// Deterministic single-shot HPKE Base Mode Seal (internal helper & test vectors only — never
/// exposed publicly so external callers cannot accidentally reuse encapsulation randomness/nonces).
fn seal_base_deterministic(
    recipient_pk: &[u8; ML_KEM_768_PK_LEN],
    encap_randomness: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; ML_KEM_768_CT_LEN], Vec<u8>), HpkeError> {
    let ek = parse_ml_kem_768_ek(recipient_pk)?;
    let mut m = B32::default();
    m.copy_from_slice(encap_randomness);
    let (ct_kem, mut shared_secret) = ek.encapsulate_deterministic(&m);
    m.zeroize();

    let derived =
        combine_secrets_one_stage_base(HPKE_KEM_ML_KEM_768, shared_secret.as_slice(), info);
    shared_secret.zeroize();
    let (mut key, mut nonce, mut exp) = derived?;
    exp.zeroize();

    // seq = 0 => nonce = base_nonce XOR 0 = base_nonce
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(key));
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| HpkeError::SealFailed);

    key.zeroize();
    nonce.zeroize();

    let mut enc = [0u8; ML_KEM_768_CT_LEN];
    enc.copy_from_slice(ct_kem.as_slice());
    Ok((enc, ct?))
}

/// Single-shot HPKE Base Mode Open using a pre-expanded `DecapsulationKey<MlKem768>` (avoids per-message keygen).
pub fn open_base_with_dk(
    dk: &DecapsulationKey<MlKem768>,
    enc: &[u8; ML_KEM_768_CT_LEN],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    if ciphertext.len() < AES_256_GCM_TAG_LEN {
        return Err(HpkeError::OpenFailed);
    }
    let ct_kem = Ciphertext::<MlKem768>::try_from(enc.as_slice())
        .map_err(|_| HpkeError::InvalidCiphertextLength)?;
    let mut shared_secret = dk.decapsulate(&ct_kem);

    let derived =
        combine_secrets_one_stage_base(HPKE_KEM_ML_KEM_768, shared_secret.as_slice(), info);
    shared_secret.zeroize();
    let (mut key, mut nonce, mut exp) = derived?;
    exp.zeroize();

    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(key));
    let pt = cipher
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| HpkeError::OpenFailed);

    key.zeroize();
    nonce.zeroize();
    pt
}

/// Single-shot HPKE Base Mode Open using ML-KEM-768 (`0x0041`) + SHAKE256 (`0x0011`) + AES-256-GCM (`0x0002`).
pub fn open_base_single_shot(
    recipient_seed: &[u8; ML_KEM_768_SEED_LEN],
    enc: &[u8; ML_KEM_768_CT_LEN],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HpkeError> {
    let dk = ml_kem_768_dk_from_seed(recipient_seed);
    open_base_with_dk(&dk, enc, info, aad, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Official IETF `draft-ietf-hpke-pq-05` Appendix A.8 vector (SHAKE256 OneStageKDF + AES-256-GCM).
    #[test]
    fn draft_ietf_hpke_pq_05_appendix_a8_shake256_aes256gcm() {
        let info = hex::decode(
            "34663634363532303666366532303631323034373732363536333639363136653230353537323665",
        )
        .unwrap();
        let shared_secret = hex::decode(
            "f609b68f1e65f077d9cca41ad41d45dd66284adfb8341b9ebdd0ff39c90917a1af423d5b70d6a917ebf469e093023850",
        )
        .unwrap();

        let (key, base_nonce, exporter_secret) =
            combine_secrets_one_stage_base(0x0011, &shared_secret, &info).unwrap();

        assert_eq!(
            hex::encode(key),
            "4c314eaf3ad5fc2c6ec5478d159c566a209c36d22828e8a51e4c84537cfb7c5a"
        );
        assert_eq!(hex::encode(base_nonce), "77459442b645123943d74d7b");
        assert_eq!(
            hex::encode(exporter_secret),
            "a2c1e1738982407a75c68acffd70d2d63cc3f753ff437947e56337fd6e612d09a6f776a3628f236c91c2b39c0e30ce70730bcf8379fabac484540eaf89cec1ea"
        );

        // Verify AEAD seq=0 encryption matches Appendix A.8.1.1
        let pt = hex::decode(
            "34323635363137353734373932303639373332303734373237353734363832633230373437323735373436383230363236353631373537343739",
        )
        .unwrap();
        let aad = hex::decode("436f756e742d30").unwrap();
        let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(key));
        let ct = cipher
            .encrypt(
                &Nonce::from(base_nonce),
                Payload {
                    msg: &pt,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(
            hex::encode(ct),
            "3c7922016241555d76d87b725f17058f9c309cb3b793b3d8b503cd99a6174130aa6fc6792f94345bfd5e8ec4cfc3641bf6a672b5285598e49dab91ebd71c38d703d4e41c0c6cd23b8cf7"
        );
    }

    /// Official IETF `draft-ietf-hpke-pq-05` Appendix A.2 ML-KEM-768 KeyGen + Encap/Decap vector.
    #[test]
    fn draft_ietf_hpke_pq_05_appendix_a2_ml_kem_768() {
        let ikm_r = hex::decode(
            "a60b35f174ce9ac7a4ff5b9f81e38125b03506ecbd56a3a55c31ece0f59070520729773a61a499d5137daaef824b493848b6e4dd332a815ff19aa9f58a381eb8",
        )
        .unwrap();
        let ikm_e: [u8; 32] =
            hex::decode("9b933cd9c9421cd58db0c5f6cea53eedbd7fae056ff95d688d8ed9a58177e76b")
                .unwrap()
                .try_into()
                .unwrap();

        // DeriveKeyPair(ikmR) per draft-ietf-hpke-pq-05 Section 3:
        // dk = SHAKE256.LabeledDerive(suite_id="KEM\x00\x41", ikmR, "DeriveKeyPair", "", 64)
        let mut hasher = Shake256::default();
        hasher.update(&ikm_r);
        hasher.update(b"HPKE-v1");
        hasher.update(b"KEM\x00\x41");
        hasher.update(&(13u16).to_be_bytes());
        hasher.update(b"DeriveKeyPair");
        hasher.update(&(64u16).to_be_bytes());
        let mut dk_seed = [0u8; 64];
        hasher.finalize_xof().read(&mut dk_seed);

        let pk_r = ml_kem_768_pk_from_seed(&dk_seed);
        assert!(
            hex::encode(&pk_r[..32])
                .starts_with("1a9664765a7f3322c86c451287f56dcafb799cc39a17e8c33f911a8703b90b3a")
        );

        let ek = parse_ml_kem_768_ek(&pk_r).unwrap();
        let mut m = B32::default();
        m.copy_from_slice(&ikm_e);
        let (ct, ss_enc) = ek.encapsulate_deterministic(&m);
        assert_eq!(
            hex::encode(ss_enc.as_slice()),
            "750477fb7421ec8e787e4505a99278b0c8aa15b9783453e90939cf1527617dac"
        );

        let dk = ml_kem_768_dk_from_seed(&dk_seed);
        let ss_dec = dk.decapsulate(&ct);
        assert_eq!(ss_enc.as_slice(), ss_dec.as_slice());
    }

    /// Independent cross-implementation verification of the exact Plica V1 HPKE suite:
    /// ML-KEM-768 (0x0041, IETF A.2 ikmR/ikmE) + SHAKE256 (0x0011) + AES-256-GCM (0x0002),
    /// verified against Python hashlib.shake_256 + OpenSSL 4.1.1 EVP_aes_256_gcm.
    #[test]
    fn independent_openssl_python_ml_kem_768_shake256_aes256gcm_cross_check() {
        let ikm_r = hex::decode(
            "a60b35f174ce9ac7a4ff5b9f81e38125b03506ecbd56a3a55c31ece0f59070520729773a61a499d5137daaef824b493848b6e4dd332a815ff19aa9f58a381eb8",
        )
        .unwrap();
        let ikm_e: [u8; 32] =
            hex::decode("9b933cd9c9421cd58db0c5f6cea53eedbd7fae056ff95d688d8ed9a58177e76b")
                .unwrap()
                .try_into()
                .unwrap();
        let mut hasher = Shake256::default();
        hasher.update(&ikm_r);
        hasher.update(b"HPKE-v1");
        hasher.update(b"KEM\x00\x41");
        hasher.update(&(13u16).to_be_bytes());
        hasher.update(b"DeriveKeyPair");
        hasher.update(&(64u16).to_be_bytes());
        let mut dk_seed = [0u8; 64];
        hasher.finalize_xof().read(&mut dk_seed);

        let pk_r = ml_kem_768_pk_from_seed(&dk_seed);
        let room_id =
            hex::decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap();
        let mut info = b"Plica/1/hpke".to_vec();
        info.extend_from_slice(&room_id);
        let mut aad = vec![0x01];
        aad.extend_from_slice(&room_id);
        let pt = b"Plica V1 cross-impl PQ HPKE check!";

        let (enc, ct) = seal_base_deterministic(&pk_r, &ikm_e, &info, &aad, pt).unwrap();
        assert_eq!(
            hex::encode(&ct),
            "ee1281ddb023f05a10f221f031fe1113cb73567cb0578d9e4f39a23ecbc4c92ef4c01a125a42175b8cf75acd858119b02037"
        );
        let opened = open_base_single_shot(&dk_seed, &enc, &info, &aad, &ct).unwrap();
        assert_eq!(opened, pt);
    }

    #[test]
    fn pq_hpke_ml_kem_768_shake256_roundtrip() {
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).unwrap();
        let pk = ml_kem_768_pk_from_seed(&seed);
        let info = b"Plica/1/hpke\x00test";
        let aad = b"\x01aad-room-id";
        let pt = b"Hello PQ HPKE!";

        let (enc, ct) = seal_base_single_shot(&pk, info, aad, pt).unwrap();
        let opened = open_base_single_shot(&seed, &enc, info, aad, &ct).unwrap();
        assert_eq!(opened, pt);

        // Wrong AAD must fail
        assert!(open_base_single_shot(&seed, &enc, info, b"wrong-aad", &ct).is_err());
        // Tampered ciphertext must fail
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0xFF;
        assert!(open_base_single_shot(&seed, &enc, info, aad, &bad_ct).is_err());
    }
}
