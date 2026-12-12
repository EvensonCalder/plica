use crate::hpke_pq::{
    AES_256_GCM_TAG_LEN, HpkeError, ML_KEM_768_CT_LEN, open_base_with_dk, seal_base_single_shot,
};
use crate::keys::{
    Identity, IdentityId, KeyError, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN, PLICA_VERSION_1, Room,
    RoomId, RoomPublic, ml_dsa_65_sign_expanded, ml_dsa_65_verify,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

pub const MAX_TEXT_BYTES: usize = 16_384;
pub const MIN_BUCKET_BYTES: usize = 256;
pub const MESSAGE_ID_LEN: usize = 16;
/// Fixed Plaintext overhead: sign_pk(1952) + timestamp(8) + text_length(2) + sig(3309) = 5271.
/// (`message_id` is deterministically derived from `(room_id, identity_id, timestamp, text)` and
/// covered by the ML-DSA-65 signature, so it is not duplicated in the wire Plaintext.)
pub const PLAINTEXT_OVERHEAD: usize = ML_DSA_65_PK_LEN + 8 + 2 + ML_DSA_65_SIG_LEN;
pub const MIN_PLAINTEXT_LEN: usize = PLAINTEXT_OVERHEAD + MIN_BUCKET_BYTES; // 5527
pub const MAX_PLAINTEXT_LEN: usize = PLAINTEXT_OVERHEAD + MAX_TEXT_BYTES; // 21655
/// Fixed Envelope overhead: version(1) + kem_ct(1088) + PLAINTEXT_OVERHEAD(5271) + tag(16) = 6376.
pub const ENVELOPE_OVERHEAD: usize =
    1 + ML_KEM_768_CT_LEN + PLAINTEXT_OVERHEAD + AES_256_GCM_TAG_LEN;
pub const MIN_ENVELOPE_LEN: usize = ENVELOPE_OVERHEAD + MIN_BUCKET_BYTES; // 6632
pub const MAX_ENVELOPE_LEN: usize = ENVELOPE_OVERHEAD + MAX_TEXT_BYTES; // 22760
pub const MAX_RELAY_RECORD_BYTES: usize = 20 + MAX_ENVELOPE_LEN; // 22780

pub const MESSAGE_ID_DOMAIN: &[u8] = b"Plica/1/message-id";
pub const SIGNATURE_CTX: &[u8] = b"Plica/1/signature";
pub const HPKE_INFO_PREFIX: &[u8] = b"Plica/1/hpke";

/// Deterministic power-of-2 bucket size in `{256, 512, 1024, 2048, 4096, 8192, 16384}` per PLICA.md Section 8.1.
#[inline]
pub fn padded_bucket_len(text_len: usize) -> Result<usize, MessageError> {
    if text_len > MAX_TEXT_BYTES {
        return Err(MessageError::TextTooLarge(text_len));
    }
    if text_len <= MIN_BUCKET_BYTES {
        Ok(MIN_BUCKET_BYTES)
    } else {
        Ok(text_len.next_power_of_two())
    }
}

/// Fast O(1) check whether an Envelope byte length matches one of the 7 canonical V1 padded bucket sizes.
#[inline]
pub fn is_valid_envelope_len(len: usize) -> bool {
    if !(MIN_ENVELOPE_LEN..=MAX_ENVELOPE_LEN).contains(&len) {
        return false;
    }
    let bucket = len - ENVELOPE_OVERHEAD;
    (MIN_BUCKET_BYTES..=MAX_TEXT_BYTES).contains(&bucket) && bucket.is_power_of_two()
}

#[derive(Debug, Error)]
pub enum MessageError {
    #[error("text exceeds 16384-byte UTF-8 limit ({0} bytes)")]
    TextTooLarge(usize),
    #[error("unsupported envelope version: 0x{0:02x}")]
    UnsupportedVersion(u8),
    #[error("invalid envelope length: {0}")]
    InvalidEnvelopeLength(usize),
    #[error("invalid plaintext length: {0}")]
    InvalidPlaintextLength(usize),
    #[error("invalid bucket padding (non-canonical bucket length or non-zero pad byte)")]
    InvalidPadding,
    #[error("plaintext text is not valid UTF-8")]
    InvalidUtf8,
    #[error("ML-DSA-65 signature verification failed")]
    InvalidSignature,
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Hpke(#[from] HpkeError),
}

/// Compute canonical 32-byte `message_digest` and 16-byte `message_id` per PLICA.md Section 7.2.
pub fn compute_message_digest(
    room_id: &RoomId,
    identity_id: &IdentityId,
    timestamp_us: u64,
    text_utf8: &[u8],
) -> ([u8; 32], [u8; MESSAGE_ID_LEN]) {
    let mut hasher = Sha256::new();
    hasher.update(MESSAGE_ID_DOMAIN);
    hasher.update(room_id.0);
    hasher.update(identity_id.0);
    hasher.update(timestamp_us.to_be_bytes());
    hasher.update(text_utf8);
    let digest: [u8; 32] = hasher.finalize().into();
    let mut id = [0u8; MESSAGE_ID_LEN];
    id.copy_from_slice(&digest[..MESSAGE_ID_LEN]);
    (digest, id)
}

fn build_signed_bytes(
    room_id: &RoomId,
    identity_public_key: &[u8; ML_DSA_65_PK_LEN],
    timestamp_us: u64,
    message_id: &[u8; MESSAGE_ID_LEN],
    text_utf8: &[u8],
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(1 + 32 + ML_DSA_65_PK_LEN + 8 + MESSAGE_ID_LEN + text_utf8.len());
    out.push(PLICA_VERSION_1);
    out.extend_from_slice(&room_id.0);
    out.extend_from_slice(identity_public_key);
    out.extend_from_slice(&timestamp_us.to_be_bytes());
    out.extend_from_slice(message_id);
    out.extend_from_slice(text_utf8);
    out
}

fn hpke_info(room_id: &RoomId) -> [u8; 44] {
    let mut info = [0u8; 44];
    info[..12].copy_from_slice(HPKE_INFO_PREFIX);
    info[12..44].copy_from_slice(&room_id.0);
    info
}

fn hpke_aad(room_id: &RoomId) -> [u8; 33] {
    let mut aad = [0u8; 33];
    aad[0] = PLICA_VERSION_1;
    aad[1..33].copy_from_slice(&room_id.0);
    aad
}

/// A cryptographically verified Plica V1 message (with raw wire `Plaintext` preserved for archives).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMessage {
    pub room_id: RoomId,
    pub identity_id: IdentityId,
    pub identity_public_key: [u8; ML_DSA_65_PK_LEN],
    pub timestamp_us: u64,
    pub message_digest: [u8; 32],
    pub message_id: [u8; MESSAGE_ID_LEN],
    pub text: String,
    pub signature: [u8; ML_DSA_65_SIG_LEN],
    pub raw_plaintext: Vec<u8>,
}

/// Create and sign a Plica V1 message (`Plaintext` with bucket padding) and seal it into an HPKE `Envelope`.
pub fn create_and_seal_message(
    sender: &Identity,
    room: &RoomPublic,
    timestamp_us: u64,
    text: &str,
) -> Result<(VerifiedMessage, Vec<u8>), MessageError> {
    let text_bytes = text.as_bytes();
    let bucket_len = padded_bucket_len(text_bytes.len())?;
    let pad_len = bucket_len - text_bytes.len();

    let room_id = room.id();
    let identity_id = sender.id();
    let sign_pk = *sender.sign_public_key();
    let (message_digest, message_id) =
        compute_message_digest(&room_id, &identity_id, timestamp_us, text_bytes);

    let signed_bytes =
        build_signed_bytes(&room_id, &sign_pk, timestamp_us, &message_id, text_bytes);
    let signature =
        ml_dsa_65_sign_expanded(sender.expanded_sign_key(), &signed_bytes, SIGNATURE_CTX)?;

    let mut raw_plaintext = Vec::with_capacity(PLAINTEXT_OVERHEAD + bucket_len);
    raw_plaintext.extend_from_slice(&sign_pk);
    raw_plaintext.extend_from_slice(&timestamp_us.to_be_bytes());
    raw_plaintext.extend_from_slice(&(text_bytes.len() as u16).to_be_bytes());
    raw_plaintext.extend_from_slice(text_bytes);
    raw_plaintext.resize(raw_plaintext.len() + pad_len, 0u8);
    raw_plaintext.extend_from_slice(&signature);

    let info = hpke_info(&room_id);
    let aad = hpke_aad(&room_id);
    let (enc, ct) = seal_base_single_shot(room.public_key(), &info, &aad, &raw_plaintext)?;

    let mut envelope = Vec::with_capacity(1 + ML_KEM_768_CT_LEN + ct.len());
    envelope.push(PLICA_VERSION_1);
    envelope.extend_from_slice(&enc);
    envelope.extend_from_slice(&ct);

    let verified = VerifiedMessage {
        room_id,
        identity_id,
        identity_public_key: sign_pk,
        timestamp_us,
        message_digest,
        message_id,
        text: text.to_string(),
        signature,
        raw_plaintext,
    };
    Ok((verified, envelope))
}

/// Parse and cryptographically verify a raw Plica V1 `Plaintext` (including bucket padding) bound to `room_id`.
pub fn verify_plaintext(
    room_id: RoomId,
    raw_plaintext: &[u8],
) -> Result<VerifiedMessage, MessageError> {
    if raw_plaintext.len() < MIN_PLAINTEXT_LEN || raw_plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(MessageError::InvalidPlaintextLength(raw_plaintext.len()));
    }

    let mut identity_public_key = [0u8; ML_DSA_65_PK_LEN];
    identity_public_key.copy_from_slice(&raw_plaintext[0..ML_DSA_65_PK_LEN]);

    let ts_offset = ML_DSA_65_PK_LEN;
    let timestamp_us =
        u64::from_be_bytes(raw_plaintext[ts_offset..ts_offset + 8].try_into().unwrap());

    let len_offset = ts_offset + 8;
    let text_len = u16::from_be_bytes(
        raw_plaintext[len_offset..len_offset + 2]
            .try_into()
            .unwrap(),
    ) as usize;
    let expected_bucket = padded_bucket_len(text_len)?;

    let padded_start = len_offset + 2;
    let sig_start = raw_plaintext.len() - ML_DSA_65_SIG_LEN;
    let padded_slice = &raw_plaintext[padded_start..sig_start];
    if padded_slice.len() != expected_bucket {
        return Err(MessageError::InvalidPadding);
    }

    let text_bytes = &padded_slice[..text_len];
    let pad_bytes = &padded_slice[text_len..];
    if !pad_bytes.iter().all(|&b| b == 0) {
        return Err(MessageError::InvalidPadding);
    }

    let text = std::str::from_utf8(text_bytes)
        .map_err(|_| MessageError::InvalidUtf8)?
        .to_string();

    let mut signature = [0u8; ML_DSA_65_SIG_LEN];
    signature.copy_from_slice(&raw_plaintext[sig_start..]);

    let identity_id = IdentityId::from_sign_pk(&identity_public_key);
    let (message_digest, computed_id) =
        compute_message_digest(&room_id, &identity_id, timestamp_us, text_bytes);

    let signed_bytes = build_signed_bytes(
        &room_id,
        &identity_public_key,
        timestamp_us,
        &computed_id,
        text_bytes,
    );
    if !ml_dsa_65_verify(
        &identity_public_key,
        &signed_bytes,
        SIGNATURE_CTX,
        &signature,
    )? {
        return Err(MessageError::InvalidSignature);
    }

    Ok(VerifiedMessage {
        room_id,
        identity_id,
        identity_public_key,
        timestamp_us,
        message_digest,
        message_id: computed_id,
        text,
        signature,
        raw_plaintext: raw_plaintext.to_vec(),
    })
}

/// Decrypt an HPKE `Envelope` using `room`'s cached expanded decapsulation key and verify its inner `Plaintext`.
pub fn open_envelope(room: &Room, envelope: &[u8]) -> Result<VerifiedMessage, MessageError> {
    if !is_valid_envelope_len(envelope.len()) {
        return Err(MessageError::InvalidEnvelopeLength(envelope.len()));
    }
    if envelope[0] != PLICA_VERSION_1 {
        return Err(MessageError::UnsupportedVersion(envelope[0]));
    }
    let mut enc = [0u8; ML_KEM_768_CT_LEN];
    enc.copy_from_slice(&envelope[1..1 + ML_KEM_768_CT_LEN]);
    let ct = &envelope[1 + ML_KEM_768_CT_LEN..];

    let room_id = room.id();
    let info = hpke_info(&room_id);
    let aad = hpke_aad(&room_id);
    let raw_plaintext = Zeroizing::new(open_base_with_dk(
        room.decapsulation_key(),
        &enc,
        &info,
        &aad,
        ct,
    )?);
    verify_plaintext(room_id, &raw_plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plica_appendix_a_message_id_fixture() {
        let room_id =
            RoomId::from_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .unwrap();
        let identity_id = IdentityId::from_hex(
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
        )
        .unwrap();
        let (digest, msg_id) =
            compute_message_digest(&room_id, &identity_id, 1700000000123456, b"Hello, Plica!");
        assert_eq!(
            hex::encode(digest),
            "7db6419880d7aeeaa8d8ee1939b3867dfc0d23be03f8bd2996437f6f4333346b"
        );
        assert_eq!(hex::encode(msg_id), "7db6419880d7aeeaa8d8ee1939b3867d");
    }

    #[test]
    fn bucket_padding_sizes_and_tamper_checks() {
        let alice = Identity::generate().unwrap();
        let room1 = Room::generate().unwrap();
        let room2 = Room::generate().unwrap();

        // Empty text and 256-byte text produce identical 6632-byte Envelope!
        let (sent_empty, env_empty) =
            create_and_seal_message(&alice, &room1.to_public(), 100, "").unwrap();
        let (sent_ok, env_ok) =
            create_and_seal_message(&alice, &room1.to_public(), 101, "ok").unwrap();
        let (_, env_256) =
            create_and_seal_message(&alice, &room1.to_public(), 102, &"x".repeat(256)).unwrap();
        assert_eq!(env_empty.len(), MIN_ENVELOPE_LEN);
        assert_eq!(env_ok.len(), MIN_ENVELOPE_LEN);
        assert_eq!(env_256.len(), MIN_ENVELOPE_LEN);
        assert_eq!(open_envelope(&room1, &env_empty).unwrap(), sent_empty);
        assert_eq!(open_envelope(&room1, &env_ok).unwrap(), sent_ok);

        // 257-byte text steps up to 512-byte bucket
        let (_, env_257) =
            create_and_seal_message(&alice, &room1.to_public(), 103, &"x".repeat(257)).unwrap();
        assert_eq!(env_257.len(), ENVELOPE_OVERHEAD + 512);

        // Max 16 KiB text -> 22760 bytes
        let max_text = "a".repeat(MAX_TEXT_BYTES);
        let (_, env_max) =
            create_and_seal_message(&alice, &room1.to_public(), 200, &max_text).unwrap();
        assert_eq!(env_max.len(), MAX_ENVELOPE_LEN);
        assert_eq!(open_envelope(&room1, &env_max).unwrap().text, max_text);

        // 16 KiB + 1 rejected
        let too_big = "a".repeat(MAX_TEXT_BYTES + 1);
        assert!(matches!(
            create_and_seal_message(&alice, &room1.to_public(), 300, &too_big),
            Err(MessageError::TextTooLarge(_))
        ));

        // Non-zero padding byte rejected
        let mut bad_pad = sent_ok.raw_plaintext.clone();
        let pad_idx = ML_DSA_65_PK_LEN + 8 + 2 + 10;
        bad_pad[pad_idx] = 0x01;
        assert!(matches!(
            verify_plaintext(room1.id(), &bad_pad),
            Err(MessageError::InvalidPadding)
        ));

        // Wrong room decryption fails & cross-room transplant fails
        assert!(open_envelope(&room2, &env_empty).is_err());
        assert!(verify_plaintext(room2.id(), &sent_empty.raw_plaintext).is_err());

        // Unknown version rejected
        let mut bad_ver = env_empty.clone();
        bad_ver[0] = 0x02;
        assert!(matches!(
            open_envelope(&room1, &bad_ver),
            Err(MessageError::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn full_chain_deterministic_e2e_interop_vector() {
        use crate::hpke_pq::seal_base_deterministic_for_test;
        use crate::keys::{
            INBOX_BINDING_CTX, IdentityPublic, inbox_binding_bytes,
            ml_dsa_65_sign_deterministic_for_test,
        };

        let mut id_seed = [0u8; 96];
        for (i, b) in id_seed.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut room_seed = [0u8; 64];
        for (i, b) in room_seed.iter_mut().enumerate() {
            *b = (0x60 + i) as u8;
        }
        let mut hpke_m = [0u8; 32];
        for (i, b) in hpke_m.iter_mut().enumerate() {
            *b = (0xa0 + i) as u8;
        }

        let sender = Identity::from_combined_seed(&id_seed);
        let room = Room::from_seed(room_seed);

        // 1. Deterministic PublicCard (`inbox_binding_sig` with ctx="plica-v1-inbox", rnd=0^32)
        let bind_bytes = inbox_binding_bytes(sender.sign_public_key(), sender.inbox_public_key());
        let bind_sig = ml_dsa_65_sign_deterministic_for_test(
            sender.expanded_sign_key(),
            &bind_bytes,
            INBOX_BINDING_CTX,
        )
        .unwrap();
        let mut card_bytes = Vec::with_capacity(crate::keys::IDENTITY_PUBLIC_CARD_LEN);
        card_bytes.extend_from_slice(sender.sign_public_key());
        card_bytes.extend_from_slice(sender.inbox_public_key());
        card_bytes.extend_from_slice(&bind_sig);
        let parsed_card = IdentityPublic::from_bytes(&card_bytes).unwrap();
        assert_eq!(parsed_card.id(), sender.id());
        assert_eq!(parsed_card.inbox_room_id(), sender.inbox_room_id());

        // 2. Deterministic Plaintext + bucket padding + ML-DSA-65 message signature (`ctx="plica-v1-msg"`, rnd=0^32)
        let timestamp_us: u64 = 1_700_000_000_123_456;
        let text = "Hello, Plica!";
        let text_bytes = text.as_bytes();
        let bucket_len = padded_bucket_len(text_bytes.len()).unwrap();
        assert_eq!(bucket_len, 256);
        let room_id = room.id();
        let identity_id = sender.id();
        let (msg_digest, msg_id) =
            compute_message_digest(&room_id, &identity_id, timestamp_us, text_bytes);
        let signed_bytes = build_signed_bytes(
            &room_id,
            sender.sign_public_key(),
            timestamp_us,
            &msg_id,
            text_bytes,
        );
        let msg_sig = ml_dsa_65_sign_deterministic_for_test(
            sender.expanded_sign_key(),
            &signed_bytes,
            SIGNATURE_CTX,
        )
        .unwrap();

        let mut raw_plaintext = Vec::with_capacity(PLAINTEXT_OVERHEAD + bucket_len);
        raw_plaintext.extend_from_slice(sender.sign_public_key());
        raw_plaintext.extend_from_slice(&timestamp_us.to_be_bytes());
        raw_plaintext.extend_from_slice(&(text_bytes.len() as u16).to_be_bytes());
        raw_plaintext.extend_from_slice(text_bytes);
        raw_plaintext.resize(raw_plaintext.len() + (bucket_len - text_bytes.len()), 0u8);
        raw_plaintext.extend_from_slice(&msg_sig);
        assert_eq!(raw_plaintext.len(), MIN_PLAINTEXT_LEN);

        // 3. Deterministic HPKE PQ Seal (`KEM=0x0041, KDF=0x0011, AEAD=0x0002`, m=a0..bf)
        let info = hpke_info(&room_id);
        let aad = hpke_aad(&room_id);
        let (enc, ct) = seal_base_deterministic_for_test(
            room.public_key(),
            &hpke_m,
            &info,
            &aad,
            &raw_plaintext,
        )
        .unwrap();
        let mut envelope = Vec::with_capacity(1 + ML_KEM_768_CT_LEN + ct.len());
        envelope.push(PLICA_VERSION_1);
        envelope.extend_from_slice(&enc);
        envelope.extend_from_slice(&ct);
        assert_eq!(envelope.len(), MIN_ENVELOPE_LEN);

        // 4. Full open_envelope round-trip verification
        let opened = open_envelope(&room, &envelope).unwrap();
        assert_eq!(opened.identity_id, identity_id);
        assert_eq!(opened.room_id, room_id);
        assert_eq!(opened.timestamp_us, timestamp_us);
        assert_eq!(opened.message_digest, msg_digest);
        assert_eq!(opened.message_id, msg_id);
        assert_eq!(opened.text, text);
        assert_eq!(opened.signature, msg_sig);
        assert_eq!(opened.raw_plaintext, raw_plaintext);

        assert_eq!(
            identity_id.to_hex(),
            "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9"
        );
        assert_eq!(
            sender.inbox_room_id().to_hex(),
            "2b84ca051e50f7bc2608a028204c278df7bd8e395e6266985df5f22e3a64bd1a"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&card_bytes)),
            "27fd068134cf32b9a1d85d5ddac1eb4b1dd57b0feb140516db2950b515037d34"
        );
        assert_eq!(
            room_id.to_hex(),
            "2d8e7b15778d1ebafe8679ca00b6830fce21c17fdbab62f7399a1dc279e8d239"
        );
        assert_eq!(
            hex::encode(msg_digest),
            "74130564f7de06656ee46e2b85819fa3e58436a2ad0c9e24582bc1d3159ae544"
        );
        assert_eq!(hex::encode(msg_id), "74130564f7de06656ee46e2b85819fa3");
        assert_eq!(
            hex::encode(Sha256::digest(&signed_bytes)),
            "6fe296a3c665648e3665d52bc1f0ac090cfec71d054d8e1520aed9cc02e737ef"
        );
        assert_eq!(
            hex::encode(Sha256::digest(msg_sig)),
            "eabec8216efbcf905a552fb8df2304023cb078d3791c2f30ae31af6ea412b269"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&raw_plaintext)),
            "80ee96c264452144451df8845621191bdc61fb5ae91cff61b6dcb41eafdbfca3"
        );
        assert_eq!(
            hex::encode(Sha256::digest(enc)),
            "f2e80d80ad7dd5d28b03e9686b245fe5462d059b095e7781fc448cf14cae8ebf"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&envelope)),
            "4196e7e3828161f620eff74e3e42946f81266531802f12ad941e2e59fb1f46fd"
        );
    }
}
