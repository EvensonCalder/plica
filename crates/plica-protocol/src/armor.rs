use crate::hpke_pq::{ML_KEM_768_PK_LEN, ML_KEM_768_SEED_LEN};
use crate::keys::{
    IDENTITY_PRIVATE_SEED_LEN, IDENTITY_PUBLIC_CARD_LEN, Identity, IdentityPublic, KeyError, Room,
    RoomPublic,
};
use base64::{
    Engine,
    alphabet::STANDARD,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

pub const LABEL_IDENTITY_PUBLIC: &str = "PLICA V1 IDENTITY PUBLIC KEY";
pub const LABEL_IDENTITY_PRIVATE: &str = "PLICA V1 IDENTITY PRIVATE KEY";
pub const LABEL_ROOM_PUBLIC: &str = "PLICA V1 ROOM PUBLIC KEY";
pub const LABEL_ROOM_PRIVATE: &str = "PLICA V1 ROOM PRIVATE KEY";

/// Maximum accepted ASCII-armored credential size (largest V1 credential is 6,445 bytes -> ~8.8 KiB Base64).
pub const MAX_ARMOR_INPUT_BYTES: usize = 16_384;

const STRICT_B64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new()
        .with_encode_padding(true)
        .with_decode_allow_trailing_bits(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
);

#[derive(Debug, Error)]
pub enum ArmorError {
    #[error("credential armor exceeds {MAX_ARMOR_INPUT_BYTES}-byte maximum ({0} bytes)")]
    InputTooLarge(usize),
    #[error("missing or malformed BEGIN/END armor markers")]
    MalformedFraming,
    #[error("mismatched BEGIN/END labels: {begin} vs {end}")]
    MismatchedLabels { begin: String, end: String },
    #[error("unknown armor label: {0}")]
    UnknownLabel(String),
    #[error("unexpected trailing data after END marker")]
    TrailingData,
    #[error("invalid canonical Base64 encoding")]
    InvalidBase64,
    #[error("decoded byte length mismatch: expected {expected}, got {got}")]
    InvalidLength { expected: usize, got: usize },
    #[error("key validation failed: {0}")]
    Key(#[from] KeyError),
}

#[allow(clippy::large_enum_variant)]
pub enum Credential {
    IdentityPublic(IdentityPublic),
    IdentityPrivate(Identity),
    RoomPublic(RoomPublic),
    RoomPrivate(Room),
}

fn encode_armor(label: &str, bytes: &[u8]) -> String {
    let b64 = Zeroizing::new(STRICT_B64.encode(bytes));
    let mut out = String::with_capacity(b64.len() + b64.len() / 64 + 128);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

pub fn export_identity_public(card: &IdentityPublic) -> String {
    encode_armor(LABEL_IDENTITY_PUBLIC, &card.to_bytes())
}

pub fn export_identity_private(identity: &Identity) -> String {
    let mut seed = identity.to_combined_seed();
    let out = encode_armor(LABEL_IDENTITY_PRIVATE, &seed);
    seed.zeroize();
    out
}

pub fn export_room_public(room: &RoomPublic) -> String {
    encode_armor(LABEL_ROOM_PUBLIC, room.public_key())
}

pub fn export_room_private(room: &Room) -> String {
    encode_armor(LABEL_ROOM_PRIVATE, room.private_seed())
}

/// Strictly decode one ASCII-armored Plica V1 credential (rejecting oversized inputs before decoding).
pub fn parse_armor(input: &str) -> Result<Credential, ArmorError> {
    if input.len() > MAX_ARMOR_INPUT_BYTES {
        return Err(ArmorError::InputTooLarge(input.len()));
    }
    // Normalize ONLY genuine CRLF (`\r\n`) line endings; reject stray CR including a bare
    // trailing CR on the final line without a following LF!
    let mut lines: Vec<&str> = Vec::new();
    let mut rest = input;
    loop {
        if let Some(pos) = rest.find('\n') {
            let raw_line = &rest[..pos];
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if line.contains('\r') {
                return Err(ArmorError::MalformedFraming);
            }
            lines.push(line);
            rest = &rest[pos + 1..];
        } else {
            // Final segment has NO following LF: any CR here (including trailing CR) is malformed!
            if rest.contains('\r') {
                return Err(ArmorError::MalformedFraming);
            }
            lines.push(rest);
            break;
        }
    }
    // Trim leading and trailing blank lines (common when copy-pasting from terminals or chat UIs),
    // while strictly rejecting internal blank lines, bare CR, and non-blank trailing garbage.
    let start = lines
        .iter()
        .position(|l| !l.bytes().all(|b| b == b' ' || b == b'\t'))
        .ok_or(ArmorError::MalformedFraming)?;
    let end_idx = lines
        .iter()
        .rposition(|l| !l.bytes().all(|b| b == b' ' || b == b'\t'))
        .ok_or(ArmorError::MalformedFraming)?;
    let lines = &lines[start..=end_idx];
    if lines.len() < 3 {
        return Err(ArmorError::MalformedFraming);
    }

    let begin = lines[0];
    let end = lines[lines.len() - 1];

    let begin_label = begin
        .strip_prefix("-----BEGIN ")
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or(ArmorError::MalformedFraming)?;
    let end_label = end
        .strip_prefix("-----END ")
        .and_then(|s| s.strip_suffix("-----"))
        .ok_or(ArmorError::MalformedFraming)?;

    if begin_label != end_label {
        return Err(ArmorError::MismatchedLabels {
            begin: begin_label.to_string(),
            end: end_label.to_string(),
        });
    }

    let mut b64 = Zeroizing::new(String::new());
    for &line in &lines[1..lines.len() - 1] {
        if line.is_empty() || line.starts_with("-----") {
            return Err(ArmorError::TrailingData);
        }
        if !line
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
        {
            return Err(ArmorError::InvalidBase64);
        }
        b64.push_str(line);
    }

    let decoded = Zeroizing::new(
        STRICT_B64
            .decode(b64.as_bytes())
            .map_err(|_| ArmorError::InvalidBase64)?,
    );

    let cred = match begin_label {
        LABEL_IDENTITY_PUBLIC => {
            if decoded.len() != IDENTITY_PUBLIC_CARD_LEN {
                return Err(ArmorError::InvalidLength {
                    expected: IDENTITY_PUBLIC_CARD_LEN,
                    got: decoded.len(),
                });
            }
            Credential::IdentityPublic(IdentityPublic::from_bytes(&decoded)?)
        }
        LABEL_IDENTITY_PRIVATE => {
            if decoded.len() != IDENTITY_PRIVATE_SEED_LEN {
                return Err(ArmorError::InvalidLength {
                    expected: IDENTITY_PRIVATE_SEED_LEN,
                    got: decoded.len(),
                });
            }
            let mut arr = [0u8; IDENTITY_PRIVATE_SEED_LEN];
            arr.copy_from_slice(&decoded);
            let id = Identity::from_combined_seed(&arr);
            arr.zeroize();
            Credential::IdentityPrivate(id)
        }
        LABEL_ROOM_PUBLIC => {
            if decoded.len() != ML_KEM_768_PK_LEN {
                return Err(ArmorError::InvalidLength {
                    expected: ML_KEM_768_PK_LEN,
                    got: decoded.len(),
                });
            }
            Credential::RoomPublic(RoomPublic::from_bytes(&decoded)?)
        }
        LABEL_ROOM_PRIVATE => {
            if decoded.len() != ML_KEM_768_SEED_LEN {
                return Err(ArmorError::InvalidLength {
                    expected: ML_KEM_768_SEED_LEN,
                    got: decoded.len(),
                });
            }
            let mut arr = [0u8; ML_KEM_768_SEED_LEN];
            arr.copy_from_slice(&decoded);
            let room = Room::from_seed(arr);
            arr.zeroize();
            Credential::RoomPrivate(room)
        }
        other => {
            return Err(ArmorError::UnknownLabel(other.to_string()));
        }
    };

    Ok(cred)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_armor_types_roundtrip_and_strict_rejections() {
        let id = Identity::generate().unwrap();
        let id_pub = id.to_public_card().unwrap();
        let room = Room::generate().unwrap();
        let room_pub = room.to_public();

        let a1 = export_identity_public(&id_pub);
        let a2 = export_identity_private(&id);
        let a3 = export_room_public(&room_pub);
        let a4 = export_room_private(&room);

        assert!(a1.ends_with('\n'));
        assert!(
            matches!(parse_armor(&a1).unwrap(), Credential::IdentityPublic(p) if p.id() == id.id())
        );
        assert!(
            matches!(parse_armor(&a2).unwrap(), Credential::IdentityPrivate(p) if p.id() == id.id())
        );
        assert!(
            matches!(parse_armor(&a3).unwrap(), Credential::RoomPublic(p) if p.id() == room.id())
        );
        assert!(
            matches!(parse_armor(&a4).unwrap(), Credential::RoomPrivate(p) if p.id() == room.id())
        );

        // CRLF accepted
        let crlf = a4.replace('\n', "\r\n");
        assert!(
            matches!(parse_armor(&crlf).unwrap(), Credential::RoomPrivate(p) if p.id() == room.id())
        );

        // Leading and trailing blank lines accepted (common when copy-pasting from terminals)
        let with_blank_lines = format!("\n  \n{a4}\n\n");
        assert!(
            matches!(parse_armor(&with_blank_lines).unwrap(), Credential::RoomPrivate(p) if p.id() == room.id())
        );

        // Internal blank line between BEGIN and END still strictly rejected
        let with_internal_blank = a4.replacen('\n', "\n\n", 1);
        assert!(parse_armor(&with_internal_blank).is_err());

        // Trailing garbage rejected
        let with_extra = format!("{a4}extra\n");
        assert!(parse_armor(&with_extra).is_err());

        // Type confusion rejected (putting room pubkey bytes under identity private label)
        let wrong_label = a3.replace(LABEL_ROOM_PUBLIC, LABEL_IDENTITY_PRIVATE);
        assert!(parse_armor(&wrong_label).is_err());
    }
}
