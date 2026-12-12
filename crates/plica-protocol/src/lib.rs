pub mod archive;
pub mod armor;
pub mod escape;
pub mod hpke_pq;
pub mod keys;
pub mod message;

pub use archive::{
    ARCHIVE_MAGIC, ARCHIVE_TAG_ENTRY, ARCHIVE_TAG_TRAILER, ArchiveError, ArchiveWriter,
    read_archive, read_archive_stream, write_archive,
};
pub use armor::{
    ArmorError, Credential, LABEL_IDENTITY_PRIVATE, LABEL_IDENTITY_PUBLIC, LABEL_ROOM_PRIVATE,
    LABEL_ROOM_PUBLIC, MAX_ARMOR_INPUT_BYTES, export_identity_private, export_identity_public,
    export_room_private, export_room_public, parse_armor,
};
pub use escape::{EscapeError, escape_tsv_text, unescape_tsv_text, validate_alias};
pub use hpke_pq::{
    AES_256_GCM_TAG_LEN, HPKE_AEAD_AES_256_GCM, HPKE_KDF_SHAKE256, HPKE_KEM_ML_KEM_768,
    HPKE_MODE_BASE, HpkeError, ML_KEM_768_CT_LEN, ML_KEM_768_PK_LEN, ML_KEM_768_SEED_LEN,
};
pub use keys::{
    IDENTITY_PRIVATE_SEED_LEN, IDENTITY_PUBLIC_CARD_LEN, Identity, IdentityId, IdentityPublic,
    KeyError, ML_DSA_65_PK_LEN, ML_DSA_65_SEED_LEN, ML_DSA_65_SIG_LEN, PLICA_VERSION_1, Room,
    RoomId, RoomPublic,
};
pub use message::{
    ENVELOPE_OVERHEAD, MAX_ENVELOPE_LEN, MAX_PLAINTEXT_LEN, MAX_RELAY_RECORD_BYTES, MAX_TEXT_BYTES,
    MESSAGE_ID_LEN, MIN_BUCKET_BYTES, MIN_ENVELOPE_LEN, MIN_PLAINTEXT_LEN, MessageError,
    PLAINTEXT_OVERHEAD, VerifiedMessage, compute_message_digest, create_and_seal_message,
    is_valid_envelope_len, open_envelope, padded_bucket_len, verify_plaintext,
};
