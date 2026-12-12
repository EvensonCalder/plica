use crate::keys::RoomId;
use crate::message::{
    MAX_PLAINTEXT_LEN, MIN_PLAINTEXT_LEN, MessageError, VerifiedMessage, verify_plaintext,
};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use thiserror::Error;

pub const ARCHIVE_MAGIC: &[u8] = b"PLICA-ARCHIVE\n";
pub const ARCHIVE_TAG_ENTRY: u8 = 0x01;
pub const ARCHIVE_TAG_TRAILER: u8 = 0x00;

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid archive magic header")]
    InvalidMagic,
    #[error("truncated archive (missing entry bytes or trailer)")]
    Truncated,
    #[error("unknown archive tag: 0x{0:02x}")]
    UnknownTag(u8),
    #[error("invalid entry length: {0}")]
    InvalidEntryLength(u32),
    #[error("archive entry count mismatch: trailer={expected}, actual={actual}")]
    EntryCountMismatch { expected: u64, actual: u64 },
    #[error("archive trailer SHA-256 checksum mismatch")]
    ChecksumMismatch,
    #[error("unexpected trailing bytes after archive trailer")]
    TrailingBytes,
    #[error("message verification failed during archive import: {0}")]
    InvalidMessage(#[from] MessageError),
}

/// Streaming writer for `PLICA-ARCHIVE\n` with `ArchiveTrailer` (entry count + SHA-256).
pub struct ArchiveWriter<W: Write> {
    writer: W,
    hasher: Sha256,
    count: u64,
}

impl<W: Write> ArchiveWriter<W> {
    pub fn new(mut writer: W) -> Result<Self, ArchiveError> {
        writer.write_all(ARCHIVE_MAGIC)?;
        let mut hasher = Sha256::new();
        hasher.update(ARCHIVE_MAGIC);
        Ok(Self {
            writer,
            hasher,
            count: 0,
        })
    }

    pub fn write_entry(
        &mut self,
        room_id: &RoomId,
        raw_plaintext: &[u8],
    ) -> Result<(), ArchiveError> {
        let len: u32 = raw_plaintext
            .len()
            .try_into()
            .map_err(|_| ArchiveError::InvalidEntryLength(u32::MAX))?;
        let tag = [ARCHIVE_TAG_ENTRY];
        let len_be = len.to_be_bytes();

        self.writer.write_all(&tag)?;
        self.writer.write_all(&room_id.0)?;
        self.writer.write_all(&len_be)?;
        self.writer.write_all(raw_plaintext)?;

        self.hasher.update(tag);
        self.hasher.update(room_id.0);
        self.hasher.update(len_be);
        self.hasher.update(raw_plaintext);
        self.count += 1;
        Ok(())
    }

    pub fn finish(mut self) -> Result<u64, ArchiveError> {
        let tag = [ARCHIVE_TAG_TRAILER];
        let count_be = self.count.to_be_bytes();
        self.hasher.update(tag);
        self.hasher.update(count_be);
        let digest: [u8; 32] = self.hasher.finalize().into();

        self.writer.write_all(&tag)?;
        self.writer.write_all(&count_be)?;
        self.writer.write_all(&digest)?;
        self.writer.flush()?;
        Ok(self.count)
    }
}

/// Write a slice of verified entries to a portable binary archive with integrity trailer.
pub fn write_archive<W: Write>(writer: W, entries: &[(RoomId, &[u8])]) -> Result<(), ArchiveError> {
    let mut aw = ArchiveWriter::new(writer)?;
    for (room_id, raw_plaintext) in entries {
        aw.write_entry(room_id, raw_plaintext)?;
    }
    aw.finish()?;
    Ok(())
}

/// Stream-read and strictly verify every entry plus the `ArchiveTrailer` (entry_count + SHA-256 + EOF).
/// Calls `on_entry` for each verified message; callers that want atomic import can buffer or use a DB transaction.
pub fn read_archive_stream<R: Read, F>(mut reader: R, mut on_entry: F) -> Result<u64, ArchiveError>
where
    F: FnMut(VerifiedMessage) -> Result<(), ArchiveError>,
{
    let mut magic = [0u8; ARCHIVE_MAGIC.len()];
    reader.read_exact(&mut magic).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            ArchiveError::InvalidMagic
        } else {
            ArchiveError::Io(e)
        }
    })?;
    if magic != ARCHIVE_MAGIC {
        return Err(ArchiveError::InvalidMagic);
    }

    let mut hasher = Sha256::new();
    hasher.update(magic);
    let mut actual_count: u64 = 0;

    loop {
        let mut tag = [0u8; 1];
        reader.read_exact(&mut tag).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                ArchiveError::Truncated
            } else {
                ArchiveError::Io(e)
            }
        })?;

        match tag[0] {
            ARCHIVE_TAG_ENTRY => {
                let mut header = [0u8; 36]; // 32B room_id + 4B plaintext_length
                reader.read_exact(&mut header).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        ArchiveError::Truncated
                    } else {
                        ArchiveError::Io(e)
                    }
                })?;

                let mut room_bytes = [0u8; 32];
                room_bytes.copy_from_slice(&header[..32]);
                let room_id = RoomId(room_bytes);
                let len = u32::from_be_bytes(header[32..36].try_into().unwrap());
                let len_usize = len as usize;
                if !(MIN_PLAINTEXT_LEN..=MAX_PLAINTEXT_LEN).contains(&len_usize) {
                    return Err(ArchiveError::InvalidEntryLength(len));
                }

                let mut plaintext = vec![0u8; len_usize];
                reader.read_exact(&mut plaintext).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        ArchiveError::Truncated
                    } else {
                        ArchiveError::Io(e)
                    }
                })?;

                hasher.update(tag);
                hasher.update(header);
                hasher.update(&plaintext);

                let verified = verify_plaintext(room_id, &plaintext)?;
                on_entry(verified)?;
                actual_count += 1;
            }
            ARCHIVE_TAG_TRAILER => {
                let mut count_be = [0u8; 8];
                let mut expected_sha = [0u8; 32];
                reader.read_exact(&mut count_be).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        ArchiveError::Truncated
                    } else {
                        ArchiveError::Io(e)
                    }
                })?;
                reader.read_exact(&mut expected_sha).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                        ArchiveError::Truncated
                    } else {
                        ArchiveError::Io(e)
                    }
                })?;

                hasher.update(tag);
                hasher.update(count_be);
                let computed_sha: [u8; 32] = hasher.finalize().into();

                let expected_count = u64::from_be_bytes(count_be);
                if expected_count != actual_count {
                    return Err(ArchiveError::EntryCountMismatch {
                        expected: expected_count,
                        actual: actual_count,
                    });
                }
                if computed_sha != expected_sha {
                    return Err(ArchiveError::ChecksumMismatch);
                }

                // Ensure exact EOF (no trailing garbage)
                let mut extra = [0u8; 1];
                if reader.read(&mut extra)? != 0 {
                    return Err(ArchiveError::TrailingBytes);
                }
                return Ok(actual_count);
            }
            other => return Err(ArchiveError::UnknownTag(other)),
        }
    }
}

/// Convenience helper returning all verified messages in a `Vec`.
pub fn read_archive<R: Read>(reader: R) -> Result<Vec<VerifiedMessage>, ArchiveError> {
    let mut out = Vec::new();
    read_archive_stream(reader, |m| {
        out.push(m);
        Ok(())
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Identity, Room};
    use crate::message::create_and_seal_message;

    #[test]
    fn archive_roundtrip_and_boundary_truncation_detection() {
        let alice = Identity::generate().unwrap();
        let room = Room::generate().unwrap();
        let (msg1, _) =
            create_and_seal_message(&alice, &room.to_public(), 1000, "first line\nsecond").unwrap();
        let (msg2, _) = create_and_seal_message(&alice, &room.to_public(), 2000, "🚀").unwrap();

        let mut buf = Vec::new();
        write_archive(
            &mut buf,
            &[
                (msg1.room_id, msg1.raw_plaintext.as_slice()),
                (msg2.room_id, msg2.raw_plaintext.as_slice()),
            ],
        )
        .unwrap();

        let imported = read_archive(buf.as_slice()).unwrap();
        assert_eq!(imported, vec![msg1.clone(), msg2]);

        // Truncation right after a complete record (missing msg2 + trailer) MUST be rejected!
        let end_of_msg1 = ARCHIVE_MAGIC.len() + 1 + 36 + msg1.raw_plaintext.len();
        assert!(matches!(
            read_archive(&buf[..end_of_msg1]),
            Err(ArchiveError::Truncated)
        ));

        // Mid-trailer truncation rejected
        assert!(matches!(
            read_archive(&buf[..buf.len() - 5]),
            Err(ArchiveError::Truncated)
        ));

        // Corrupted checksum rejected
        let mut bad_sha = buf.clone();
        *bad_sha.last_mut().unwrap() ^= 0xFF;
        assert!(matches!(
            read_archive(bad_sha.as_slice()),
            Err(ArchiveError::ChecksumMismatch)
        ));

        // Trailing garbage rejected
        let mut with_extra = buf.clone();
        with_extra.push(0x00);
        assert!(matches!(
            read_archive(with_extra.as_slice()),
            Err(ArchiveError::TrailingBytes)
        ));
    }
}
